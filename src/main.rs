mod control;
mod procfs;
mod seccomp;
mod stub;
mod sup;
mod sys;

use std::io::Write;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::time::Duration;
use sup::{Config, Mode, Sup};

const USAGE: &str = "usage:
  undying [options] -- <command> [args...]   run a server under undying
  undying [options] attach <pid>             protect a running server
  undying status <pid>                       show snapshots and rescues
  undying rewind <pid> [--steps N | --age MS] roll the server back on demand

<pid> for status and rewind may be the server or the undying process.
--steps N picks the Nth newest snapshot; --age MS picks the newest one at least MS old.

options:
  --keep N          snapshots to keep (default 4)
  --interval MS     minimum time between snapshots, 0 = before every input (default 0)
  --allow-threads   accept servers with extra threads that are idle at snapshot time
  --no-seccomp      trace every syscall instead of using a seccomp filter (launch mode)
  --events FILE     append one JSON line per rescue, rewind and restart
  --max-restarts N  give up after N restarts from scratch in a row (default 5)
  --quiet           do not print rescue reports
";

fn die(msg: &str) -> ! {
    eprintln!("undying: {}", msg);
    std::process::exit(2);
}

fn resolve(pid: i32) -> i32 {
    if procfs::comm(pid) == "undying" {
        return pid;
    }
    match procfs::tracer_of(pid) {
        Some(t) if t > 0 && procfs::comm(t) == "undying" => t,
        _ => die(&format!("no undying instance is tracing pid {}", pid)),
    }
}

fn parse_pid(s: Option<&String>) -> i32 {
    match s.and_then(|s| s.parse().ok()) {
        Some(p) if p > 0 => p,
        _ => die("expected a pid"),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print!("{}", USAGE);
        return;
    }
    if args[0] == "--version" {
        println!("undying {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args[0] == "status" {
        let pid = resolve(parse_pid(args.get(1)));
        match control::request(pid, "status") {
            Ok(s) => print!("{}", s),
            Err(e) => die(&format!("cannot reach undying pid {}: {}", pid, e)),
        }
        return;
    }
    if args[0] == "rewind" {
        let pid = resolve(parse_pid(args.get(1)));
        let mut steps = 1usize;
        let mut age = String::new();
        let mut i = 2;
        while i < args.len() {
            match args[i].as_str() {
                "--steps" => {
                    steps = args.get(i + 1).and_then(|s| s.parse().ok()).unwrap_or_else(|| die("--steps needs a number"));
                    i += 1;
                }
                "--age" => {
                    let ms: u64 = args.get(i + 1).and_then(|s| s.parse().ok()).unwrap_or_else(|| die("--age needs milliseconds"));
                    age = format!(" {}", ms);
                    i += 1;
                }
                a => die(&format!("unknown argument {}", a)),
            }
            i += 1;
        }
        match control::request(pid, &format!("rewind {}{}", steps, age)) {
            Ok(s) => {
                print!("{}", s);
                if s.starts_with("error") {
                    std::process::exit(1);
                }
            }
            Err(e) => die(&format!("cannot reach undying pid {}: {}", pid, e)),
        }
        return;
    }
    let mut cfg = Config {
        keep: 4,
        interval: Duration::ZERO,
        allow_threads: false,
        seccomp: true,
        events: None,
        quiet: false,
        max_restarts: 5,
    };
    let mut mode = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let val = |i: usize| args.get(i + 1).cloned().unwrap_or_else(|| die(&format!("{} needs a value", a)));
        match a {
            "--keep" => {
                cfg.keep = val(i).parse().unwrap_or_else(|_| die("bad --keep"));
                i += 1;
            }
            "--interval" => {
                cfg.interval = Duration::from_millis(val(i).parse().unwrap_or_else(|_| die("bad --interval")));
                i += 1;
            }
            "--max-restarts" => {
                cfg.max_restarts = val(i).parse().unwrap_or_else(|_| die("bad --max-restarts"));
                i += 1;
            }
            "--events" => {
                let p = val(i);
                cfg.events = Some(
                    std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&p)
                        .unwrap_or_else(|e| die(&format!("cannot open {}: {}", p, e))),
                );
                i += 1;
            }
            "--allow-threads" => cfg.allow_threads = true,
            "--no-seccomp" => cfg.seccomp = false,
            "--quiet" => cfg.quiet = true,
            "--" => {
                let cmd: Vec<String> = args[i + 1..].to_vec();
                if cmd.is_empty() {
                    die("missing command after --");
                }
                mode = Some(Mode::Launch(cmd));
                break;
            }
            "attach" => {
                mode = Some(Mode::Attach(parse_pid(args.get(i + 1))));
                break;
            }
            _ => die(&format!("unknown argument {}\n{}", a, USAGE)),
        }
        i += 1;
    }
    let mode = mode.unwrap_or_else(|| die("nothing to run; see --help"));
    std::process::exit(run(cfg, mode));
}

static PENDING: AtomicU64 = AtomicU64::new(0);
static CODES: [AtomicI32; 32] = [const { AtomicI32::new(0) }; 32];

extern "C" fn on_sig(sig: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    let code = unsafe { (*info).si_code };
    if (sig as usize) < 32 {
        CODES[sig as usize].store(code, Ordering::SeqCst);
    }
    PENDING.fetch_or(1u64 << sig, Ordering::SeqCst);
}

fn install(sig: i32) {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_sig as *const () as usize;
        sa.sa_flags = libc::SA_SIGINFO;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(sig, &sa, std::ptr::null_mut());
    }
}

fn serve_control(sup: &mut Sup, cfd: i32) {
    while let Some(mut s) = control::accept(cfd) {
        let req = control::read_request(&mut s);
        let mut it = req.split_whitespace();
        let reply = match it.next() {
            Some("status") => sup.status(),
            Some("rewind") => {
                let n = it.next().and_then(|x| x.parse().ok()).unwrap_or(1);
                let age = it.next().and_then(|x| x.parse().ok());
                sup.rewind(n, age)
            }
            _ => "error: unknown request\n".into(),
        };
        let _ = s.write_all(reply.as_bytes());
    }
}

fn run(cfg: Config, mode: Mode) -> i32 {
    unsafe {
        libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    }
    let sigs = [
        libc::SIGINT,
        libc::SIGTERM,
        libc::SIGHUP,
        libc::SIGQUIT,
        libc::SIGUSR1,
        libc::SIGUSR2,
        libc::SIGALRM,
    ];
    for s in sigs {
        install(s);
    }
    let cfd = control::listen().unwrap_or_else(|e| die(&format!("control socket: {}", e)));
    let mut sup = Sup::new(cfg, mode).unwrap_or_else(|e| die(&e.to_string()));
    if let Err(e) = sup.start() {
        die(&e.to_string());
    }
    unsafe {
        let tv = libc::timeval { tv_sec: 0, tv_usec: 100_000 };
        let it = libc::itimerval { it_interval: tv, it_value: tv };
        libc::setitimer(libc::ITIMER_REAL, &it, std::ptr::null_mut());
    }
    loop {
        while let Some(w) = sup.take_backlog() {
            sup.handle(w);
        }
        if let Some(code) = sup.exit_code() {
            unsafe {
                let z: libc::itimerval = std::mem::zeroed();
                libc::setitimer(libc::ITIMER_REAL, &z, std::ptr::null_mut());
            }
            sup.cleanup();
            return code;
        }
        match sys::wait_intr(-1, false) {
            Ok(w) => sup.handle(w),
            Err(e) if e.raw_os_error() == Some(libc::EINTR) => {
                let p = PENDING.swap(0, Ordering::SeqCst);
                for s in sigs {
                    if p & (1u64 << s) != 0 && s != libc::SIGALRM {
                        sup.on_signal(s, CODES[s as usize].load(Ordering::SeqCst));
                    }
                }
                serve_control(&mut sup, cfd);
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
                serve_control(&mut sup, cfd);
            }
        }
    }
}
