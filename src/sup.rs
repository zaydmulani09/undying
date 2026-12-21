use crate::procfs::{self, EpollState, FdKind};
use crate::seccomp::{self, Class};
use crate::stub::{self, Arg, Stub};
use crate::sys::{self, Regs, Wait};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Write};
use std::time::{Duration, Instant};

const SYSGOOD: i32 = libc::SIGTRAP | 0x80;
const NR_MMAP: i64 = 9;
const NR_MUNMAP: i64 = 11;
const NR_CLOSE: i64 = 3;
const NR_SHUTDOWN: i64 = 48;
const NR_SETSOCKOPT: i64 = 54;
const NR_GETSOCKOPT: i64 = 55;
const NR_EPOLL_CTL: i64 = 233;
const NR_EPOLL_CREATE1: i64 = 291;
const NR_DUP3: i64 = 292;
const NR_WAIT4: i64 = 61;
const NR_GETPEERNAME: i64 = 52;

pub struct Config {
    pub keep: usize,
    pub interval: Duration,
    pub allow_threads: bool,
    pub seccomp: bool,
    pub events: Option<File>,
    pub quiet: bool,
    pub max_restarts: u32,
}

pub enum Mode {
    Launch(Vec<String>),
    Attach(i32),
}

struct Snapshot {
    pid: i32,
    regs: Regs,
    seq: u64,
    taken: Instant,
    epolls: Vec<EpollState>,
    pgid: i32,
    post_restore: bool,
    id: u64,
    parent: i32,
    stub: Option<u64>,
}

#[derive(Clone, Debug)]
struct ReadRec {
    seq: u64,
    fd: i32,
    ino: u64,
}

struct Respawn {
    exe: String,
    argv: Vec<String>,
    env: Option<Vec<Vec<u8>>>,
    cwd: Option<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum NewRole {
    Thread,
    Foreign,
}

struct Crash {
    sig: i32,
    code: i32,
    addr: u64,
    ip: u64,
    place: String,
}

#[derive(Default)]
struct Stats {
    snapshots: u64,
    snap_ns: u128,
    rescues: u64,
    restarts: u64,
    rewinds: u64,
    escalations: u64,
    recoveries_us: Vec<u64>,
    by_signal: BTreeMap<String, u64>,
    by_peer: BTreeMap<String, u64>,
    skipped_busy_threads: u64,
    recent_ns: VecDeque<u64>,
}

pub struct Sup {
    cfg: Config,
    attach: bool,
    respawn: Respawn,
    live: i32,
    live_tids: HashSet<i32>,
    skip: HashMap<i32, (i64, u64)>,
    snaps: VecDeque<Snapshot>,
    dying: HashMap<i32, i32>,
    reap: Vec<i32>,
    foreign: HashSet<i32>,
    expected: HashMap<i32, NewRole>,
    pending: HashMap<i32, (i32, i32)>,
    backlog: VecDeque<Wait>,
    seq: u64,
    snap_id: u64,
    reads: VecDeque<ReadRec>,
    consumed: bool,
    fresh_after_newest: bool,
    next_post_restore: bool,
    last_snap: Instant,
    epfds: std::collections::BTreeSet<i32>,
    chain_victims: VecDeque<u64>,
    tcb_addr: Option<u64>,
    last_wait_seq: u64,
    stub: Option<u64>,
    last_insn: Option<u64>,
    stopping: bool,
    exit_code: Option<i32>,
    restarts_in_row: u32,
    started: Instant,
    stats: Stats,
    warned_threads: bool,
    orig_threads: usize,
}

fn base_opts() -> i64 {
    (libc::PTRACE_O_TRACESYSGOOD
        | libc::PTRACE_O_TRACEFORK
        | libc::PTRACE_O_TRACEVFORK
        | libc::PTRACE_O_TRACECLONE
        | libc::PTRACE_O_TRACEEXEC) as i64
}

fn is_fatal(sig: i32) -> bool {
    matches!(
        sig,
        libc::SIGSEGV | libc::SIGBUS | libc::SIGFPE | libc::SIGILL | libc::SIGABRT
    )
}

fn is_stop_sig(sig: i32) -> bool {
    matches!(
        sig,
        libc::SIGSTOP | libc::SIGTSTP | libc::SIGTTIN | libc::SIGTTOU
    )
}

fn jstr(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn same_regs(a: &[procfs::EpollReg], b: &[procfs::EpollReg]) -> bool {
    let key = |r: &procfs::EpollReg| (r.tfd, r.events, r.data, r.ino);
    let mut x: Vec<_> = a.iter().map(key).collect();
    let mut y: Vec<_> = b.iter().map(key).collect();
    x.sort();
    y.sort();
    x == y
}

fn sockaddr_str(b: &[u8]) -> String {
    let fam = u16::from_le_bytes([b[0], b[1]]) as i32;
    let port = u16::from_be_bytes([b[2], b[3]]);
    match fam {
        libc::AF_INET => format!("{}.{}.{}.{}:{}", b[4], b[5], b[6], b[7], port),
        libc::AF_INET6 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&b[8..24]);
            let ip = std::net::Ipv6Addr::from(a);
            match ip.to_ipv4_mapped() {
                Some(v4) => format!("{}:{}", v4, port),
                None => format!("[{}]:{}", ip, port),
            }
        }
        libc::AF_UNIX => {
            let path: Vec<u8> = b[2..].iter().take_while(|c| **c != 0).copied().collect();
            if path.is_empty() {
                "unix socket".into()
            } else {
                format!("unix:{}", String::from_utf8_lossy(&path))
            }
        }
        _ => "unknown peer".into(),
    }
}

fn fmt_dur(us: u64) -> String {
    if us < 1000 {
        format!("{} us", us)
    } else if us < 1_000_000 {
        format!("{:.2} ms", us as f64 / 1000.0)
    } else {
        format!("{:.2} s", us as f64 / 1e6)
    }
}

impl Sup {
    pub fn new(cfg: Config, mode: Mode) -> io::Result<Sup> {
        let (attach, respawn, live) = match mode {
            Mode::Launch(argv) => (
                false,
                Respawn {
                    exe: argv[0].clone(),
                    argv,
                    env: None,
                    cwd: None,
                },
                0,
            ),
            Mode::Attach(pid) => {
                let exe = std::fs::read_link(format!("/proc/{}/exe", pid))
                    .map(|p| p.to_string_lossy().into_owned())
                    .map_err(|e| io::Error::new(e.kind(), format!("cannot read /proc/{}/exe: {}", pid, e)))?;
                let cwd = std::fs::read_link(format!("/proc/{}/cwd", pid))
                    .ok()
                    .map(|p| p.to_string_lossy().into_owned());
                let mut argv = procfs::cmdline(pid);
                if argv.is_empty() {
                    argv.push(exe.clone());
                }
                (
                    true,
                    Respawn {
                        exe,
                        argv,
                        env: Some(procfs::environ(pid)),
                        cwd,
                    },
                    pid,
                )
            }
        };
        let cfg = Config {
            seccomp: cfg.seccomp && !attach,
            ..cfg
        };
        Ok(Sup {
            cfg,
            attach,
            respawn,
            live,
            live_tids: HashSet::new(),
            skip: HashMap::new(),
            snaps: VecDeque::new(),
            dying: HashMap::new(),
            reap: Vec::new(),
            foreign: HashSet::new(),
            expected: HashMap::new(),
            pending: HashMap::new(),
            backlog: VecDeque::new(),
            seq: 0,
            snap_id: 0,
            reads: VecDeque::new(),
            consumed: true,
            fresh_after_newest: false,
            next_post_restore: false,
            last_snap: Instant::now() - Duration::from_secs(3600),
            epfds: Default::default(),
            chain_victims: VecDeque::new(),
            tcb_addr: None,
            last_wait_seq: 0,
            stub: None,
            last_insn: None,
            stopping: false,
            exit_code: None,
            restarts_in_row: 0,
            started: Instant::now(),
            stats: Stats::default(),
            warned_threads: false,
            orig_threads: 1,
        })
    }

    fn log(&self, msg: &str) {
        if !self.cfg.quiet {
            eprintln!("undying: {}", msg);
        }
    }

    fn event(&mut self, json: String) {
        if let Some(f) = self.cfg.events.as_mut() {
            let _ = writeln!(f, "{}", json);
            let _ = f.flush();
        }
    }

    fn opts(&self) -> i64 {
        let mut o = base_opts();
        if self.cfg.seccomp {
            o |= (libc::PTRACE_O_TRACESECCOMP | libc::PTRACE_O_EXITKILL) as i64;
        } else if !self.attach {
            o |= libc::PTRACE_O_EXITKILL as i64;
        }
        o
    }

    fn resume(&self, tid: i32, sig: i32) {
        let _ = if self.cfg.seccomp {
            sys::cont(tid, sig)
        } else {
            sys::syscall(tid, sig)
        };
    }

    pub fn start(&mut self) -> io::Result<()> {
        if self.attach {
            self.attach_live()
        } else {
            self.spawn()
        }
    }

    fn spawn(&mut self) -> io::Result<()> {
        let argv: Vec<CString> = self
            .respawn
            .argv
            .iter()
            .map(|a| CString::new(a.as_str()).unwrap())
            .collect();
        let exe = CString::new(self.respawn.exe.as_str()).unwrap();
        let mut argp: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
        argp.push(std::ptr::null());
        let envs: Option<Vec<CString>> = self.respawn.env.as_ref().map(|e| {
            e.iter()
                .filter_map(|v| CString::new(v.clone()).ok())
                .collect()
        });
        let mut envp: Vec<*const libc::c_char> = Vec::new();
        if let Some(e) = &envs {
            envp = e.iter().map(|a| a.as_ptr()).collect();
            envp.push(std::ptr::null());
        }
        let cwd = self
            .respawn
            .cwd
            .as_ref()
            .map(|c| CString::new(c.as_str()).unwrap());
        let filt = seccomp::filter();
        let prog = libc::sock_fprog {
            len: filt.len() as u16,
            filter: filt.as_ptr() as *mut _,
        };
        let use_seccomp = self.cfg.seccomp;
        let mut p = [0i32; 2];
        if unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(io::Error::last_os_error());
        }
        if pid == 0 {
            unsafe {
                libc::close(p[1]);
                let mut b = 0u8;
                if libc::read(p[0], &mut b as *mut u8 as *mut _, 1) != 1 {
                    libc::_exit(126);
                }
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigprocmask(libc::SIG_SETMASK, &set, std::ptr::null_mut());
                for s in 1..32 { if s != libc::SIGKILL && s != libc::SIGSTOP { libc::signal(s, libc::SIG_DFL); } }
                if let Some(c) = &cwd {
                    libc::chdir(c.as_ptr());
                }
                if use_seccomp {
                    let r = libc::syscall(libc::SYS_seccomp, 1, 0, &prog as *const libc::sock_fprog);
                    if r != 0 {
                        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                        if libc::syscall(libc::SYS_seccomp, 1, 0, &prog as *const libc::sock_fprog) != 0 {
                            libc::_exit(125);
                        }
                    }
                }
                if envs.is_some() {
                    libc::execve(exe.as_ptr(), argp.as_ptr(), envp.as_ptr());
                } else {
                    libc::execvp(exe.as_ptr(), argp.as_ptr());
                }
                let msg = b"undying: exec failed\n";
                libc::write(2, msg.as_ptr() as *const _, msg.len());
                libc::_exit(127);
            }
        }
        unsafe { libc::close(p[0]) };
        let r = sys::seize(pid, self.opts());
        let one = 1u8;
        unsafe {
            libc::write(p[1], &one as *const u8 as *const _, 1);
            libc::close(p[1]);
        }
        r?;
        self.set_new_live(pid);
        Ok(())
    }

    fn set_new_live(&mut self, pid: i32) {
        self.live = pid;
        self.live_tids.clear();
        self.live_tids.insert(pid);
        self.skip.clear();
        self.epfds.clear();
        self.reads.clear();
        self.chain_victims.clear();
        self.tcb_addr = None;
        self.stub = None;
        self.consumed = true;
        self.fresh_after_newest = false;
        self.next_post_restore = false;
    }

    fn attach_live(&mut self) -> io::Result<()> {
        let pid = self.live;
        let tids = procfs::task_ids(pid);
        if tids.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("no process {}", pid)));
        }
        self.orig_threads = tids.len();
        if tids.len() > 1 && !self.cfg.allow_threads {
            return Err(io::Error::other(format!(
                "process {} has {} threads. undying snapshots with fork(), which copies only the calling thread, so it fits single-threaded event-loop servers. If the extra threads only sit idle (for example redis background threads), use --allow-threads.",
                pid,
                tids.len()
            )));
        }
        let mut seized: HashSet<i32> = HashSet::new();
        loop {
            let tids = procfs::task_ids(pid);
            let fresh: Vec<i32> = tids.into_iter().filter(|t| !seized.contains(t)).collect();
            if fresh.is_empty() {
                break;
            }
            for t in fresh {
                sys::seize(t, self.opts()).map_err(|e| {
                    io::Error::new(e.kind(), format!("ptrace attach to {} failed: {}", t, e))
                })?;
                let _ = sys::interrupt(t);
                seized.insert(t);
                loop {
                    match sys::wait(t, false)? {
                        Wait::Stopped(_, sig, ev) => {
                            if ev == 0 && sig != SYSGOOD {
                                let _ = sys::syscall(t, sig);
                            } else {
                                let _ = sys::syscall(t, 0);
                            }
                            break;
                        }
                        _ => break,
                    }
                }
            }
        }
        self.live_tids = seized;
        Ok(())
    }

    fn push_reads_since(&self, seq: u64) -> Vec<ReadRec> {
        let mut out: Vec<ReadRec> = Vec::new();
        for r in self.reads.iter().filter(|r| r.seq >= seq) {
            if !out.iter().any(|o| o.fd == r.fd && o.ino == r.ino) {
                out.push(r.clone());
            }
        }
        out
    }

    pub fn handle(&mut self, w: Wait) {
        match w {
            Wait::None => {}
            Wait::Exited(pid, code) => self.on_gone(pid, Some(code), None),
            Wait::Signaled(pid, sig) => self.on_gone(pid, None, Some(sig)),
            Wait::Stopped(pid, sig, ev) => self.on_stop(pid, sig, ev),
        }
    }

    fn on_gone(&mut self, pid: i32, code: Option<i32>, sig: Option<i32>) {
        if let Some(parent) = self.dying.remove(&pid) {
            if self.attach && parent == self.live {
                self.reap.push(pid);
            }
            return;
        }
        if let Some(i) = self.snaps.iter().position(|s| s.pid == pid) {
            self.snaps.remove(i);
            self.log(&format!("snapshot pid {} disappeared", pid));
            return;
        }
        if self.foreign.remove(&pid) {
            return;
        }
        if !self.live_tids.remove(&pid) {
            return;
        }
        if pid != self.live {
            return;
        }
        for t in self.live_tids.drain() {
            let _ = sys::wait(t, true);
        }
        match (code, sig) {
            (_, Some(s)) if is_fatal(s) && !self.stopping => {
                let c = Crash {
                    sig: s,
                    code: 0,
                    addr: 0,
                    ip: 0,
                    place: "unknown (died before undying saw the signal)".into(),
                };
                self.rescue(Some(c), Vec::new(), 1);
            }
            (Some(c), _) => {
                self.log(&format!("server pid {} exited with status {}", pid, c));
                self.exit_code = Some(c);
            }
            (_, Some(s)) => {
                self.log(&format!("server pid {} was killed by {}", pid, sys::sig_name(s)));
                self.exit_code = Some(128 + s);
            }
            _ => self.exit_code = Some(1),
        }
    }

    fn on_stop(&mut self, pid: i32, sig: i32, ev: i32) {
        if self.live_tids.contains(&pid) {
            self.on_live_stop(pid, sig, ev);
            return;
        }
        if self.foreign.contains(&pid) {
            self.on_foreign_stop(pid, sig, ev);
            return;
        }
        if self.snaps.iter().any(|s| s.pid == pid) || self.dying.contains_key(&pid) {
            return;
        }
        match self.expected.remove(&pid) {
            Some(NewRole::Thread) => {
                self.live_tids.insert(pid);
                self.resume(pid, 0);
            }
            Some(NewRole::Foreign) => self.adopt_foreign(pid),
            None => {
                self.pending.insert(pid, (sig, ev));
            }
        }
    }

    fn adopt_foreign(&mut self, pid: i32) {
        if self.cfg.seccomp {
            self.foreign.insert(pid);
            let _ = sys::cont(pid, 0);
        } else {
            let _ = sys::detach(pid, 0);
        }
    }

    fn on_foreign_stop(&mut self, pid: i32, sig: i32, ev: i32) {
        match ev {
            0 if sig == SYSGOOD => {
                let _ = sys::cont(pid, 0);
            }
            0 => {
                let _ = sys::cont(pid, sig);
            }
            sys::EV_FORK | sys::EV_VFORK | sys::EV_CLONE => {
                if let Ok(n) = sys::event_msg(pid) {
                    self.note_new(n as i32, NewRole::Foreign);
                }
                let _ = sys::cont(pid, 0);
            }
            sys::EV_STOP if is_stop_sig(sig) => {
                let _ = sys::listen(pid);
            }
            _ => {
                let _ = sys::cont(pid, 0);
            }
        }
    }

    fn note_new(&mut self, n: i32, role: NewRole) {
        if self.pending.remove(&n).is_some() {
            match role {
                NewRole::Thread => {
                    self.live_tids.insert(n);
                    self.resume(n, 0);
                }
                NewRole::Foreign => self.adopt_foreign(n),
            }
        } else {
            self.expected.insert(n, role);
        }
    }

    fn on_live_stop(&mut self, tid: i32, sig: i32, ev: i32) {
        if ev == 0 && sig == SYSGOOD || ev == sys::EV_SECCOMP {
            if let Ok(info) = sys::syscall_info(tid) {
                if info.op == sys::SysOp::Entry || info.op == sys::SysOp::Seccomp {
                    if !self.on_entry(tid, info.nr, info.args) {
                        return;
                    }
                }
            }
            if self.live_tids.contains(&tid) {
                self.resume(tid, 0);
            }
            return;
        }
        match ev {
            0 => {
                if is_fatal(sig) && !self.stopping {
                    self.on_crash(tid, sig);
                } else {
                    self.resume(tid, sig);
                }
            }
            sys::EV_FORK | sys::EV_VFORK | sys::EV_CLONE => {
                let n = sys::event_msg(tid).unwrap_or(0) as i32;
                let thread = ev == sys::EV_CLONE && procfs::tgid_of(n) == Some(self.live);
                if thread {
                    if !self.cfg.allow_threads {
                        self.refuse_threads(n);
                        return;
                    }
                    self.note_new(n, NewRole::Thread);
                } else if n > 0 {
                    self.note_new(n, NewRole::Foreign);
                }
                self.resume(tid, 0);
            }
            sys::EV_EXEC => {
                let old: Vec<i32> = self.live_tids.iter().copied().filter(|t| *t != self.live).collect();
                for t in old {
                    self.live_tids.remove(&t);
                }
                self.live_tids.insert(self.live);
                let n = self.snaps.len();
                self.retire_all();
                if n > 0 {
                    self.log("server called exec; dropped snapshots of the old program");
                }
                let live = self.live;
                self.set_new_live(live);
                self.resume(self.live, 0);
            }
            sys::EV_STOP => {
                if is_stop_sig(sig) {
                    let _ = sys::listen(tid);
                } else {
                    self.resume(tid, 0);
                }
            }
            _ => self.resume(tid, 0),
        }
    }

    fn refuse_threads(&mut self, tid: i32) {
        self.log(&format!(
            "server pid {} started a second thread (tid {}). undying snapshots with fork(), which copies only the calling thread, so it fits single-threaded event-loop servers. If the extra threads only sit idle (for example redis background threads), run with --allow-threads. Stopping the server.",
            self.live, tid
        ));
        self.stopping = true;
        self.exit_code = Some(3);
        self.live_tids.insert(tid);
        self.expected.remove(&tid);
        self.pending.remove(&tid);
        self.kill_live();
    }

    fn on_entry(&mut self, tid: i32, nr: i64, args: [u64; 6]) -> bool {
        let class = seccomp::classify(nr);
        if class == Class::Other {
            return true;
        }
        if let Some(&(snr, a0)) = self.skip.get(&tid) {
            self.skip.remove(&tid);
            if snr == nr && a0 == args[0] {
                return true;
            }
        }
        self.seq += 1;
        let seq = self.seq;
        match class {
            Class::Wait => {
                if seccomp::is_epoll_wait(nr) {
                    self.epfds.insert(args[0] as i32);
                    self.last_wait_seq = seq;
                }
                self.maybe_snapshot(tid, seq, nr, args[0])
            }
            Class::Accept => {
                let ok = self.maybe_snapshot(tid, seq, nr, args[0]);
                self.consumed = true;
                self.fresh_after_newest = true;
                ok
            }
            Class::Read => {
                let fd = args[0] as i32;
                if let Some(FdKind::Socket(ino)) = procfs::fd_kind(self.live, fd) {
                    let ok = self.maybe_snapshot(tid, seq, nr, args[0]);
                    self.reads.push_back(ReadRec { seq, fd, ino });
                    if !self.chain_victims.contains(&ino) {
                        self.consumed = true;
                        self.fresh_after_newest = true;
                    }
                    ok
                } else {
                    true
                }
            }
            Class::Other => true,
        }
    }

    fn maybe_snapshot(&mut self, tid: i32, seq: u64, nr: i64, a0: u64) -> bool {
        if !self.consumed || tid != self.live {
            return true;
        }
        if !self.next_post_restore
            && !self.cfg.interval.is_zero()
            && self.last_snap.elapsed() < self.cfg.interval
        {
            return true;
        }
        if self.live_tids.len() > 1 {
            let others: Vec<i32> = self.live_tids.iter().copied().filter(|t| *t != tid).collect();
            if !others.iter().all(|t| procfs::thread_idle(self.live, *t)) {
                self.stats.skipped_busy_threads += 1;
                return true;
            }
            self.orig_threads = self.orig_threads.max(self.live_tids.len());
        }
        match self.take_snapshot(tid, seq, nr, a0) {
            Ok(()) => {
                self.consumed = false;
                self.fresh_after_newest = false;
                true
            }
            Err(e) => {
                if self.live_tids.contains(&tid) {
                    self.log(&format!("snapshot failed: {}", e));
                    true
                } else {
                    false
                }
            }
        }
    }

    fn tcb_tid_addr(&mut self, tid: i32, regs: &Regs) -> u64 {
        if let Some(a) = self.tcb_addr {
            return a;
        }
        let mut found = 0;
        if regs.fs_base != 0 {
            for off in [0x2d0u64, 0x30, 0x38, 0x28] {
                let mut b = [0u8; 4];
                if sys::read_mem(tid, regs.fs_base + off, &mut b).is_ok()
                    && i32::from_le_bytes(b) == tid
                {
                    found = regs.fs_base + off;
                    break;
                }
            }
        }
        self.tcb_addr = Some(found);
        found
    }

    fn sync_wait(&mut self, pid: i32) -> io::Result<Wait> {
        let w = sys::wait(pid, false)?;
        match w {
            Wait::Exited(..) | Wait::Signaled(..) => {
                self.backlog.push_back(w);
                Err(io::Error::other(format!("process {} exited", pid)))
            }
            w => Ok(w),
        }
    }

    fn take_snapshot(&mut self, tid: i32, seq: u64, nr: i64, a0: u64) -> io::Result<()> {
        let t0 = Instant::now();
        let regs = sys::get_regs(tid)?;
        let mut epolls = Vec::new();
        let fds: Vec<i32> = self.epfds.iter().copied().collect();
        for fd in fds {
            match procfs::epoll_state(self.live, fd) {
                Some(s) => epolls.push(s),
                None => {
                    self.epfds.remove(&fd);
                }
            }
        }
        let ctid = self.tcb_tid_addr(tid, &regs);
        let mut flags = if self.attach { 0 } else { (libc::CLONE_PARENT | libc::SIGCHLD) as u64 };
        if ctid != 0 {
            flags |= libc::CLONE_CHILD_SETTID as u64;
        }
        let mut r = regs;
        r.orig_rax = seccomp::NR_CLONE as u64;
        r.rdi = flags;
        r.rsi = 0;
        r.rdx = 0;
        r.r10 = ctid;
        r.r8 = 0;
        sys::set_regs(tid, &r)?;
        sys::syscall(tid, 0)?;
        let mut child = 0i32;
        let mut deferred = Vec::new();
        let rval;
        loop {
            match self.sync_wait(tid)? {
                Wait::Stopped(_, s, 0) if s == SYSGOOD => {
                    let info = sys::syscall_info(tid)?;
                    if info.op == sys::SysOp::Exit {
                        rval = info.rval;
                        break;
                    }
                    sys::syscall(tid, 0)?;
                }
                Wait::Stopped(_, _, ev) if ev == sys::EV_FORK || ev == sys::EV_VFORK || ev == sys::EV_CLONE => {
                    child = sys::event_msg(tid)? as i32;
                    sys::syscall(tid, 0)?;
                }
                Wait::Stopped(_, s, 0) => {
                    deferred.push(s);
                    sys::syscall(tid, 0)?;
                }
                _ => {
                    sys::syscall(tid, 0)?;
                }
            }
        }
        let mut back = regs;
        back.rip -= 2;
        back.rax = regs.orig_rax;
        self.last_insn = Some(back.rip);
        let queued: Vec<i32> = self.reap.drain(..).collect();
        for z in queued {
            let _ = self.inject(tid, back.rip, NR_WAIT4, &[z as u64, 0, (libc::__WALL | libc::WNOHANG) as u64, 0]);
        }
        sys::set_regs(tid, &back)?;
        self.skip.insert(tid, (nr, a0));
        for s in deferred {
            unsafe { libc::syscall(libc::SYS_tgkill, self.live, tid, s) };
        }
        if rval < 0 {
            return Err(io::Error::from_raw_os_error((-rval) as i32));
        }
        if child == 0 {
            child = rval as i32;
        }
        loop {
            match sys::wait(child, false)? {
                Wait::Stopped(..) => break,
                _ => return Err(io::Error::other("snapshot died at birth")),
            }
        }
        if self.attach {
            let _ = sys::set_options(child, self.opts() | libc::PTRACE_O_EXITKILL as i64);
        }
        let pgid = unsafe { libc::getpgid(self.live) };
        if !self.attach {
            unsafe { libc::setpgid(child, child) };
        }
        let mut sregs = back;
        sregs.orig_rax = u64::MAX;
        self.snap_id += 1;
        self.snaps.push_back(Snapshot {
            pid: child,
            regs: sregs,
            seq,
            taken: Instant::now(),
            epolls,
            pgid,
            post_restore: self.next_post_restore,
            id: self.snap_id,
            parent: if self.attach { self.live } else { 0 },
            stub: self.stub,
        });
        self.next_post_restore = false;
        self.last_snap = Instant::now();
        while self.snaps.len() > self.cfg.keep.max(1) {
            let s = self.snaps.pop_front().unwrap();
            self.retire(s);
        }
        if let Some(oldest) = self.snaps.front() {
            let min = oldest.seq;
            while self.reads.front().map(|r| r.seq < min).unwrap_or(false) {
                self.reads.pop_front();
            }
        }
        while self.chain_victims.len() > 256 {
            self.chain_victims.pop_front();
        }
        self.restarts_in_row = 0;
        self.stats.snapshots += 1;
        self.stats.snap_ns += t0.elapsed().as_nanos();
        self.stats.recent_ns.push_back(t0.elapsed().as_nanos() as u64);
        if self.stats.recent_ns.len() > 200 {
            self.stats.recent_ns.pop_front();
        }
        Ok(())
    }

    fn retire(&mut self, s: Snapshot) {
        sys::kill(s.pid, libc::SIGKILL);
        self.dying.insert(s.pid, s.parent);
    }

    fn retire_all(&mut self) {
        while let Some(s) = self.snaps.pop_front() {
            self.retire(s);
        }
    }

    fn on_crash(&mut self, tid: i32, sig: i32) {
        let si = sys::siginfo(tid).ok();
        let regs = sys::get_regs(tid).ok();
        let ip = regs.map(|r| r.rip).unwrap_or(0);
        let c = Crash {
            sig,
            code: si.map(|s| s.si_code).unwrap_or(0),
            addr: si.as_ref().map(sys::si_addr).unwrap_or(0),
            ip,
            place: procfs::symbolize(self.live, ip),
        };
        let peers = self.absent_peers();
        self.kill_live_async();
        self.rescue(Some(c), peers, 1);
    }

    fn absent_peers(&self) -> Vec<(i32, String)> {
        let s = match self.snaps.back() {
            Some(s) => s,
            None => return Vec::new(),
        };
        let live = self.live;
        self.push_reads_since(s.seq)
            .iter()
            .filter(|r| procfs::fd_kind(s.pid, r.fd) != Some(FdKind::Socket(r.ino)))
            .map(|r| (r.fd, procfs::peer_of(live, r.ino).unwrap_or_else(|| "unknown peer".into())))
            .collect()
    }

    fn kill_live_async(&mut self) {
        sys::kill(self.live, libc::SIGKILL);
        for t in self.live_tids.drain() {
            self.dying.insert(t, 0);
        }
        self.skip.clear();
    }

    fn kill_live(&mut self) {
        sys::kill(self.live, libc::SIGKILL);
        let mut tids: Vec<i32> = self.live_tids.drain().collect();
        tids.sort_by_key(|t| *t == self.live);
        for t in tids {
            loop {
                match sys::wait(t, false) {
                    Ok(Wait::Exited(..)) | Ok(Wait::Signaled(..)) | Err(_) => break,
                    _ => {}
                }
            }
        }
        self.skip.clear();
    }

    fn rescue(&mut self, crash: Option<Crash>, peers: Vec<(i32, String)>, steps: usize) {
        let t0 = Instant::now();
        let old_pid = self.live;
        let mut escalated = false;
        let mut discard = steps.saturating_sub(1);
        loop {
            let mut s = match self.snaps.pop_back() {
                Some(s) => s,
                None => {
                    self.restart(&crash, old_pid);
                    return;
                }
            };
            if discard > 0 {
                discard -= 1;
                self.retire(s);
                continue;
            }
            if crash.is_some() && !self.fresh_after_newest && s.post_restore {
                self.retire(s);
                escalated = true;
                self.stats.escalations += 1;
                s = match self.snaps.pop_back() {
                    Some(s) => s,
                    None => {
                        self.restart(&crash, old_pid);
                        return;
                    }
                };
            }
            let victims = self.push_reads_since(s.seq);
            let age = s.taken.elapsed();
            let sid = s.id;
            let spid = s.pid;
            match self.restore(s, &victims) {
                Ok(dropped) => {
                    let us = t0.elapsed().as_micros() as u64;
                    self.report(&crash, old_pid, spid, sid, age, &dropped, &peers, us, escalated);
                    return;
                }
                Err(e) => {
                    self.log(&format!("snapshot #{} (pid {}) could not be restored: {}; trying an older one", sid, spid, e));
                    escalated = true;
                    if self.dying.contains_key(&spid) {
                        continue;
                    }
                    sys::kill(spid, libc::SIGKILL);
                    self.dying.insert(spid, 0);
                }
            }
        }
    }

    fn inject(&mut self, pid: i32, insn: u64, nr: i64, args: &[u64]) -> io::Result<i64> {
        let mut r = sys::get_regs(pid)?;
        r.rip = insn;
        r.rax = nr as u64;
        r.orig_rax = u64::MAX;
        let a = |i: usize| args.get(i).copied().unwrap_or(0);
        r.rdi = a(0);
        r.rsi = a(1);
        r.rdx = a(2);
        r.r10 = a(3);
        r.r8 = a(4);
        r.r9 = a(5);
        sys::set_regs(pid, &r)?;
        sys::syscall(pid, 0)?;
        loop {
            match self.sync_wait(pid)? {
                Wait::Stopped(_, s, 0) if s == SYSGOOD => {
                    let info = sys::syscall_info(pid)?;
                    if info.op == sys::SysOp::Exit {
                        return Ok(info.rval);
                    }
                    sys::syscall(pid, 0)?;
                }
                _ => sys::syscall(pid, 0)?,
            }
        }
    }

    fn restore(&mut self, s: Snapshot, victims: &[ReadRec]) -> io::Result<Vec<(ReadRec, String)>> {
        let pid = s.pid;
        if !self.attach {
            unsafe {
                if libc::getpgid(pid) != s.pgid {
                    libc::setpgid(pid, s.pgid);
                }
            }
        } else {
            let _ = sys::set_options(pid, self.opts());
        }
        let present: Vec<ReadRec> = victims
            .iter()
            .filter(|v| procfs::fd_kind(pid, v.fd) == Some(FdKind::Socket(v.ino)))
            .cloned()
            .collect();
        let rebuild = self.last_wait_seq >= s.seq
            || s.epolls.iter().any(|ep| match procfs::epoll_state(pid, ep.fd) {
                Some(now) => !same_regs(&now.regs, &ep.regs),
                None => true,
            });
        let mut stub_addr = s.stub;
        let dropped = match self.restore_stub(&s, &present, rebuild, &mut stub_addr) {
            Ok(d) => d,
            Err(e) => {
                if !self.live_ok(pid) {
                    return Err(e);
                }
                self.restore_slow(&s, &present, rebuild)?
            }
        };
        for (v, _) in &dropped {
            self.chain_victims.push_back(v.ino);
        }
        sys::set_regs(pid, &s.regs)?;
        self.live = pid;
        self.live_tids.clear();
        self.live_tids.insert(pid);
        self.skip.clear();
        self.stub = stub_addr;
        self.consumed = true;
        self.fresh_after_newest = false;
        self.next_post_restore = true;
        self.epfds = s.epolls.iter().map(|e| e.fd).collect();
        if self.orig_threads > 1 && !self.warned_threads {
            self.warned_threads = true;
            self.log(&format!(
                "note: the restored process has 1 thread; the original had {}. Idle helper threads are not recreated.",
                self.orig_threads
            ));
        }
        self.resume(pid, 0);
        Ok(dropped)
    }

    fn live_ok(&self, pid: i32) -> bool {
        std::path::Path::new(&format!("/proc/{}/stat", pid)).exists()
    }

    fn run_stub(&mut self, pid: i32, st: &mut Stub) -> io::Result<()> {
        let end = st.finish();
        sys::write_mem_force(pid, st.base, &st.code)?;
        if !st.data.is_empty() {
            sys::write_mem_force(pid, st.base + stub::CODE_MAX as u64, &st.data)?;
        }
        let mut r = sys::get_regs(pid)?;
        r.rip = st.base;
        r.orig_rax = u64::MAX;
        sys::set_regs(pid, &r)?;
        sys::cont(pid, 0)?;
        loop {
            match self.sync_wait(pid)? {
                Wait::Stopped(_, libc::SIGTRAP, 0) => {
                    if sys::get_regs(pid)?.rip == end {
                        return Ok(());
                    }
                    sys::cont(pid, 0)?;
                }
                _ => sys::cont(pid, 0)?,
            }
        }
    }

    fn restore_stub(
        &mut self,
        s: &Snapshot,
        present: &[ReadRec],
        rebuild: bool,
        stub_addr: &mut Option<u64>,
    ) -> io::Result<Vec<(ReadRec, String)>> {
        let pid = s.pid;
        let scratch = (s.regs.rsp - 8192) & !0xf;
        sys::write_mem(pid, scratch, &[0u8; 4096])?;
        let base = match *stub_addr {
            Some(b) => b,
            None => {
                let m = self.inject(pid, s.regs.rip, NR_MMAP, &[0, stub::PAGE, 5, 0x22, u64::MAX, 0])?;
                if m < 0 {
                    return Err(io::Error::from_raw_os_error((-m) as i32));
                }
                *stub_addr = Some(m as u64);
                m as u64
            }
        };
        let mut info: Vec<(ReadRec, i32, String)> = Vec::new();
        for chunk in present.chunks(16) {
            let mut st = Stub::new(base);
            let mut pre = vec![0u8; 4096];
            for (i, v) in chunk.iter().enumerate() {
                let t = scratch + (i * 16) as u64;
                pre[i * 16 + 8..i * 16 + 12].copy_from_slice(&4i32.to_le_bytes());
                let addr = scratch + 256 + (i * 128) as u64;
                let alen = scratch + 2560 + (i * 8) as u64;
                pre[2560 + i * 8..2560 + i * 8 + 4].copy_from_slice(&128i32.to_le_bytes());
                st.syscall(NR_GETSOCKOPT, &[Arg::Imm(v.fd as u64), Arg::Imm(libc::SOL_SOCKET as u64), Arg::Imm(libc::SO_TYPE as u64), Arg::Imm(t), Arg::Imm(t + 8)]);
                st.syscall(NR_GETPEERNAME, &[Arg::Imm(v.fd as u64), Arg::Imm(addr), Arg::Imm(alen)]);
                st.store_result(scratch + 3072 + (i * 8) as u64);
            }
            sys::write_mem(pid, scratch, &pre)?;
            self.run_stub(pid, &mut st)?;
            let mut out = vec![0u8; 4096];
            sys::read_mem(pid, scratch, &mut out)?;
            for (i, v) in chunk.iter().enumerate() {
                let ty = i32::from_le_bytes(out[i * 16..i * 16 + 4].try_into().unwrap());
                let rc = i64::from_le_bytes(out[3072 + i * 8..3072 + i * 8 + 8].try_into().unwrap());
                let peer = if rc >= 0 {
                    sockaddr_str(&out[256 + i * 128..256 + i * 128 + 128])
                } else {
                    "unknown peer".into()
                };
                info.push((v.clone(), ty, peer));
            }
        }
        let mut st = Stub::new(base);
        let mut linger = 0u64;
        let need = Stub::SYSCALL_SIZE * 2 + Stub::STORE_SIZE + 3;
        if rebuild {
            for ep in &s.epolls {
                let regs: Vec<&procfs::EpollReg> = ep
                    .regs
                    .iter()
                    .filter(|r| procfs::fd_ino(pid, r.tfd) == Some(r.ino))
                    .collect();
                if !st.room(need, 0) {
                    self.run_stub(pid, &mut st)?;
                    st = Stub::new(base);
                    linger = 0;
                }
                let cl = if ep.cloexec { libc::EPOLL_CLOEXEC as u64 } else { 0 };
                st.syscall(NR_EPOLL_CREATE1, &[Arg::Imm(cl)]);
                st.save_result();
                for r in regs {
                    if !st.room(need, 32) {
                        self.run_stub(pid, &mut st)?;
                        st = Stub::new(base);
                        linger = 0;
                    }
                    let mut b = [0u8; 12];
                    b[..4].copy_from_slice(&r.events.to_le_bytes());
                    b[4..].copy_from_slice(&r.data.to_le_bytes());
                    let ev = st.konst(&b);
                    st.syscall(NR_EPOLL_CTL, &[Arg::Saved, Arg::Imm(1), Arg::Imm(r.tfd as u64), Arg::Imm(ev)]);
                }
                if !st.room(need * 2, 0) {
                    self.run_stub(pid, &mut st)?;
                    st = Stub::new(base);
                    linger = 0;
                }
                let fl = if ep.cloexec { libc::O_CLOEXEC as u64 } else { 0 };
                st.syscall(NR_DUP3, &[Arg::Saved, Arg::Imm(ep.fd as u64), Arg::Imm(fl)]);
                st.syscall(NR_CLOSE, &[Arg::Saved]);
            }
        }
        let mut dropped = Vec::new();
        for (v, ty, peer) in info {
            if ty != libc::SOCK_STREAM && ty != libc::SOCK_SEQPACKET {
                continue;
            }
            if !st.room(need * 2, 32) {
                self.run_stub(pid, &mut st)?;
                st = Stub::new(base);
                linger = 0;
            }
            if linger == 0 {
                linger = st.konst(&[1, 0, 0, 0, 0, 0, 0, 0]);
            }
            st.syscall(NR_SETSOCKOPT, &[Arg::Imm(v.fd as u64), Arg::Imm(libc::SOL_SOCKET as u64), Arg::Imm(libc::SO_LINGER as u64), Arg::Imm(linger), Arg::Imm(8)]);
            st.syscall(NR_SHUTDOWN, &[Arg::Imm(v.fd as u64), Arg::Imm(libc::SHUT_RDWR as u64)]);
            dropped.push((v, peer));
        }
        if !st.is_empty() {
            self.run_stub(pid, &mut st)?;
        }
        Ok(dropped)
    }

    fn restore_slow(&mut self, s: &Snapshot, present: &[ReadRec], rebuild: bool) -> io::Result<Vec<(ReadRec, String)>> {
        let pid = s.pid;
        let insn = s.regs.rip;
        let m = self.inject(pid, insn, NR_MMAP, &[0, 4096, 3, 0x22, u64::MAX, 0])?;
        if m < 0 {
            return Err(io::Error::from_raw_os_error((-m) as i32));
        }
        let scratch = m as u64;
        for ep in s.epolls.iter().filter(|_| rebuild) {
            let cl = if ep.cloexec { libc::EPOLL_CLOEXEC as u64 } else { 0 };
            let nfd = self.inject(pid, insn, NR_EPOLL_CREATE1, &[cl])?;
            if nfd < 0 {
                return Err(io::Error::from_raw_os_error((-nfd) as i32));
            }
            for reg in &ep.regs {
                if procfs::fd_ino(pid, reg.tfd) != Some(reg.ino) {
                    continue;
                }
                let mut b = [0u8; 12];
                b[..4].copy_from_slice(&reg.events.to_le_bytes());
                b[4..].copy_from_slice(&reg.data.to_le_bytes());
                sys::write_mem(pid, scratch, &b)?;
                self.inject(pid, insn, NR_EPOLL_CTL, &[nfd as u64, 1, reg.tfd as u64, scratch])?;
            }
            let fl = if ep.cloexec { libc::O_CLOEXEC as u64 } else { 0 };
            self.inject(pid, insn, NR_DUP3, &[nfd as u64, ep.fd as u64, fl])?;
            self.inject(pid, insn, NR_CLOSE, &[nfd as u64])?;
        }
        let mut dropped = Vec::new();
        for v in present {
            let ty = self.getsockopt(pid, insn, scratch, v.fd, libc::SO_TYPE)?;
            if ty == libc::SOCK_STREAM || ty == libc::SOCK_SEQPACKET {
                let mut b = [0u8; 8];
                b[..4].copy_from_slice(&1i32.to_le_bytes());
                sys::write_mem(pid, scratch, &b)?;
                self.inject(pid, insn, NR_SETSOCKOPT, &[v.fd as u64, libc::SOL_SOCKET as u64, libc::SO_LINGER as u64, scratch, 8])?;
                let peer = self.peername(pid, insn, scratch, v.fd)?;
                self.inject(pid, insn, NR_SHUTDOWN, &[v.fd as u64, libc::SHUT_RDWR as u64])?;
                dropped.push((v.clone(), peer));
            }
        }
        self.inject(pid, insn, NR_MUNMAP, &[scratch, 4096])?;
        Ok(dropped)
    }

    fn peername(&mut self, pid: i32, insn: u64, scratch: u64, fd: i32) -> io::Result<String> {
        let mut b = [0u8; 136];
        b[128..132].copy_from_slice(&128i32.to_le_bytes());
        sys::write_mem(pid, scratch, &b)?;
        let r = self.inject(pid, insn, NR_GETPEERNAME, &[fd as u64, scratch, scratch + 128])?;
        if r < 0 {
            return Ok("unknown peer".into());
        }
        sys::read_mem(pid, scratch, &mut b[..128])?;
        Ok(sockaddr_str(&b[..128]))
    }

    fn getsockopt(&mut self, pid: i32, insn: u64, scratch: u64, fd: i32, opt: i32) -> io::Result<i32> {
        let mut b = [0u8; 16];
        b[8..12].copy_from_slice(&4i32.to_le_bytes());
        sys::write_mem(pid, scratch, &b)?;
        let r = self.inject(pid, insn, NR_GETSOCKOPT, &[fd as u64, libc::SOL_SOCKET as u64, opt as u64, scratch, scratch + 8])?;
        if r < 0 {
            return Ok(-1);
        }
        let mut o = [0u8; 4];
        sys::read_mem(pid, scratch, &mut o)?;
        Ok(i32::from_le_bytes(o))
    }

    #[allow(clippy::too_many_arguments)]
    fn report(
        &mut self,
        crash: &Option<Crash>,
        old_pid: i32,
        new_pid: i32,
        sid: u64,
        age: Duration,
        dropped: &[(ReadRec, String)],
        peers: &[(i32, String)],
        us: u64,
        escalated: bool,
    ) {
        let drop_desc: Vec<String> = dropped.iter().map(|(d, p)| format!("{} (fd {})", p, d.fd)).collect();
        let gone: Vec<String> = peers
            .iter()
            .filter(|(fd, _)| !dropped.iter().any(|(d, _)| d.fd == *fd))
            .map(|(fd, p)| format!("{} (fd {}, closed with the dead process)", p, fd))
            .collect();
        let mut all = drop_desc.clone();
        all.extend(gone);
        let who = if all.is_empty() {
            "no connection was being read".to_string()
        } else {
            format!("dropped {}", all.join(", "))
        };
        self.stats.recoveries_us.push(us);
        for p in &all {
            let ip = p.split(' ').next().unwrap_or("").rsplit_once(':').map(|x| x.0).unwrap_or(p).to_string();
            *self.stats.by_peer.entry(ip).or_insert(0) += 1;
        }
        let age_us = age.as_micros() as u64;
        match crash {
            Some(c) => {
                self.stats.rescues += 1;
                *self.stats.by_signal.entry(sys::sig_name(c.sig)).or_insert(0) += 1;
                let code = sys::si_code_name(c.sig, c.code);
                let at = if c.sig == libc::SIGABRT {
                    String::new()
                } else {
                    format!(" at addr 0x{:x}", c.addr)
                };
                self.log(&format!(
                    "rescue #{}: pid {} died of {}{}{}, ip 0x{:x} ({}); {}; rolled back to snapshot #{} ({} old){}; now pid {}; recovered in {}",
                    self.stats.rescues,
                    old_pid,
                    sys::sig_name(c.sig),
                    if code.is_empty() { String::new() } else { format!(" ({})", code) },
                    at,
                    c.ip,
                    c.place,
                    who,
                    sid,
                    fmt_dur(age_us),
                    if escalated { ", escalated past a snapshot that kept crashing" } else { "" },
                    new_pid,
                    fmt_dur(us)
                ));
                let dj: Vec<String> = all.iter().map(|d| jstr(d)).collect();
                let j = format!(
                    "{{\"event\":\"rescue\",\"n\":{},\"pid\":{},\"new_pid\":{},\"signal\":{},\"code\":{},\"addr\":\"0x{:x}\",\"ip\":\"0x{:x}\",\"where\":{},\"dropped\":[{}],\"snapshot\":{},\"snapshot_age_us\":{},\"recovery_us\":{},\"escalated\":{}}}",
                    self.stats.rescues,
                    old_pid,
                    new_pid,
                    jstr(&sys::sig_name(c.sig)),
                    jstr(code),
                    c.addr,
                    c.ip,
                    jstr(&c.place),
                    dj.join(","),
                    sid,
                    age_us,
                    us,
                    escalated
                );
                self.event(j);
            }
            None => {
                self.stats.rewinds += 1;
                self.log(&format!(
                    "rewind: pid {} rolled back to snapshot #{} ({} old); {}; now pid {}",
                    old_pid,
                    sid,
                    fmt_dur(age_us),
                    who,
                    new_pid
                ));
                let dj: Vec<String> = all.iter().map(|d| jstr(d)).collect();
                let j = format!(
                    "{{\"event\":\"rewind\",\"pid\":{},\"new_pid\":{},\"snapshot\":{},\"snapshot_age_us\":{},\"dropped\":[{}]}}",
                    old_pid, new_pid, sid, age_us, dj.join(",")
                );
                self.event(j);
            }
        }
    }

    fn restart(&mut self, crash: &Option<Crash>, old_pid: i32) {
        self.retire_all();
        let dying: Vec<i32> = self.dying.keys().copied().collect();
        for pid in dying {
            loop {
                match sys::wait(pid, false) {
                    Ok(Wait::Exited(..)) | Ok(Wait::Signaled(..)) | Err(_) => break,
                    _ => {}
                }
            }
            self.dying.remove(&pid);
        }
        self.reap.clear();
        self.restarts_in_row += 1;
        if self.restarts_in_row > self.cfg.max_restarts {
            self.log(&format!(
                "giving up: {} restarts in a row without the server reaching a snapshot point",
                self.restarts_in_row - 1
            ));
            self.exit_code = Some(1);
            return;
        }
        self.stats.restarts += 1;
        if let Some(c) = crash {
            *self.stats.by_signal.entry(sys::sig_name(c.sig)).or_insert(0) += 1;
        }
        let why = match crash {
            Some(c) => format!("pid {} died of {} at ip 0x{:x} ({})", old_pid, sys::sig_name(c.sig), c.ip, c.place),
            None => format!("pid {} rewound", old_pid),
        };
        let was_attach = self.attach;
        match self.spawn() {
            Ok(()) => {
                self.log(&format!(
                    "{}; no usable snapshot left, restarted from scratch (in-memory state lost); now pid {}{}",
                    why,
                    self.live,
                    if was_attach { " (started from the command line captured at attach time)" } else { "" }
                ));
                let j = format!(
                    "{{\"event\":\"restart\",\"pid\":{},\"new_pid\":{},\"reason\":{}}}",
                    old_pid,
                    self.live,
                    jstr(&why)
                );
                self.event(j);
            }
            Err(e) => {
                self.log(&format!("{}; restart failed: {}", why, e));
                self.exit_code = Some(1);
            }
        }
    }

    pub fn rewind(&mut self, steps: usize, age_ms: Option<u64>) -> String {
        if self.snaps.is_empty() {
            return "error: no snapshot available\n".into();
        }
        let steps = match age_ms {
            Some(ms) => match self
                .snaps
                .iter()
                .rev()
                .position(|s| s.taken.elapsed() >= Duration::from_millis(ms))
            {
                Some(i) => i + 1,
                None => return format!("error: no snapshot is {} ms old; the oldest is {} old\n", ms, fmt_dur(self.snaps[0].taken.elapsed().as_micros() as u64)),
            },
            None => steps,
        };
        if steps == 0 || steps > self.snaps.len() {
            return format!("error: steps must be between 1 and {}\n", self.snaps.len());
        }
        let peers = self.absent_peers();
        let old = self.live;
        for t in self.live_tids.clone() {
            let _ = sys::interrupt(t);
        }
        self.kill_live();
        self.rescue(None, peers, steps);
        format!("ok: pid {} rolled back {} snapshot(s); now pid {}\n", old, steps, self.live)
    }

    pub fn status(&self) -> String {
        let mut o = String::new();
        let mode = if self.attach { "attach" } else { "launch" };
        let engine = if self.cfg.seccomp { "seccomp filter" } else { "ptrace syscall stops" };
        o.push_str(&format!("undying pid {} ({} mode, {})\n", std::process::id(), mode, engine));
        o.push_str(&format!("server pid {} ({}), rss {} kB\n", self.live, procfs::comm(self.live), procfs::rss_kb(self.live)));
        o.push_str(&format!("uptime {:.1} s\n", self.started.elapsed().as_secs_f64()));
        let mem: u64 = self.snaps.iter().map(|s| procfs::private_dirty_kb(s.pid)).sum();
        o.push_str(&format!("snapshots kept {} of {} (private dirty memory {} kB)\n", self.snaps.len(), self.cfg.keep, mem));
        for s in self.snaps.iter().rev() {
            o.push_str(&format!(
                "  #{} pid {} taken {} ago{}\n",
                s.id,
                s.pid,
                fmt_dur(s.taken.elapsed().as_micros() as u64),
                if s.post_restore { " (right after a rescue)" } else { "" }
            ));
        }
        let avg = if self.stats.snapshots > 0 {
            (self.stats.snap_ns / self.stats.snapshots as u128) as u64 / 1000
        } else {
            0
        };
        let recent = if self.stats.recent_ns.is_empty() {
            0
        } else {
            self.stats.recent_ns.iter().sum::<u64>() / self.stats.recent_ns.len() as u64 / 1000
        };
        o.push_str(&format!("snapshots taken {} (avg {} us each, last {}: avg {} us)\n", self.stats.snapshots, avg, self.stats.recent_ns.len(), recent));
        o.push_str(&format!(
            "rescues {}, rewinds {}, escalations {}, restarts from scratch {}\n",
            self.stats.rescues, self.stats.rewinds, self.stats.escalations, self.stats.restarts
        ));
        if !self.stats.recoveries_us.is_empty() {
            let mut v = self.stats.recoveries_us.clone();
            v.sort();
            let p = |q: f64| v[((v.len() - 1) as f64 * q) as usize];
            o.push_str(&format!(
                "recovery time p50 {} p99 {} max {}\n",
                fmt_dur(p(0.5)),
                fmt_dur(p(0.99)),
                fmt_dur(*v.last().unwrap())
            ));
        }
        for (k, v) in &self.stats.by_signal {
            o.push_str(&format!("  {}: {}\n", k, v));
        }
        if !self.stats.by_peer.is_empty() {
            o.push_str("dropped connections by peer:\n");
            for (k, v) in &self.stats.by_peer {
                o.push_str(&format!("  {}: {}\n", k, v));
            }
        }
        if self.stats.skipped_busy_threads > 0 {
            o.push_str(&format!("snapshots skipped because a helper thread was busy: {}\n", self.stats.skipped_busy_threads));
        }
        o
    }

    pub fn on_signal(&mut self, sig: i32, code: i32) {
        if self.attach {
            if matches!(sig, libc::SIGINT | libc::SIGTERM | libc::SIGHUP | libc::SIGQUIT) {
                self.detach_all();
                self.exit_code = Some(0);
            }
            return;
        }
        let from_kill = code == libc::SI_USER || code == libc::SI_QUEUE;
        match sig {
            libc::SIGINT | libc::SIGQUIT => {
                self.stopping = true;
                if from_kill {
                    sys::kill(self.live, sig);
                }
            }
            libc::SIGTERM => {
                self.stopping = true;
                sys::kill(self.live, sig);
            }
            libc::SIGHUP | libc::SIGUSR1 | libc::SIGUSR2 => {
                sys::kill(self.live, sig);
            }
            _ => {}
        }
    }

    fn detach_all(&mut self) {
        let live = self.live;
        let mut stopped: Vec<(i32, i32)> = Vec::new();
        let mut leader_entry = false;
        let tids: Vec<i32> = self.live_tids.iter().copied().collect();
        for t in tids {
            if sys::interrupt(t).is_err() {
                continue;
            }
            loop {
                match sys::wait(t, false) {
                    Ok(Wait::Stopped(_, sig, ev)) => {
                        let mut pass = 0;
                        if ev == 0 && sig != SYSGOOD {
                            pass = sig;
                        }
                        if ev == 0 && sig == SYSGOOD && t == live {
                            if let Ok(info) = sys::syscall_info(t) {
                                leader_entry = info.op == sys::SysOp::Entry;
                            }
                        }
                        stopped.push((t, pass));
                        break;
                    }
                    Ok(Wait::None) => {}
                    _ => break,
                }
            }
        }
        self.live_tids.clear();
        let snaps: Vec<Snapshot> = self.snaps.drain(..).collect();
        for s in &snaps {
            sys::kill(s.pid, libc::SIGKILL);
        }
        let mut zombies: Vec<i32> = self.reap.drain(..).collect();
        let mut waits: Vec<(i32, i32)> = snaps.iter().map(|s| (s.pid, s.parent)).collect();
        waits.extend(self.dying.drain());
        for (pid, parent) in waits {
            loop {
                match sys::wait(pid, false) {
                    Ok(Wait::Exited(..)) | Ok(Wait::Signaled(..)) | Err(_) => break,
                    _ => {}
                }
            }
            if parent == live {
                zombies.push(pid);
            }
        }
        if let (Some(insn), true) = (self.last_insn, !zombies.is_empty() && stopped.iter().any(|(t, _)| *t == live)) {
            if let Ok(mut saved) = sys::get_regs(live) {
                let mut ok = true;
                if leader_entry {
                    saved.rip -= 2;
                    saved.rax = saved.orig_rax;
                    let mut skip = saved;
                    skip.orig_rax = u64::MAX;
                    ok = sys::set_regs(live, &skip).is_ok() && sys::syscall(live, 0).is_ok();
                    if ok {
                        loop {
                            match sys::wait(live, false) {
                                Ok(Wait::Stopped(_, s, 0)) if s == SYSGOOD => break,
                                Ok(Wait::Stopped(..)) => {
                                    let _ = sys::syscall(live, 0);
                                }
                                _ => {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                    }
                    saved.orig_rax = u64::MAX;
                } else if (saved.orig_rax as i64) >= 0 {
                    match saved.rax as i64 {
                        -512 | -513 | -514 => {
                            saved.rax = saved.orig_rax;
                            saved.rip -= 2;
                        }
                        -516 => {
                            saved.rax = 219;
                            saved.rip -= 2;
                        }
                        _ => {}
                    }
                }
                if ok {
                    for z in &zombies {
                        let _ = self.inject(live, insn, NR_WAIT4, &[*z as u64, 0, (libc::__WALL | libc::WNOHANG) as u64, 0]);
                    }
                    let _ = sys::set_regs(live, &saved);
                }
            }
        }
        for (t, pass) in stopped {
            let _ = sys::detach(t, pass);
        }
        for f in self.foreign.drain().collect::<Vec<_>>() {
            let _ = sys::detach(f, 0);
        }
        self.log(&format!("detached from pid {}; it keeps running without undying", live));
    }

    pub fn cleanup(&mut self) {
        self.retire_all();
        let start = Instant::now();
        while !self.dying.is_empty() && start.elapsed() < Duration::from_secs(5) {
            match sys::wait(-1, false) {
                Ok(Wait::Exited(p, _)) | Ok(Wait::Signaled(p, _)) => {
                    self.dying.remove(&p);
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
    }

    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    pub fn take_backlog(&mut self) -> Option<Wait> {
        self.backlog.pop_front()
    }
}
