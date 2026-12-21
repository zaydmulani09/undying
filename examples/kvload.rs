use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const KINDS: [&str; 6] = ["hello", "len", "div", "check", "trap", "bus"];

fn poison_cmd(kind: &str) -> String {
    match kind {
        "hello" => format!("HELLO {}", "A".repeat(80)),
        "len" => "LEN no_such_key".into(),
        "div" => "DIV 7 0".into(),
        "check" => "CHECK no_such_key".into(),
        "trap" => "TRAP".into(),
        "bus" => "BUS".into(),
        k => k.to_string(),
    }
}

struct Conn {
    r: BufReader<TcpStream>,
    w: TcpStream,
}

impl Conn {
    fn open(port: u16) -> std::io::Result<Conn> {
        let s = TcpStream::connect(("127.0.0.1", port))?;
        s.set_nodelay(true)?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        Ok(Conn {
            r: BufReader::new(s.try_clone()?),
            w: s,
        })
    }
    fn call(&mut self, cmd: &str) -> std::io::Result<String> {
        self.w.write_all(format!("{}\n", cmd).as_bytes())?;
        let mut l = String::new();
        if self.r.read_line(&mut l)? == 0 {
            return Err(std::io::Error::new(ErrorKind::UnexpectedEof, "closed"));
        }
        Ok(l.trim_end().to_string())
    }
}

fn arg(args: &[String], name: &str, def: &str) -> String {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
        .unwrap_or_else(|| def.to_string())
}

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn connect_retry(port: u16, stop: &AtomicBool) -> Option<Conn> {
    while !stop.load(Ordering::Relaxed) {
        if let Ok(c) = Conn::open(port) {
            return Some(c);
        }
        thread::sleep(Duration::from_millis(5));
    }
    None
}

fn poison_once(port: u16, kind: &str) -> Result<&'static str, String> {
    let mut c = Conn::open(port).map_err(|e| format!("connect: {}", e))?;
    c.w.set_read_timeout(Some(Duration::from_secs(3))).ok();
    match c.call(&poison_cmd(kind)) {
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => Ok("connection closed"),
        Err(e) if e.kind() == ErrorKind::ConnectionReset => Ok("connection reset"),
        Err(e) => Err(format!("error {}", e)),
        Ok(r) => Err(format!("got a reply: {}", r)),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().cloned().unwrap_or_default();
    let port: u16 = arg(&args, "--port", "21000").parse().unwrap();
    match mode.as_str() {
        "cmd" => {
            let mut c = Conn::open(port).expect("connect");
            for cmd in args.iter().skip(1).filter(|a| !a.starts_with("--") && a.parse::<u16>().is_err()) {
                match c.call(cmd) {
                    Ok(r) => println!("{}", r),
                    Err(e) => println!("<{}>", e),
                }
            }
        }
        "poison" => {
            let kind = arg(&args, "--kind", "hello");
            let count: u64 = arg(&args, "--count", "1").parse().unwrap();
            let every: u64 = arg(&args, "--every-ms", "1000").parse().unwrap();
            let measure = flag(&args, "--measure");
            let quiet = flag(&args, "--quiet");
            let mut downs: Vec<f64> = Vec::new();
            for i in 0..count {
                let k = if kind == "random" { KINDS[i as usize % KINDS.len()] } else { kind.as_str() };
                let cmd = poison_cmd(k);
                let shown = if cmd.len() > 24 { format!("{}...", &cmd[..24]) } else { cmd.clone() };
                let t0 = Instant::now();
                let res = poison_once(port, k);
                if measure {
                    loop {
                        if let Ok(mut c) = Conn::open(port) {
                            if c.call("PING").map(|r| r == "PONG").unwrap_or(false) {
                                break;
                            }
                        }
                        if t0.elapsed() > Duration::from_secs(10) {
                            break;
                        }
                        thread::sleep(Duration::from_micros(200));
                    }
                    downs.push(t0.elapsed().as_secs_f64() * 1000.0);
                }
                if !quiet {
                    match res {
                        Ok(r) => println!("sent {:<28} -> {}", shown, r),
                        Err(r) => println!("sent {:<28} -> {}", shown, r),
                    }
                }
                if i + 1 < count {
                    thread::sleep(Duration::from_millis(every));
                }
            }
            if measure && !downs.is_empty() {
                downs.sort_by(|a, b| a.partial_cmp(b).unwrap());
                let p = |q: f64| downs[((downs.len() - 1) as f64 * q) as usize];
                println!(
                    "{{\"poisons\":{},\"p50_ms\":{:.2},\"p99_ms\":{:.2},\"max_ms\":{:.2}}}",
                    downs.len(),
                    p(0.5),
                    p(0.99),
                    downs[downs.len() - 1]
                );
            }
        }
        "load" => load(&args, port),
        "wait" => {
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(10) {
                if let Ok(mut c) = Conn::open(port) {
                    if c.call("PING").is_ok() {
                        return;
                    }
                }
                thread::sleep(Duration::from_millis(20));
            }
            std::process::exit(1);
        }
        _ => {
            eprintln!("usage: kvload load|poison|cmd --port P ...");
            std::process::exit(2);
        }
    }
}

fn load(args: &[String], port: u16) {
    let clients: usize = arg(args, "--clients", "8").parse().unwrap();
    let duration = Duration::from_secs_f64(arg(args, "--duration", "5").parse().unwrap());
    let poison_ms: u64 = arg(args, "--poison-ms", "0").parse().unwrap();
    let live = flag(args, "--live");
    let prefix = arg(args, "--prefix", "c");
    let stop = Arc::new(AtomicBool::new(false));
    let ok = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let wrong = Arc::new(AtomicU64::new(0));
    let shared_ok = Arc::new(AtomicU64::new(0));
    let poisons = Arc::new(AtomicU64::new(0));
    let dropped = Arc::new(AtomicU64::new(0));
    let not_dropped = Arc::new(AtomicU64::new(0));
    let shared_key = format!("{}_shared", prefix);
    if let Ok(mut c) = Conn::open(port) {
        let _ = c.call(&format!("SET {} 0", shared_key));
        for i in 0..clients {
            let _ = c.call(&format!("SET {}{} 0", prefix, i));
        }
    }
    let start = Instant::now();
    let mut hs = Vec::new();
    for i in 0..clients {
        let (stop, ok, failed, wrong, shared_ok) = (stop.clone(), ok.clone(), failed.clone(), wrong.clone(), shared_ok.clone());
        let key = format!("{}{}", prefix, i);
        let skey = shared_key.clone();
        hs.push(thread::spawn(move || {
            let mut mine: i64 = 0;
            let mut conn = None;
            let mut n: u64 = 0;
            while !stop.load(Ordering::Relaxed) {
                if conn.is_none() {
                    conn = connect_retry(port, &stop);
                    if conn.is_none() {
                        break;
                    }
                }
                let c = conn.as_mut().unwrap();
                n += 1;
                let cost = if n % 3 == 2 { 2 } else { 1 };
                let res = match n % 3 {
                    0 => c.call(&format!("INCR {}", key)).map(|r| {
                        let v: i64 = r.parse().unwrap_or(-1);
                        if v == mine + 1 {
                            mine = v;
                            true
                        } else {
                            mine = v.max(0);
                            false
                        }
                    }),
                    1 => c.call(&format!("INCR {}", skey)).map(|r| {
                        let good = r.parse::<i64>().is_ok();
                        if good {
                            shared_ok.fetch_add(1, Ordering::Relaxed);
                        }
                        good
                    }),
                    _ => c.call(&format!("SET {}_v {}", key, n)).and_then(|r| {
                        if r != "OK" {
                            return Ok(false);
                        }
                        c.call(&format!("GET {}_v", key)).map(|g| g == n.to_string())
                    }),
                };
                match res {
                    Ok(true) => {
                        ok.fetch_add(cost, Ordering::Relaxed);
                    }
                    Ok(false) => {
                        wrong.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        failed.fetch_add(1, Ordering::Relaxed);
                        conn = None;
                    }
                }
            }
            mine
        }));
    }
    let ph = if poison_ms > 0 {
        let (stop, poisons, dropped, not_dropped) = (stop.clone(), poisons.clone(), dropped.clone(), not_dropped.clone());
        Some(thread::spawn(move || {
            let mut i = 0;
            while !stop.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(poison_ms));
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let k = KINDS[i % KINDS.len()];
                i += 1;
                poisons.fetch_add(1, Ordering::Relaxed);
                match poison_once(port, k) {
                    Ok(_) => dropped.fetch_add(1, Ordering::Relaxed),
                    Err(_) => not_dropped.fetch_add(1, Ordering::Relaxed),
                };
            }
        }))
    } else {
        None
    };
    let mut last = Instant::now();
    while start.elapsed() < duration {
        thread::sleep(Duration::from_millis(100));
        if live && last.elapsed() >= Duration::from_millis(200) {
            last = Instant::now();
            let value = Conn::open(port)
                .and_then(|mut c| c.call(&format!("GET {}", shared_key)))
                .unwrap_or_else(|_| "?".into());
            print!(
                "\rsuccessful requests {:>8}   failed {:>3}   wrong {:>3}   {} = {:<8}",
                ok.load(Ordering::Relaxed),
                failed.load(Ordering::Relaxed),
                wrong.load(Ordering::Relaxed),
                shared_key,
                value
            );
            let _ = std::io::stdout().flush();
        }
    }
    stop.store(true, Ordering::Relaxed);
    let mine: Vec<i64> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    if let Some(h) = ph {
        h.join().unwrap();
    }
    let secs = start.elapsed().as_secs_f64();
    if live {
        println!();
    }
    let mut state_ok = true;
    let mut detail = String::new();
    match Conn::open(port) {
        Ok(mut c) => {
            let shared: u64 = c.call(&format!("GET {}", shared_key)).ok().and_then(|v| v.parse().ok()).unwrap_or(0);
            let expect = shared_ok.load(Ordering::Relaxed);
            if shared != expect {
                state_ok = false;
            }
            detail.push_str(&format!("{} server={} client_acks={}", shared_key, shared, expect));
            for (i, m) in mine.iter().enumerate() {
                let v: i64 = c.call(&format!("GET {}{}", prefix, i)).ok().and_then(|v| v.parse().ok()).unwrap_or(-1);
                if v != *m {
                    state_ok = false;
                    detail.push_str(&format!(" {}{} server={} client={}", prefix, i, v, m));
                }
            }
        }
        Err(e) => {
            state_ok = false;
            detail = format!("final check failed: {}", e);
        }
    }
    let okc = ok.load(Ordering::Relaxed);
    println!(
        "{{\"ok\":{},\"failed\":{},\"wrong\":{},\"rps\":{:.0},\"poisons\":{},\"dropped\":{},\"not_dropped\":{},\"state_ok\":{},\"seconds\":{:.2}}}",
        okc,
        failed.load(Ordering::Relaxed),
        wrong.load(Ordering::Relaxed),
        okc as f64 / secs,
        poisons.load(Ordering::Relaxed),
        dropped.load(Ordering::Relaxed),
        not_dropped.load(Ordering::Relaxed),
        state_ok,
        secs
    );
    eprintln!("{}", detail);
}
