mod common;

use common::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

struct Redis {
    r: BufReader<TcpStream>,
    w: TcpStream,
}

impl Redis {
    fn connect(port: u16) -> Redis {
        let s = TcpStream::connect(("127.0.0.1", port)).expect("connect redis");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        Redis {
            r: BufReader::new(s.try_clone().unwrap()),
            w: s,
        }
    }
    fn try_cmd(&mut self, args: &[&str]) -> std::io::Result<String> {
        let mut m = format!("*{}\r\n", args.len());
        for a in args {
            m.push_str(&format!("${}\r\n{}\r\n", a.len(), a));
        }
        self.w.write_all(m.as_bytes())?;
        let mut l = String::new();
        if self.r.read_line(&mut l)? == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "closed"));
        }
        let l = l.trim_end().to_string();
        if let Some(n) = l.strip_prefix('$') {
            let n: i64 = n.parse().unwrap();
            if n < 0 {
                return Ok("(nil)".into());
            }
            let mut b = vec![0u8; n as usize + 2];
            self.r.read_exact(&mut b)?;
            return Ok(String::from_utf8_lossy(&b[..n as usize]).into_owned());
        }
        Ok(l[1..].to_string())
    }
    fn cmd(&mut self, args: &[&str]) -> String {
        self.try_cmd(args).unwrap_or_else(|e| panic!("{:?} failed: {}", args, e))
    }
}

fn redis_args(port: u16) -> Vec<String> {
    vec![
        "redis-server".into(),
        "--port".into(),
        port.to_string(),
        "--bind".into(),
        "127.0.0.1".into(),
        "--save".into(),
        "".into(),
        "--appendonly".into(),
        "no".into(),
        "--enable-debug-command".into(),
        "yes".into(),
        "--loglevel".into(),
        "warning".into(),
    ]
}

fn start(name: &str, port: u16) -> Option<Guard> {
    if which("redis-server").is_none() {
        eprintln!("redis-server not installed, skipping");
        return None;
    }
    let args = redis_args(port);
    let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    Some(launch(name, &["--allow-threads"], &a, port))
}

#[test]
fn redis_keys_survive_debug_segfault() {
    let port = 21201;
    let g = match start("redis_keys", port) {
        Some(g) => g,
        None => return,
    };
    let mut c = Redis::connect(port);
    assert_eq!(c.cmd(&["DEBUG", "POPULATE", "5000"]), "OK");
    assert_eq!(c.cmd(&["SET", "greeting", "hello"]), "OK");
    let pid0 = c.cmd(&["INFO", "server"]);
    for i in 1..=5 {
        assert_eq!(c.cmd(&["INCR", "visits"]), i.to_string());
        let mut p = Redis::connect(port);
        assert!(p.try_cmd(&["DEBUG", "SEGFAULT"]).is_err(), "DEBUG SEGFAULT should drop the connection");
    }
    assert_eq!(c.cmd(&["DBSIZE"]), "5002");
    assert_eq!(c.cmd(&["GET", "greeting"]), "hello");
    assert_eq!(c.cmd(&["GET", "key:4321"]), "value:4321");
    assert_eq!(c.cmd(&["INCR", "visits"]), "6");
    assert_ne!(c.cmd(&["INFO", "server"]), pid0);
    assert_eq!(g.count("rescue"), 5, "{}", g.stderr());
    assert!(g.events().iter().all(|e| e.contains("SIGSEGV")));
}

#[test]
fn redis_counters_exact_under_segfault_storm() {
    let port = 21202;
    let g = match start("redis_storm", port) {
        Some(g) => g,
        None => return,
    };
    let stop = Arc::new(AtomicBool::new(false));
    let crashes = Arc::new(AtomicU64::new(0));
    let s2 = stop.clone();
    let c2 = crashes.clone();
    let poisoner = std::thread::spawn(move || {
        while !s2.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(40));
            let mut p = Redis::connect(port);
            if p.try_cmd(&["DEBUG", "SEGFAULT"]).is_err() {
                c2.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    let workers: Vec<_> = (0..4)
        .map(|w| {
            std::thread::spawn(move || {
                let mut c = Redis::connect(port);
                let key = format!("counter:{}", w);
                for i in 1..=1500u64 {
                    assert_eq!(c.cmd(&["INCR", &key]), i.to_string(), "worker {} step {}", w, i);
                    assert_eq!(c.cmd(&["INCRBY", "total", "1"]).parse::<u64>().is_ok(), true);
                }
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    poisoner.join().unwrap();
    let mut c = Redis::connect(port);
    for w in 0..4 {
        assert_eq!(c.cmd(&["GET", &format!("counter:{}", w)]), "1500");
    }
    assert_eq!(c.cmd(&["GET", "total"]), "6000");
    let n = crashes.load(Ordering::Relaxed);
    assert!(n >= 5, "only {} segfaults were sent", n);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(g.count("rescue") as u64, n, "{}", g.stderr());
}
