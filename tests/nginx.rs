mod common;

use common::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn module() -> Option<PathBuf> {
    if which("nginx").is_none() {
        eprintln!("nginx not installed, skipping");
        return None;
    }
    let p = std::env::var_os("NGINX_CRASH_MODULE")
        .map(PathBuf::from)
        .unwrap_or_else(|| root().join("target/nginx-src/ngx_http_crash_module.so"));
    if !p.exists() {
        eprintln!("{} missing (run tests/nginx/build-module.sh), skipping", p.display());
        return None;
    }
    Some(p)
}

fn start(name: &str, port: u16) -> Option<Guard> {
    let m = module()?;
    let dir = tmpdir(&format!("{}-conf", name));
    let d = dir.display();
    let conf = format!(
        "load_module {};
daemon off;
master_process off;
worker_processes 1;
error_log stderr warn;
pid {d}/nginx.pid;
events {{ worker_connections 1024; use epoll; }}
http {{
    access_log off;
    client_body_temp_path {d}/body;
    proxy_temp_path {d}/proxy;
    fastcgi_temp_path {d}/fastcgi;
    uwsgi_temp_path {d}/uwsgi;
    scgi_temp_path {d}/scgi;
    keepalive_requests 1000000;
    server {{
        listen 127.0.0.1:{port};
        location /hits {{ hits; }}
        location /crash {{ crash; }}
        location / {{ return 200 \"ok\\n\"; }}
    }}
}}
",
        m.display()
    );
    std::fs::create_dir_all(dir.join("logs")).unwrap();
    std::fs::write(dir.join("nginx.conf"), conf).unwrap();
    let conf = dir.join("nginx.conf");
    let prefix = dir.to_str().unwrap().to_string();
    Some(launch(name, &[], &["nginx", "-p", &prefix, "-e", "stderr", "-c", conf.to_str().unwrap()], port))
}

struct Http {
    r: BufReader<TcpStream>,
    w: TcpStream,
}

impl Http {
    fn connect(port: u16) -> Http {
        let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        Http {
            r: BufReader::new(s.try_clone().unwrap()),
            w: s,
        }
    }
    fn get(&mut self, path: &str) -> std::io::Result<String> {
        self.w.write_all(format!("GET {} HTTP/1.1\r\nHost: t\r\n\r\n", path).as_bytes())?;
        let mut len = 0usize;
        let mut status = String::new();
        loop {
            let mut l = String::new();
            if self.r.read_line(&mut l)? == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "closed"));
            }
            if status.is_empty() {
                status = l.trim().to_string();
            }
            let t = l.trim().to_ascii_lowercase();
            if let Some(v) = t.strip_prefix("content-length:") {
                len = v.trim().parse().unwrap();
            }
            if t.is_empty() {
                break;
            }
        }
        assert!(status.contains(" 200 "), "{}", status);
        let mut b = vec![0u8; len];
        self.r.read_exact(&mut b)?;
        Ok(String::from_utf8_lossy(&b).trim().to_string())
    }
}

#[test]
fn nginx_module_crash_is_rescued_and_counter_kept() {
    let port = 21301;
    let g = match start("nginx_basic", port) {
        Some(g) => g,
        None => return,
    };
    let mut c = Http::connect(port);
    for i in 1..=3 {
        assert_eq!(c.get("/hits").unwrap(), i.to_string());
    }
    assert_eq!(c.get("/crash?name=bob").unwrap(), "hello bob");
    let mut p = Http::connect(port);
    assert!(p.get("/crash").is_err());
    assert_eq!(c.get("/hits").unwrap(), "4");
    assert_eq!(g.count("rescue"), 1, "{}", g.stderr());
    assert!(g.stderr().contains("nginx+0x"), "{}", g.stderr());
}

#[test]
fn nginx_keepalive_clients_survive_crash_storm() {
    let port = 21302;
    let g = match start("nginx_storm", port) {
        Some(g) => g,
        None => return,
    };
    let stop = Arc::new(AtomicBool::new(false));
    let crashes = Arc::new(AtomicU64::new(0));
    let (s2, c2) = (stop.clone(), crashes.clone());
    let poisoner = std::thread::spawn(move || {
        while !s2.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(30));
            if Http::connect(port).get("/crash").is_err() {
                c2.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    let total = Arc::new(AtomicU64::new(0));
    let workers: Vec<_> = (0..4)
        .map(|_| {
            let total = total.clone();
            std::thread::spawn(move || {
                let mut c = Http::connect(port);
                let mut last = 0u64;
                for _ in 0..800 {
                    let v: u64 = c.get("/hits").expect("keep-alive request failed").parse().unwrap();
                    assert!(v > last, "hits went backwards: {} after {}", v, last);
                    last = v;
                    total.fetch_add(1, Ordering::Relaxed);
                }
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    poisoner.join().unwrap();
    let next: u64 = Http::connect(port).get("/hits").unwrap().parse().unwrap();
    assert_eq!(next, total.load(Ordering::Relaxed) + 1, "lost or duplicated hits");
    let n = crashes.load(Ordering::Relaxed);
    assert!(n >= 5, "only {} crashes", n);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(g.count("rescue") as u64, n, "{}", g.stderr());
}
