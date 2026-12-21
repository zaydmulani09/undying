#![allow(dead_code)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Once;
use std::time::{Duration, Instant};

static BUILD: Once = Once::new();

pub fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

pub fn undying() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_undying"))
}

pub fn kvload() -> PathBuf {
    undying().parent().unwrap().join("examples").join("kvload")
}

pub fn kvserver() -> PathBuf {
    let out = root().join("target").join("test-servers");
    BUILD.call_once(|| {
        fs::create_dir_all(&out).unwrap();
        let st = Command::new("cc")
            .args(["-O2", "-g", "-U_FORTIFY_SOURCE", "-pthread", "-o"])
            .arg(out.join("kvserver"))
            .arg(root().join("tests/servers/kvserver.c"))
            .status()
            .expect("cc");
        assert!(st.success(), "building kvserver failed");
        if !kvload().exists() {
            let st = Command::new(env!("CARGO"))
                .args(["build", "--example", "kvload"])
                .current_dir(root())
                .status()
                .unwrap();
            assert!(st.success());
        }
    });
    out.join("kvserver")
}

pub fn tmpdir(name: &str) -> PathBuf {
    let d = root().join("target").join("test-tmp").join(name);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

pub fn wait_port(port: u16) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("port {} never opened", port);
}

pub struct Guard {
    pub child: Child,
    pub dir: PathBuf,
}

impl Guard {
    pub fn stderr(&self) -> String {
        fs::read_to_string(self.dir.join("stderr")).unwrap_or_default()
    }
    pub fn events(&self) -> Vec<String> {
        fs::read_to_string(self.dir.join("events.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|s| s.to_string())
            .collect()
    }
    pub fn count(&self, kind: &str) -> usize {
        let pat = format!("\"event\":\"{}\"", kind);
        self.events().iter().filter(|l| l.contains(&pat)).count()
    }
    pub fn pid(&self) -> i32 {
        self.child.id() as i32
    }
    pub fn stop(&mut self) -> Option<i32> {
        unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            if let Ok(Some(st)) = self.child.try_wait() {
                return st.code();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        None
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
            std::thread::sleep(Duration::from_millis(100));
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

pub fn launch(name: &str, opts: &[&str], server: &[&str], port: u16) -> Guard {
    let dir = tmpdir(name);
    let err = fs::File::create(dir.join("stderr")).unwrap();
    let out = fs::File::create(dir.join("stdout")).unwrap();
    let mut cmd = Command::new(undying());
    cmd.arg("--events").arg(dir.join("events.jsonl"));
    cmd.args(opts);
    cmd.arg("--");
    cmd.args(server);
    cmd.stdout(out).stderr(err).stdin(Stdio::null());
    let child = cmd.spawn().expect("spawn undying");
    let g = Guard { child, dir };
    if port > 0 {
        wait_port(port);
    }
    g
}

pub fn launch_kv(name: &str, opts: &[&str], port: u16, extra: &[&str]) -> Guard {
    let kv = kvserver();
    let p = port.to_string();
    let mut server = vec![kv.to_str().unwrap(), p.as_str()];
    server.extend_from_slice(extra);
    launch(name, opts, &server, port)
}

pub struct Kv {
    r: BufReader<TcpStream>,
    w: TcpStream,
}

impl Kv {
    pub fn connect(port: u16) -> Kv {
        let s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.set_nodelay(true).unwrap();
        Kv {
            r: BufReader::new(s.try_clone().unwrap()),
            w: s,
        }
    }
    pub fn try_call(&mut self, cmd: &str) -> Result<String, std::io::Error> {
        self.w.write_all(format!("{}\n", cmd).as_bytes())?;
        let mut l = String::new();
        if self.r.read_line(&mut l)? == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "closed"));
        }
        Ok(l.trim_end().to_string())
    }
    pub fn call(&mut self, cmd: &str) -> String {
        self.try_call(cmd).unwrap_or_else(|e| panic!("{} failed: {}", cmd, e))
    }
    pub fn expect_dropped(&mut self, cmd: &str) {
        match self.try_call(cmd) {
            Ok(r) => panic!("{} should have been dropped, got {:?}", cmd, r),
            Err(e) => assert!(
                matches!(e.kind(), std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset),
                "{} gave unexpected error {:?}",
                cmd,
                e
            ),
        }
    }
}

pub fn kv(port: u16, cmd: &str) -> String {
    Kv::connect(port).call(cmd)
}

pub fn poison(port: u16, cmd: &str) {
    Kv::connect(port).expect_dropped(cmd);
}

pub fn run_kvload(args: &[&str]) -> (String, String) {
    let out: Output = Command::new(kvload()).args(args).output().expect("kvload");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

pub fn json_num(s: &str, key: &str) -> i64 {
    let pat = format!("\"{}\":", key);
    let i = s.find(&pat).unwrap_or_else(|| panic!("no {} in {}", key, s)) + pat.len();
    let rest = &s[i..];
    let end = rest.find(|c: char| c != '-' && !c.is_ascii_digit()).unwrap_or(rest.len());
    rest[..end].parse().unwrap()
}

pub fn json_bool(s: &str, key: &str) -> bool {
    s.contains(&format!("\"{}\":true", key))
}

pub fn status(pid: i32) -> String {
    let out = Command::new(undying()).arg("status").arg(pid.to_string()).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub fn cpu_ticks(pid: i32) -> u64 {
    let s = fs::read_to_string(format!("/proc/{}/stat", pid)).unwrap_or_default();
    let after = match s.rfind(')') {
        Some(i) => &s[i + 2..],
        None => return 0,
    };
    let f: Vec<&str> = after.split_whitespace().collect();
    f.get(11).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0) + f.get(12).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0)
}

pub fn children_of(pid: i32) -> Vec<(i32, char)> {
    let mut v = Vec::new();
    for e in fs::read_dir("/proc").unwrap().flatten() {
        let p: i32 = match e.file_name().to_string_lossy().parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let mut s = String::new();
        if fs::File::open(format!("/proc/{}/stat", p)).and_then(|mut f| f.read_to_string(&mut s)).is_err() {
            continue;
        }
        let after = match s.rfind(')') {
            Some(i) => &s[i + 2..],
            None => continue,
        };
        let f: Vec<&str> = after.split_whitespace().collect();
        if f.get(1).and_then(|x| x.parse::<i32>().ok()) == Some(pid) {
            v.push((p, f[0].chars().next().unwrap_or('?')));
        }
    }
    v
}

pub fn exists(p: &Path) -> bool {
    p.exists()
}

pub fn which(bin: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|d| d.join(bin))
            .find(|p| p.is_file())
    })
}
