use std::fs;
use std::os::unix::fs::MetadataExt;

#[derive(Clone, Debug, PartialEq)]
pub enum FdKind {
    Socket(u64),
    Epoll,
    Other,
}

pub fn fd_kind(pid: i32, fd: i32) -> Option<FdKind> {
    let link = fs::read_link(format!("/proc/{}/fd/{}", pid, fd)).ok()?;
    let s = link.to_string_lossy();
    if let Some(rest) = s.strip_prefix("socket:[") {
        let ino = rest.trim_end_matches(']').parse().ok()?;
        return Some(FdKind::Socket(ino));
    }
    if s == "anon_inode:[eventpoll]" {
        return Some(FdKind::Epoll);
    }
    Some(FdKind::Other)
}

pub fn fd_ino(pid: i32, fd: i32) -> Option<u64> {
    fs::metadata(format!("/proc/{}/fd/{}", pid, fd))
        .ok()
        .map(|m| m.ino())
}

#[derive(Clone, Debug)]
pub struct EpollReg {
    pub tfd: i32,
    pub events: u32,
    pub data: u64,
    pub ino: u64,
}

#[derive(Clone, Debug)]
pub struct EpollState {
    pub fd: i32,
    pub cloexec: bool,
    pub regs: Vec<EpollReg>,
}

pub fn epoll_state(pid: i32, fd: i32) -> Option<EpollState> {
    let text = fs::read_to_string(format!("/proc/{}/fdinfo/{}", pid, fd)).ok()?;
    let mut st = EpollState {
        fd,
        cloexec: false,
        regs: Vec::new(),
    };
    let mut is_epoll = false;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("flags:") {
            let flags = u32::from_str_radix(v.trim(), 8).unwrap_or(0);
            st.cloexec = flags & libc::O_CLOEXEC as u32 != 0;
        } else if line.starts_with("tfd:") {
            is_epoll = true;
            let mut reg = EpollReg {
                tfd: -1,
                events: 0,
                data: 0,
                ino: 0,
            };
            let toks: Vec<&str> = line.split_whitespace().collect();
            let mut i = 0;
            while i < toks.len() {
                let t = toks[i];
                let next = toks.get(i + 1).copied().unwrap_or("");
                match t {
                    "tfd:" => {
                        reg.tfd = next.parse().unwrap_or(-1);
                        i += 1;
                    }
                    "events:" => {
                        reg.events = u32::from_str_radix(next, 16).unwrap_or(0);
                        i += 1;
                    }
                    "data:" => {
                        reg.data = u64::from_str_radix(next, 16).unwrap_or(0);
                        i += 1;
                    }
                    _ => {
                        if let Some(v) = t.strip_prefix("ino:") {
                            reg.ino = u64::from_str_radix(v, 16).unwrap_or(0);
                        }
                    }
                }
                i += 1;
            }
            if reg.tfd >= 0 {
                st.regs.push(reg);
            }
        }
    }
    if !is_epoll && fd_kind(pid, fd) != Some(FdKind::Epoll) {
        return None;
    }
    Some(st)
}

pub fn task_ids(pid: i32) -> Vec<i32> {
    let mut v = Vec::new();
    if let Ok(rd) = fs::read_dir(format!("/proc/{}/task", pid)) {
        for e in rd.flatten() {
            if let Ok(t) = e.file_name().to_string_lossy().parse() {
                v.push(t);
            }
        }
    }
    v.sort();
    v
}

pub fn thread_idle(pid: i32, tid: i32) -> bool {
    match fs::read_to_string(format!("/proc/{}/task/{}/syscall", pid, tid)) {
        Ok(s) => {
            let first = s.split_whitespace().next().unwrap_or("");
            first == "202" || first == "230" || first == "35"
        }
        Err(_) => true,
    }
}

pub fn tgid_of(tid: i32) -> Option<i32> {
    let s = fs::read_to_string(format!("/proc/{}/status", tid)).ok()?;
    status_field(&s, "Tgid:")
}

pub fn tracer_of(pid: i32) -> Option<i32> {
    let s = fs::read_to_string(format!("/proc/{}/status", pid)).ok()?;
    status_field(&s, "TracerPid:")
}

fn status_field(s: &str, key: &str) -> Option<i32> {
    for line in s.lines() {
        if let Some(v) = line.strip_prefix(key) {
            return v.trim().parse().ok();
        }
    }
    None
}

pub fn comm(pid: i32) -> String {
    fs::read_to_string(format!("/proc/{}/comm", pid))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub fn cmdline(pid: i32) -> Vec<String> {
    fs::read(format!("/proc/{}/cmdline", pid))
        .map(|b| {
            b.split(|c| *c == 0)
                .filter(|p| !p.is_empty())
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .collect()
        })
        .unwrap_or_default()
}

pub fn environ(pid: i32) -> Vec<Vec<u8>> {
    fs::read(format!("/proc/{}/environ", pid))
        .map(|b| {
            b.split(|c| *c == 0)
                .filter(|p| !p.is_empty())
                .map(|p| p.to_vec())
                .collect()
        })
        .unwrap_or_default()
}

pub fn private_dirty_kb(pid: i32) -> u64 {
    let s = match fs::read_to_string(format!("/proc/{}/smaps_rollup", pid)) {
        Ok(s) => s,
        Err(_) => return 0,
    };
    let mut total = 0;
    for line in s.lines() {
        if let Some(v) = line.strip_prefix("Private_Dirty:") {
            total += v.trim().trim_end_matches("kB").trim().parse::<u64>().unwrap_or(0);
        }
    }
    total
}

pub fn symbolize(pid: i32, ip: u64) -> String {
    let s = match fs::read_to_string(format!("/proc/{}/maps", pid)) {
        Ok(s) => s,
        Err(_) => return String::new(),
    };
    for line in s.lines() {
        let mut it = line.split_whitespace();
        let range = it.next().unwrap_or("");
        let _perms = it.next();
        let off = it.next().unwrap_or("0");
        let _dev = it.next();
        let _ino = it.next();
        let path = it.collect::<Vec<_>>().join(" ");
        let (a, b) = match range.split_once('-') {
            Some(x) => x,
            None => continue,
        };
        let a = u64::from_str_radix(a, 16).unwrap_or(0);
        let b = u64::from_str_radix(b, 16).unwrap_or(0);
        if ip >= a && ip < b {
            let off = u64::from_str_radix(off, 16).unwrap_or(0);
            let name = path.rsplit('/').next().unwrap_or("").to_string();
            if name.is_empty() {
                return "anonymous".into();
            }
            return format!("{}+0x{:x}", name, ip - a + off);
        }
    }
    "unmapped".into()
}

pub fn peer_of(pid: i32, ino: u64) -> Option<String> {
    use std::io::BufRead;
    let want = ino.to_string();
    for (file, v6) in [("tcp", false), ("tcp6", true), ("udp", false), ("udp6", true)] {
        let f = match fs::File::open(format!("/proc/{}/net/{}", pid, file)) {
            Ok(f) => f,
            Err(_) => continue,
        };
        for line in std::io::BufReader::with_capacity(65536, f).lines().skip(1) {
            let line = match line {
                Ok(l) => l,
                Err(_) => break,
            };
            if !line.contains(want.as_str()) {
                continue;
            }
            let t: Vec<&str> = line.split_whitespace().collect();
            if t.len() < 10 {
                continue;
            }
            if t[9].parse::<u64>().ok() != Some(ino) {
                continue;
            }
            return parse_addr(t[2], v6);
        }
    }
    let text = fs::read_to_string(format!("/proc/{}/net/unix", pid)).ok()?;
    for line in text.lines().skip(1) {
        let t: Vec<&str> = line.split_whitespace().collect();
        if t.len() >= 7 && t[6].parse::<u64>().ok() == Some(ino) {
            return Some(match t.get(7) {
                Some(p) => format!("unix:{}", p),
                None => "unix socket".into(),
            });
        }
    }
    None
}

fn parse_addr(s: &str, v6: bool) -> Option<String> {
    let (ip, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    if !v6 {
        let v = u32::from_str_radix(ip, 16).ok()?;
        let b = v.to_le_bytes();
        return Some(format!("{}.{}.{}.{}:{}", b[0], b[1], b[2], b[3], port));
    }
    if ip.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for w in 0..4 {
        let v = u32::from_str_radix(&ip[w * 8..w * 8 + 8], 16).ok()?;
        bytes[w * 4..w * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    let a = std::net::Ipv6Addr::from(bytes);
    if let Some(v4) = a.to_ipv4_mapped() {
        return Some(format!("{}:{}", v4, port));
    }
    Some(format!("[{}]:{}", a, port))
}

pub fn rss_kb(pid: i32) -> u64 {
    let s = fs::read_to_string(format!("/proc/{}/statm", pid)).unwrap_or_default();
    let pages: u64 = s.split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or(0);
    pages * 4
}
