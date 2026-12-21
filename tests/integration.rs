mod common;

use common::*;
use std::process::Command;
use std::time::{Duration, Instant};

fn load_with_poison(name: &str, port: u16, opts: &[&str], extra: &[&str]) {
    let g = launch_kv(name, opts, port, extra);
    let p = port.to_string();
    let (out, detail) = run_kvload(&["load", "--port", &p, "--clients", "8", "--duration", "6", "--poison-ms", "25"]);
    println!("{}\n{}", out, detail);
    assert_eq!(json_num(&out, "failed"), 0, "normal requests failed: {}", out);
    assert_eq!(json_num(&out, "wrong"), 0, "normal requests saw wrong values: {}", out);
    assert!(json_bool(&out, "state_ok"), "counters do not match acknowledged requests: {} {}", out, detail);
    assert_eq!(json_num(&out, "not_dropped"), 0, "a poison request was answered: {}", out);
    let dropped = json_num(&out, "dropped");
    assert!(dropped >= 40, "too few poison requests: {}", out);
    assert!(json_num(&out, "ok") > 1000, "too few normal requests: {}", out);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(g.count("rescue") as i64, dropped, "{}", g.stderr());
    assert_eq!(g.count("restart"), 0, "{}", g.stderr());
}

#[test]
fn load_with_poison_epoll() {
    load_with_poison("load_epoll", 21101, &[], &[]);
}

#[test]
fn load_with_poison_poll() {
    load_with_poison("load_poll", 21102, &[], &["poll"]);
}

#[test]
fn load_with_poison_ptrace_syscall_stops() {
    load_with_poison("load_nosec", 21114, &["--no-seccomp"], &[]);
}

#[test]
fn every_fatal_signal_is_rescued() {
    let port = 21103;
    let g = launch_kv("signals", &[], port, &[]);
    let mut keep = Kv::connect(port);
    assert_eq!(keep.call("SET name undying"), "OK");
    for (i, cmd) in [
        format!("HELLO {}", "A".repeat(80)),
        "LEN missing".to_string(),
        "DIV 1 0".to_string(),
        "CHECK missing".to_string(),
        "TRAP".to_string(),
        "BUS".to_string(),
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(keep.call("INCR hits"), (i + 1).to_string());
        poison(port, cmd);
    }
    assert_eq!(keep.call("GET name"), "undying");
    assert_eq!(keep.call("GET hits"), "6");
    let ev = g.events().join("\n");
    for sig in ["SIGSEGV", "SIGFPE", "SIGABRT", "SIGILL", "SIGBUS"] {
        assert!(ev.contains(sig), "missing {} in {}", sig, ev);
    }
    assert!(ev.contains("\"addr\":\"0x8\""), "null deref address not reported: {}", ev);
    assert_eq!(g.count("rescue"), 6);
    assert!(g.stderr().contains("kvserver+0x"), "{}", g.stderr());
}

#[test]
fn poison_on_connection_accepted_before_snapshot() {
    let port = 21104;
    let g = launch_kv("keepalive", &[], port, &[]);
    let mut other = Kv::connect(port);
    let mut victim = Kv::connect(port);
    for i in 1..=20 {
        assert_eq!(victim.call("INCR v"), i.to_string());
        assert_eq!(other.call("INCR o"), i.to_string());
    }
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(other.call("PING"), "PONG");
    victim.expect_dropped("LEN missing");
    assert_eq!(other.call("INCR o"), "21");
    assert_eq!(other.call("GET v"), "20");
    let mut again = Kv::connect(port);
    assert_eq!(again.call("INCR v"), "21");
    assert_eq!(g.count("rescue"), 1);
    assert!(g.events()[0].contains("127.0.0.1:"), "{:?}", g.events());
}

#[test]
fn restored_server_is_idle_and_keeps_old_connections() {
    let port = 21105;
    let g = launch_kv("idle", &[], port, &[]);
    let mut conns: Vec<Kv> = (0..20).map(|_| Kv::connect(port)).collect();
    for (i, c) in conns.iter_mut().enumerate() {
        assert_eq!(c.call(&format!("SET k{} {}", i, i)), "OK");
    }
    for _ in 0..5 {
        poison(port, &format!("HELLO {}", "B".repeat(70)));
    }
    let pid: i32 = kv(port, "PID").parse().unwrap();
    for (i, c) in conns.iter_mut().enumerate() {
        assert_eq!(c.call(&format!("GET k{}", i)), i.to_string());
    }
    let before = cpu_ticks(pid);
    std::thread::sleep(Duration::from_millis(1500));
    let after = cpu_ticks(pid);
    assert!(after - before < 20, "restored server is spinning: {} ticks in 1.5 s", after - before);
    assert_eq!(g.count("rescue"), 5);
}

#[test]
fn time_bomb_escalates_to_snapshot_before_it() {
    let port = 21106;
    let g = launch_kv("bomb", &["--keep", "4"], port, &[]);
    let mut c = Kv::connect(port);
    assert_eq!(c.call("SET before 1"), "OK");
    std::thread::sleep(Duration::from_millis(50));
    let mut b = Kv::connect(port);
    assert_eq!(b.call("BOMB 300"), "OK");
    std::thread::sleep(Duration::from_millis(900));
    assert_eq!(c.call("GET before"), "1");
    assert_eq!(c.call("PING"), "PONG");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(c.call("PING"), "PONG");
    assert!(b.try_call("PING").is_err(), "the connection that armed the bomb should be dropped");
    assert_eq!(g.count("restart"), 0, "{}", g.stderr());
    assert!(g.count("rescue") >= 2, "{}", g.stderr());
    assert!(g.events().iter().any(|e| e.contains("\"escalated\":true")), "{}", g.stderr());
}

#[test]
fn poisoned_history_falls_back_to_restart() {
    let port = 21107;
    let g = launch_kv("restart", &["--keep", "2"], port, &[]);
    let mut c = Kv::connect(port);
    assert_eq!(c.call("SET old 1"), "OK");
    let mut b = Kv::connect(port);
    assert_eq!(b.call("BOMB 400"), "OK");
    for i in 0..10 {
        assert_eq!(c.call(&format!("SET x {}", i)), "OK");
    }
    std::thread::sleep(Duration::from_millis(1200));
    let start = Instant::now();
    loop {
        if let Ok(mut n) = std::panic::catch_unwind(|| Kv::connect(port)) {
            if let Ok(r) = n.try_call("GET old") {
                assert_eq!(r, "(nil)", "state should be gone after a restart from scratch");
                break;
            }
        }
        assert!(start.elapsed() < Duration::from_secs(5), "server did not come back: {}", g.stderr());
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(g.count("restart"), 1, "{}", g.stderr());
    assert!(g.stderr().contains("restarted from scratch"), "{}", g.stderr());
}

#[test]
fn rewind_on_demand() {
    let port = 21108;
    let g = launch_kv("rewind", &["--keep", "8"], port, &[]);
    let mut c = Kv::connect(port);
    assert_eq!(c.call("SET k 1"), "OK");
    assert_eq!(c.call("SET k 2"), "OK");
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(c.call("SET k 3"), "OK");
    let server: i32 = kv(port, "PID").parse().unwrap();
    let out = Command::new(undying()).args(["rewind", &server.to_string(), "--age", "250"]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{} {}", text, String::from_utf8_lossy(&out.stderr));
    assert!(text.starts_with("ok"), "{}", text);
    let v = kv(port, "GET k");
    assert_eq!(v, "2", "{}", g.stderr());
    let st = status(g.pid());
    assert!(st.contains("rewinds 1"), "{}", st);
    let out = Command::new(undying()).args(["rewind", &g.pid().to_string(), "--steps", "99"]).output().unwrap();
    assert!(!out.status.success());
}

#[test]
fn attach_rescue_and_detach() {
    let port = 21109;
    let dir = tmpdir("attach");
    let mut server = Command::new(kvserver())
        .arg(port.to_string())
        .stdout(std::fs::File::create(dir.join("server.out")).unwrap())
        .spawn()
        .unwrap();
    wait_port(port);
    assert_eq!(kv(port, "SET a 41"), "OK");
    let ev = dir.join("events.jsonl");
    let mut u = Command::new(undying())
        .arg("--events")
        .arg(&ev)
        .args(["attach", &server.id().to_string()])
        .stderr(std::fs::File::create(dir.join("stderr")).unwrap())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let mut keep = Kv::connect(port);
    assert_eq!(keep.call("INCR a"), "42");
    for _ in 0..3 {
        poison(port, "DIV 9 0");
    }
    assert_eq!(keep.call("INCR a"), "43");
    let st = server.wait().unwrap();
    assert!(st.code().is_none(), "original process should have been killed");
    let live: i32 = kv(port, "PID").parse().unwrap();
    assert_ne!(live as u32, server.id());
    let (out, _) = run_kvload(&["load", "--port", &port.to_string(), "--clients", "4", "--duration", "2", "--poison-ms", "100"]);
    assert_eq!(json_num(&out, "failed"), 0, "{}", out);
    assert!(json_bool(&out, "state_ok"), "{}", out);
    let live: i32 = kv(port, "PID").parse().unwrap();
    unsafe { libc::kill(u.id() as i32, libc::SIGINT) };
    let code = u.wait().unwrap();
    assert!(code.success());
    let err = std::fs::read_to_string(dir.join("stderr")).unwrap();
    assert!(err.contains("detached"), "{}", err);
    assert_eq!(keep.call("GET a"), "43");
    assert_eq!(kv(port, "PID"), live.to_string());
    let kids = children_of(live);
    assert!(kids.is_empty(), "leftover children after detach: {:?}", kids);
    assert!(std::fs::read_to_string(&ev).unwrap().lines().count() >= 3);
    unsafe { libc::kill(live, libc::SIGKILL) };
}

#[test]
fn refuses_threaded_server_unless_allowed() {
    let port = 21110;
    let mut g = launch_kv("threads_refused", &[], 0, &["epoll", "2"]);
    let _ = port;
    let start = Instant::now();
    let code = loop {
        if let Ok(Some(st)) = g.child.try_wait() {
            break st.code();
        }
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(code, Some(3));
    assert!(g.stderr().contains("--allow-threads"), "{}", g.stderr());

    let port = 21111;
    let g = launch_kv("threads_allowed", &["--allow-threads"], port, &["epoll", "2"]);
    let mut c = Kv::connect(port);
    assert_eq!(c.call("SET t 1"), "OK");
    poison(port, "LEN nope");
    assert_eq!(c.call("GET t"), "1");
    assert_eq!(c.call("INCR t"), "2");
    assert_eq!(g.count("rescue"), 1, "{}", g.stderr());
    assert!(g.stderr().contains("Idle helper threads are not recreated"), "{}", g.stderr());
}

#[test]
fn exit_status_and_signals_pass_through() {
    let st = Command::new(undying()).args(["--", "sh", "-c", "exit 7"]).status().unwrap();
    assert_eq!(st.code(), Some(7));
    let st = Command::new(undying()).args(["--quiet", "--", "sh", "-c", "kill -TERM $$"]).status().unwrap();
    assert_eq!(st.code(), Some(128 + 15));
    let port = 21112;
    let mut g = launch_kv("sigterm", &[], port, &[]);
    assert_eq!(kv(port, "PING"), "PONG");
    assert_eq!(g.stop(), Some(128 + 15));
    let st = Command::new(undying()).args(["--", "/nonexistent/binary"]).status().unwrap();
    assert_eq!(st.code(), Some(127));
}

#[test]
fn rate_limited_snapshots_still_rescue() {
    let port = 21113;
    let g = launch_kv("interval", &["--interval", "20"], port, &[]);
    let mut c = Kv::connect(port);
    assert_eq!(c.call("SET a 1"), "OK");
    std::thread::sleep(Duration::from_millis(60));
    assert_eq!(c.call("PING"), "PONG");
    std::thread::sleep(Duration::from_millis(60));
    poison(port, "CHECK nothing");
    assert_eq!(kv(port, "GET a"), "1");
    assert_eq!(g.count("rescue"), 1);
    let st = status(g.pid());
    assert!(st.contains("rescues 1"), "{}", st);
}
