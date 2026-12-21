use std::io;

pub type Regs = libc::user_regs_struct;

pub const EV_FORK: i32 = libc::PTRACE_EVENT_FORK;
pub const EV_VFORK: i32 = libc::PTRACE_EVENT_VFORK;
pub const EV_CLONE: i32 = libc::PTRACE_EVENT_CLONE;
pub const EV_EXEC: i32 = libc::PTRACE_EVENT_EXEC;
pub const EV_SECCOMP: i32 = libc::PTRACE_EVENT_SECCOMP;
pub const EV_STOP: i32 = 128;

const PTRACE_GET_SYSCALL_INFO: libc::c_uint = 0x420e;


fn check(r: libc::c_long) -> io::Result<libc::c_long> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

pub fn seize(pid: i32, opts: i64) -> io::Result<()> {
    unsafe { check(libc::ptrace(libc::PTRACE_SEIZE, pid, 0, opts)).map(|_| ()) }
}

pub fn set_options(pid: i32, opts: i64) -> io::Result<()> {
    unsafe { check(libc::ptrace(libc::PTRACE_SETOPTIONS, pid, 0, opts)).map(|_| ()) }
}

pub fn cont(pid: i32, sig: i32) -> io::Result<()> {
    unsafe { check(libc::ptrace(libc::PTRACE_CONT, pid, 0, sig as libc::c_long)).map(|_| ()) }
}

pub fn syscall(pid: i32, sig: i32) -> io::Result<()> {
    unsafe { check(libc::ptrace(libc::PTRACE_SYSCALL, pid, 0, sig as libc::c_long)).map(|_| ()) }
}

pub fn listen(pid: i32) -> io::Result<()> {
    unsafe { check(libc::ptrace(libc::PTRACE_LISTEN, pid, 0, 0)).map(|_| ()) }
}

pub fn interrupt(pid: i32) -> io::Result<()> {
    unsafe { check(libc::ptrace(libc::PTRACE_INTERRUPT, pid, 0, 0)).map(|_| ()) }
}

pub fn detach(pid: i32, sig: i32) -> io::Result<()> {
    unsafe { check(libc::ptrace(libc::PTRACE_DETACH, pid, 0, sig as libc::c_long)).map(|_| ()) }
}

pub fn get_regs(pid: i32) -> io::Result<Regs> {
    let mut r: Regs = unsafe { std::mem::zeroed() };
    unsafe { check(libc::ptrace(libc::PTRACE_GETREGS, pid, 0, &mut r as *mut Regs))? };
    Ok(r)
}

pub fn set_regs(pid: i32, r: &Regs) -> io::Result<()> {
    unsafe { check(libc::ptrace(libc::PTRACE_SETREGS, pid, 0, r as *const Regs)).map(|_| ()) }
}

pub fn event_msg(pid: i32) -> io::Result<u64> {
    let mut v: libc::c_ulong = 0;
    unsafe { check(libc::ptrace(libc::PTRACE_GETEVENTMSG, pid, 0, &mut v as *mut libc::c_ulong))? };
    Ok(v as u64)
}

pub fn siginfo(pid: i32) -> io::Result<libc::siginfo_t> {
    let mut si: libc::siginfo_t = unsafe { std::mem::zeroed() };
    unsafe { check(libc::ptrace(libc::PTRACE_GETSIGINFO, pid, 0, &mut si as *mut libc::siginfo_t))? };
    Ok(si)
}

pub fn si_addr(si: &libc::siginfo_t) -> u64 {
    unsafe { si.si_addr() as u64 }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SysOp {
    Entry,
    Exit,
    Seccomp,
    Other,
}

#[derive(Clone, Copy, Debug)]
pub struct SysInfo {
    pub op: SysOp,
    pub nr: i64,
    pub args: [u64; 6],
    pub rval: i64,
}

pub fn syscall_info(pid: i32) -> io::Result<SysInfo> {
    let mut buf = [0u64; 12];
    unsafe {
        check(libc::ptrace(
            PTRACE_GET_SYSCALL_INFO,
            pid,
            std::mem::size_of_val(&buf),
            buf.as_mut_ptr(),
        ))?
    };
    let op = match buf[0] & 0xff {
        1 => SysOp::Entry,
        2 => SysOp::Exit,
        3 => SysOp::Seccomp,
        _ => SysOp::Other,
    };
    let mut args = [0u64; 6];
    args.copy_from_slice(&buf[4..10]);
    Ok(SysInfo {
        op,
        nr: buf[3] as i64,
        args,
        rval: buf[3] as i64,
    })
}

pub enum Wait {
    Exited(i32, i32),
    Signaled(i32, i32),
    Stopped(i32, i32, i32),
    None,
}

pub fn wait(pid: i32, nohang: bool) -> io::Result<Wait> {
    loop {
        match wait_intr(pid, nohang) {
            Err(e) if e.raw_os_error() == Some(libc::EINTR) => continue,
            r => return r,
        }
    }
}

pub fn wait_intr(pid: i32, nohang: bool) -> io::Result<Wait> {
    let mut st = 0;
    let flags = libc::__WALL | if nohang { libc::WNOHANG } else { 0 };
    loop {
        let r = unsafe { libc::waitpid(pid, &mut st, flags) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        if r == 0 {
            return Ok(Wait::None);
        }
        if libc::WIFEXITED(st) {
            return Ok(Wait::Exited(r, libc::WEXITSTATUS(st)));
        }
        if libc::WIFSIGNALED(st) {
            return Ok(Wait::Signaled(r, libc::WTERMSIG(st)));
        }
        if libc::WIFSTOPPED(st) {
            return Ok(Wait::Stopped(r, libc::WSTOPSIG(st), (st >> 16) & 0xff));
        }
    }
}

pub fn read_mem(pid: i32, addr: u64, buf: &mut [u8]) -> io::Result<()> {
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut _,
        iov_len: buf.len(),
    };
    let remote = libc::iovec {
        iov_base: addr as *mut _,
        iov_len: buf.len(),
    };
    let n = unsafe { libc::process_vm_readv(pid, &local, 1, &remote, 1, 0) };
    if n as usize != buf.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn write_mem(pid: i32, addr: u64, buf: &[u8]) -> io::Result<()> {
    let local = libc::iovec {
        iov_base: buf.as_ptr() as *mut _,
        iov_len: buf.len(),
    };
    let remote = libc::iovec {
        iov_base: addr as *mut _,
        iov_len: buf.len(),
    };
    let n = unsafe { libc::process_vm_writev(pid, &local, 1, &remote, 1, 0) };
    if n as usize != buf.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn kill(pid: i32, sig: i32) -> bool {
    unsafe { libc::kill(pid, sig) == 0 }
}

pub fn sig_name(sig: i32) -> String {
    match sig {
        libc::SIGSEGV => "SIGSEGV".into(),
        libc::SIGBUS => "SIGBUS".into(),
        libc::SIGFPE => "SIGFPE".into(),
        libc::SIGILL => "SIGILL".into(),
        libc::SIGABRT => "SIGABRT".into(),
        libc::SIGKILL => "SIGKILL".into(),
        libc::SIGTERM => "SIGTERM".into(),
        libc::SIGINT => "SIGINT".into(),
        libc::SIGHUP => "SIGHUP".into(),
        libc::SIGPIPE => "SIGPIPE".into(),
        libc::SIGQUIT => "SIGQUIT".into(),
        libc::SIGUSR1 => "SIGUSR1".into(),
        libc::SIGUSR2 => "SIGUSR2".into(),
        libc::SIGSTOP => "SIGSTOP".into(),
        libc::SIGCHLD => "SIGCHLD".into(),
        s => format!("signal {}", s),
    }
}

pub fn si_code_name(sig: i32, code: i32) -> &'static str {
    match (sig, code) {
        (_, libc::SI_USER) => "SI_USER",
        (_, libc::SI_TKILL) => "SI_TKILL",
        (_, libc::SI_QUEUE) => "SI_QUEUE",
        (_, libc::SI_KERNEL) => "SI_KERNEL",
        (libc::SIGSEGV, 1) => "SEGV_MAPERR",
        (libc::SIGSEGV, 2) => "SEGV_ACCERR",
        (libc::SIGBUS, 1) => "BUS_ADRALN",
        (libc::SIGBUS, 2) => "BUS_ADRERR",
        (libc::SIGBUS, 3) => "BUS_OBJERR",
        (libc::SIGFPE, 1) => "FPE_INTDIV",
        (libc::SIGFPE, 2) => "FPE_INTOVF",
        (libc::SIGFPE, 3) => "FPE_FLTDIV",
        (libc::SIGILL, 1) => "ILL_ILLOPC",
        (libc::SIGILL, 2) => "ILL_ILLOPN",
        (libc::SIGILL, 4) => "ILL_ILLTRP",
        _ => "",
    }
}

pub fn write_mem_force(pid: i32, addr: u64, buf: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    let f = std::fs::OpenOptions::new().write(true).open(format!("/proc/{}/mem", pid))?;
    f.write_all_at(buf, addr)
}
