pub const NR_READ: i64 = 0;
pub const NR_POLL: i64 = 7;
pub const NR_READV: i64 = 19;
pub const NR_SELECT: i64 = 23;
pub const NR_ACCEPT: i64 = 43;
pub const NR_RECVFROM: i64 = 45;
pub const NR_RECVMSG: i64 = 47;
pub const NR_CLONE: i64 = 56;
pub const NR_EPOLL_WAIT: i64 = 232;
pub const NR_PSELECT6: i64 = 270;
pub const NR_PPOLL: i64 = 271;
pub const NR_EPOLL_PWAIT: i64 = 281;
pub const NR_ACCEPT4: i64 = 288;
pub const NR_RECVMMSG: i64 = 299;
pub const NR_EPOLL_PWAIT2: i64 = 441;

pub const WATCHED: [i64; 14] = [
    NR_READ,
    NR_POLL,
    NR_READV,
    NR_SELECT,
    NR_ACCEPT,
    NR_RECVFROM,
    NR_RECVMSG,
    NR_EPOLL_WAIT,
    NR_PSELECT6,
    NR_PPOLL,
    NR_EPOLL_PWAIT,
    NR_ACCEPT4,
    NR_RECVMMSG,
    NR_EPOLL_PWAIT2,
];

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Class {
    Wait,
    Accept,
    Read,
    Other,
}

pub fn classify(nr: i64) -> Class {
    match nr {
        NR_EPOLL_WAIT | NR_EPOLL_PWAIT | NR_EPOLL_PWAIT2 | NR_POLL | NR_PPOLL | NR_SELECT
        | NR_PSELECT6 => Class::Wait,
        NR_ACCEPT | NR_ACCEPT4 => Class::Accept,
        NR_READ | NR_READV | NR_RECVFROM | NR_RECVMSG | NR_RECVMMSG => Class::Read,
        _ => Class::Other,
    }
}

pub fn is_epoll_wait(nr: i64) -> bool {
    matches!(nr, NR_EPOLL_WAIT | NR_EPOLL_PWAIT | NR_EPOLL_PWAIT2)
}

const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_TRACE: u32 = 0x7ff0_0000;

fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

pub fn filter() -> Vec<libc::sock_filter> {
    let ld = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
    let jeq = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
    let ret = (libc::BPF_RET | libc::BPF_K) as u16;
    let n = WATCHED.len() as u8;
    let mut f = vec![
        stmt(ld, 4),
        jump(jeq, AUDIT_ARCH_X86_64, 1, 0),
        stmt(ret, SECCOMP_RET_ALLOW),
        stmt(ld, 0),
    ];
    for (i, nr) in WATCHED.iter().enumerate() {
        f.push(jump(jeq, *nr as u32, n - i as u8, 0));
    }
    f.push(stmt(ret, SECCOMP_RET_ALLOW));
    f.push(stmt(ret, SECCOMP_RET_TRACE));
    f
}
