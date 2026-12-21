pub const PAGE: u64 = 16384;
pub const CODE_MAX: usize = 8192;

#[derive(Clone, Copy)]
pub enum Arg {
    Imm(u64),
    Saved,
}

pub struct Stub {
    pub base: u64,
    pub code: Vec<u8>,
    pub data: Vec<u8>,
}

const ARG_REGS: [(u8, u8); 6] = [(0x48, 0xbf), (0x48, 0xbe), (0x48, 0xba), (0x49, 0xba), (0x49, 0xb8), (0x49, 0xb9)];

impl Stub {
    pub fn new(base: u64) -> Stub {
        Stub {
            base,
            code: Vec::new(),
            data: Vec::new(),
        }
    }

    pub fn room(&self, code: usize, data: usize) -> bool {
        self.code.len() + code < CODE_MAX && self.data.len() + data <= PAGE as usize - CODE_MAX
    }

    pub fn is_empty(&self) -> bool {
        self.code.is_empty()
    }

    pub fn konst(&mut self, bytes: &[u8]) -> u64 {
        while !self.data.len().is_multiple_of(16) {
            self.data.push(0);
        }
        let at = self.base + CODE_MAX as u64 + self.data.len() as u64;
        self.data.extend_from_slice(bytes);
        at
    }

    fn mov(&mut self, rex: u8, op: u8, v: u64) {
        self.code.push(rex);
        self.code.push(op);
        self.code.extend_from_slice(&v.to_le_bytes());
    }

    pub fn syscall(&mut self, nr: i64, args: &[Arg]) {
        self.mov(0x48, 0xb8, nr as u64);
        for (i, a) in args.iter().enumerate() {
            let (rex, op) = ARG_REGS[i];
            match a {
                Arg::Imm(v) => self.mov(rex, op, *v),
                Arg::Saved => {
                    assert_eq!(i, 0);
                    self.code.extend_from_slice(&[0x4c, 0x89, 0xe7]);
                }
            }
        }
        self.code.extend_from_slice(&[0x0f, 0x05]);
    }

    pub fn save_result(&mut self) {
        self.code.extend_from_slice(&[0x49, 0x89, 0xc4]);
    }

    pub fn store_result(&mut self, addr: u64) {
        self.code.push(0x48);
        self.code.push(0xa3);
        self.code.extend_from_slice(&addr.to_le_bytes());
    }

    pub fn finish(&mut self) -> u64 {
        self.code.push(0xcc);
        self.base + self.code.len() as u64
    }

    pub const SYSCALL_SIZE: usize = 10 * 7 + 2;
    pub const STORE_SIZE: usize = 10;
}
