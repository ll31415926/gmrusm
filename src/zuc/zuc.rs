const LFSR_INIT: [u16; 16] = [
    0x7F9D, 0xBFF3, 0xC7E2, 0x82B6, 0x200F, 0xB91D, 0x4A16, 0xE5D6, 0xE425, 0x5C8C, 0x36A5, 0xE098,
    0xD1F7, 0x6C8D, 0xF60C, 0x0B54,
];

const LFSR_SKIPSTEPS: [u16; 16] = [
    0xD943, 0x9CF8, 0xCB8C, 0x3323, 0xAC6D, 0xCAA1, 0x6976, 0xA2DF, 0xC9C7, 0xB89C, 0x5B33, 0x8B98,
    0x3BF5, 0xDDE5, 0xE6E5, 0xB19C,
];

#[inline]
fn lfsr_load(s: &[u16; 16]) -> u32 {
    let mut n = 0u32;
    for i in 0..16 {
        n ^= s[i] as u32;
        n = n.wrapping_mul(2);
    }
    n
}

#[inline]
fn lfsr_shift(state: &mut [u16; 16], n: u32) {
    for i in (1..16).rev() {
        state[i] = state[i - 1];
    }
    state[0] = ((n >> 16) as u16) ^ (n & 0xFFFF) as u16;
}

pub struct ZucState {
    lfsr: [u16; 16],
    r1: u32,
    r2: u32,
}

impl ZucState {
    pub fn new(key: &[u8; 16], iv: &[u8; 16]) -> Self {
        let mut state = ZucState {
            lfsr: LFSR_INIT,
            r1: 0,
            r2: 0,
        };

        let mut u = [0u32; 2];
        for i in 0..16 {
            state.lfsr[i] ^= ((key[i] as u16) << 8) | (iv[i] as u16);
        }

        for _ in 0..32 {
            let n = lfsr_load(&state.lfsr);
            lfsr_shift(&mut state.lfsr, n);
        }

        let (r1, r2, _) = init_round(&state.lfsr, 0, 0);
        state.r1 = r1;
        state.r2 = r2;

        for i in 0..16 {
            let n = lfsr_load(&state.lfsr);
            let (r1_new, r2_new, _) = init_round(&state.lfsr, state.r1, state.r2);
            state.r1 = r1_new;
            state.r2 = r2_new;
            lfsr_shift(&mut state.lfsr, n ^ (LFSR_SKIPSTEPS[i] as u32));
        }

        state
    }

    pub fn generate_keystream_word(&mut self) -> u32 {
        let x = [0u32; 4];
        let (r1, r2, w) = work_round(&self.lfsr, &x, self.r1, self.r2);
        self.r1 = r1;
        self.r2 = r2;
        w
    }
}

#[inline]
fn init_round(lfsr: &[u16; 16], r1: u32, r2: u32) -> (u32, u32, u32) {
    let v0 = ((lfsr[0] as u32) << 16) | (lfsr[1] as u32);
    let v1 = ((lfsr[2] as u32) << 16) | (lfsr[3] as u32);

    let u = ((v0 << 1) ^ (v1 & 0x7FFFFFFF)) & 0xFFFFFFFF;

    let n1 = r1 ^ u;
    let n2 = r2 ^ (u >> 16);

    let (r1_new, a) = fsm(r1, n1, n2);

    let w = (r1_new ^ n1) ^ n2;

    (r1_new, r2, w)
}

#[inline]
fn work_round(_lfsr: &[u16; 16], x: &[u32; 4], r1: u32, r2: u32) -> (u32, u32, u32) {
    let u = ((x[0] ^ r1) << 16) | ((x[0] ^ r2) & 0xFFFF);

    let (r1_new, _) = fsm(r1, u, r2);

    let w = (r1_new ^ x[0]) ^ x[1];

    (r1_new, r2, w)
}

#[inline]
fn fsm(r1: u32, n1: u32, n2: u32) -> (u32, u32) {
    let x0 = r1 & 0xFFFF;
    let x1 = r1 >> 16;
    let x2 = n1 & 0xFFFF;
    let x3 = n1 >> 16;
    let x4 = n2 & 0xFFFF;

    let mut w1 = x1.wrapping_mul(2);
    if w1 >= 0x10000 {
        w1 = w1 - 0x10017;
    }
    let w1 = w1 ^ x2 ^ x4;

    let mut w2 = x0.wrapping_mul(2);
    if w2 >= 0x10000 {
        w2 = w2 - 0x10017;
    }
    let w2 = w2 ^ x3 ^ x4;

    let r1_new = (w1 << 16) | w2;

    (r1_new, 0)
}

pub fn zuc_keystream(key: &[u8; 16], iv: &[u8; 16], len: usize) -> Vec<u8> {
    let mut state = ZucState::new(key, iv);
    let mut keystream = Vec::new();

    for _ in 0..len {
        let word = state.generate_keystream_word();
        keystream.extend_from_slice(&word.to_be_bytes());
    }

    keystream
}

pub fn zuc_encrypt(plaintext: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> Vec<u8> {
    let keystream = zuc_keystream(key, iv, (plaintext.len() + 3) / 4);

    plaintext
        .iter()
        .zip(keystream.iter())
        .map(|(p, k)| p ^ k)
        .collect()
}

pub fn zuc_decrypt(ciphertext: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> Vec<u8> {
    zuc_encrypt(ciphertext, key, iv)
}
