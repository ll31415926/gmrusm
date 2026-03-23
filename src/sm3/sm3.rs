const IV: [u32; 8] = [
    0x7380166fu32,
    0x4914b2b9u32,
    0x172442d7u32,
    0xda8a0600u32,
    0xa96f30bcu32,
    0x163138aau32,
    0xe38dee4du32,
    0xb0fb0e4eu32,
];

const Tj_15: u32 = 0x79cc4519u32;
const Tj_63: u32 = 0x7a879d8au32;

#[inline]
fn ff_j(x: u32, y: u32, z: u32, j: u32) -> u32 {
    if j < 16 {
        x ^ y ^ z
    } else {
        (x & y) | (x & z) | (y & z)
    }
}

#[inline]
fn gg_j(x: u32, y: u32, z: u32, j: u32) -> u32 {
    if j < 16 {
        x ^ y ^ z
    } else {
        (x & y) | (!x & z)
    }
}

#[inline]
fn p_0(x: u32) -> u32 {
    x ^ x.rotate_left(9) ^ x.rotate_left(17)
}

#[inline]
fn p_1(x: u32) -> u32 {
    x ^ x.rotate_left(15) ^ x.rotate_left(23)
}

#[inline]
fn t_j(j: u32) -> u32 {
    if j < 16 {
        Tj_15
    } else {
        Tj_63
    }
}

#[inline]
fn expand_message(w: &[u32; 16]) -> [u32; 132] {
    let mut w_expanded = [0u32; 132];

    for i in 0..16 {
        w_expanded[i] = w[i];
    }

    for i in 16..68 {
        let val = p_1(w_expanded[i - 16] ^ w_expanded[i - 9] ^ w_expanded[i - 3].rotate_left(15))
            ^ w_expanded[i - 13].rotate_left(7)
            ^ w_expanded[i - 6];
        w_expanded[i] = val;
    }

    for i in 0..64 {
        w_expanded[i + 68] = w_expanded[i] ^ w_expanded[i + 4];
    }

    w_expanded
}

fn compress_function(v: &mut [u32; 8], block: &[u32; 16]) {
    let w = expand_message(block);

    let mut a = v[0];
    let mut b = v[1];
    let mut c = v[2];
    let mut d = v[3];
    let mut e = v[4];
    let mut f = v[5];
    let mut g = v[6];
    let mut h = v[7];

    for j in 0..64 {
        let ss_1 = (a
            .rotate_left(12)
            .wrapping_add(e)
            .wrapping_add(t_j(j).rotate_left(j)))
        .rotate_left(7);
        let ss_2 = ss_1 ^ a.rotate_left(12);
        let tt_1 = ff_j(a, b, c, j)
            .wrapping_add(d)
            .wrapping_add(ss_2)
            .wrapping_add(w[(j + 68) as usize]);
        let tt_2 = gg_j(e, f, g, j)
            .wrapping_add(h)
            .wrapping_add(ss_1)
            .wrapping_add(w[j as usize]);
        d = c;
        c = b.rotate_left(9);
        b = a;
        a = tt_1;
        h = g;
        g = f.rotate_left(19);
        f = e;
        e = p_0(tt_2);
    }

    v[0] ^= a;
    v[1] ^= b;
    v[2] ^= c;
    v[3] ^= d;
    v[4] ^= e;
    v[5] ^= f;
    v[6] ^= g;
    v[7] ^= h;
}

fn pad_message(msg: &[u8]) -> Vec<u8> {
    let msg_len = msg.len() as u64;
    let mut padded = msg.to_vec();

    padded.push(0x80);

    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }

    padded.extend_from_slice(&(msg_len.wrapping_mul(8)).to_be_bytes());

    padded
}

#[derive(Clone)]
pub struct Sm3 {
    v: [u32; 8],
    buffer: Vec<u8>,
    total_len: u64,
}

impl Sm3 {
    pub fn new() -> Self {
        Sm3 {
            v: IV,
            buffer: Vec::new(),
            total_len: 0,
        }
    }

    pub fn update(&mut self, msg: &[u8]) {
        self.total_len += msg.len() as u64;
        self.buffer.extend_from_slice(msg);

        while self.buffer.len() >= 64 {
            let block = self.buffer[..64]
                .chunks(4)
                .map(|chunk| {
                    let mut arr = [0u8; 4];
                    arr.copy_from_slice(chunk);
                    u32::from_be_bytes(arr)
                })
                .collect::<Vec<u32>>()
                .try_into()
                .unwrap();
            compress_function(&mut self.v, &block);
            self.buffer.drain(..64);
        }
    }

    pub fn finalize(self) -> [u8; 32] {
        let mut sm3 = self;
        let msg_len = sm3.total_len;

        sm3.buffer.push(0x80);

        while (sm3.buffer.len() % 64) != 56 {
            sm3.buffer.push(0x00);
        }

        sm3.buffer
            .extend_from_slice(&(msg_len.wrapping_mul(8)).to_be_bytes());

        while sm3.buffer.len() >= 64 {
            let block = sm3.buffer[..64]
                .chunks(4)
                .map(|chunk| {
                    let mut arr = [0u8; 4];
                    arr.copy_from_slice(chunk);
                    u32::from_be_bytes(arr)
                })
                .collect::<Vec<u32>>()
                .try_into()
                .unwrap();
            compress_function(&mut sm3.v, &block);
            sm3.buffer.drain(..64);
        }

        let mut result = [0u8; 32];
        for (i, &val) in sm3.v.iter().enumerate() {
            result[i * 4..(i + 1) * 4].copy_from_slice(&val.to_be_bytes());
        }
        result
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut v_copy = self.v.clone();
        let mut buffer_copy = self.buffer.clone();
        let total_len_copy = self.total_len;

        let mut temp_sm3 = Sm3 {
            v: v_copy,
            buffer: buffer_copy,
            total_len: total_len_copy,
        };

        temp_sm3.buffer.push(0x80);

        while (temp_sm3.buffer.len() % 64) != 56 {
            temp_sm3.buffer.push(0x00);
        }

        temp_sm3
            .buffer
            .extend_from_slice(&(temp_sm3.total_len.wrapping_mul(8)).to_be_bytes());

        while temp_sm3.buffer.len() >= 64 {
            let block = temp_sm3.buffer[..64]
                .chunks(4)
                .map(|chunk| {
                    let mut arr = [0u8; 4];
                    arr.copy_from_slice(chunk);
                    u32::from_be_bytes(arr)
                })
                .collect::<Vec<u32>>()
                .try_into()
                .unwrap();
            compress_function(&mut temp_sm3.v, &block);
            temp_sm3.buffer.drain(..64);
        }

        let mut result = [0u8; 32];
        for (i, &val) in temp_sm3.v.iter().enumerate() {
            result[i * 4..(i + 1) * 4].copy_from_slice(&val.to_be_bytes());
        }
        result
    }
}

pub fn sm3_hash(msg: &[u8]) -> [u8; 32] {
    let mut sm3 = Sm3::new();
    sm3.update(msg);
    sm3.finalize()
}
