const BLOCK_SIZE: usize = 64;

pub struct HmacSm3Ctx {
    inner_key: [u8; BLOCK_SIZE],
    outer_key: [u8; BLOCK_SIZE],
}

impl HmacSm3Ctx {
    pub fn new(key: &[u8]) -> Self {
        let mut key_bytes = if key.len() > BLOCK_SIZE {
            crate::sm3::sm3::sm3_hash(key).to_vec()
        } else {
            key.to_vec()
        };

        while key_bytes.len() < BLOCK_SIZE {
            key_bytes.push(0);
        }

        let mut inner_key = [0u8; BLOCK_SIZE];
        let mut outer_key = [0u8; BLOCK_SIZE];

        for i in 0..BLOCK_SIZE {
            inner_key[i] = key_bytes[i] ^ 0x36;
            outer_key[i] = key_bytes[i] ^ 0x5c;
        }

        HmacSm3Ctx {
            inner_key,
            outer_key,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        let mut inner_hash_input = self.inner_key.to_vec();
        inner_hash_input.extend_from_slice(data);
        let inner_hash = crate::sm3::sm3::sm3_hash(&inner_hash_input);

        let mut outer_hash_input = self.outer_key.to_vec();
        outer_hash_input.extend_from_slice(&inner_hash);
        let _final_hash = crate::sm3::sm3::sm3_hash(&outer_hash_input);
    }

    pub fn finalize(self, data: &[u8]) -> [u8; 32] {
        let mut inner_hash_input = self.inner_key.to_vec();
        inner_hash_input.extend_from_slice(data);
        let inner_hash = crate::sm3::sm3::sm3_hash(&inner_hash_input);

        let mut outer_hash_input = self.outer_key.to_vec();
        outer_hash_input.extend_from_slice(&inner_hash);
        crate::sm3::sm3::sm3_hash(&outer_hash_input)
    }
}

pub fn hmac_sm3(key: &[u8], message: &[u8]) -> [u8; 32] {
    let ctx = HmacSm3Ctx::new(key);
    ctx.finalize(message)
}
