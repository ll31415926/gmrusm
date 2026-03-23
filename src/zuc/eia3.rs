use crate::zuc::zuc::ZucState;
use crate::sm3::sm3::sm3_hash;

pub struct Zuc128Eia3 {
    key: [u8; 16],
}

impl Zuc128Eia3 {
    pub fn new(key: &[u8; 16]) -> Self {
        Zuc128Eia3 { key: *key }
    }

    pub fn generate_mac(&self, iv: &[u8; 16], message: &[u8], bit_len: usize) -> u32 {
        let mut state = ZucState::new(&self.key, iv);

        let mut w = Vec::new();
        for i in 0..((bit_len + 31) / 32) {
            let word = state.generate_keystream_word();
            w.push(word);

            if i < (bit_len + 31) / 32 - 1 || bit_len % 32 == 0 {
                continue;
            }

            let last_bits = bit_len % 32;
            let mask = if last_bits == 0 { 0xFFFFFFFF } else { (1u32 << last_bits) - 1 };
            w[i] &= mask;
        }

        let mut hash_input = Vec::new();
        for word in &w {
            hash_input.extend_from_slice(&word.to_be_bytes());
        }

        let mac_full = sm3_hash(&hash_input);

        let mac_bits = (bit_len + 63) / 64 * 32;
        let mac_bytes = mac_bits / 8;

        let mut mac = 0u32;
        for i in 0..4 {
            mac = mac << 8;
            mac |= mac_full[i] as u32;
        }

        mac
    }

    pub fn verify(&self, iv: &[u8; 16], message: &[u8], bit_len: usize, expected_mac: u32) -> bool {
        let computed_mac = self.generate_mac(iv, message, bit_len);
        computed_mac == expected_mac
    }
}
