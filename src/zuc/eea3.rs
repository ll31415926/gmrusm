use crate::zuc::zuc::zuc_keystream;

pub struct Zuc128Eea3 {
    key: [u8; 16],
}

impl Zuc128Eea3 {
    pub fn new(key: &[u8; 16]) -> Self {
        Zuc128Eea3 { key: *key }
    }

    pub fn encrypt(&self, iv: &[u8; 16], plaintext: &[u8], bit_len: usize) -> Vec<u8> {
        let byte_len = (bit_len + 7) / 8;
        let keystream = zuc_keystream(&self.key, iv, (byte_len + 3) / 4);

        let mut result = vec![0u8; byte_len];
        for i in 0..byte_len {
            if i < plaintext.len() && i < keystream.len() {
                result[i] = plaintext[i] ^ keystream[i];
            } else if i < keystream.len() {
                result[i] = keystream[i];
            }
        }

        if bit_len % 8 != 0 {
            let last_byte_idx = byte_len - 1;
            let valid_bits = bit_len % 8;
            let mask = (0xFF << (8 - valid_bits)) & 0xFF;
            if last_byte_idx < result.len() {
                result[last_byte_idx] &= mask;
            }
        }

        result
    }

    pub fn decrypt(&self, iv: &[u8; 16], ciphertext: &[u8], bit_len: usize) -> Vec<u8> {
        self.encrypt(iv, ciphertext, bit_len)
    }
}
