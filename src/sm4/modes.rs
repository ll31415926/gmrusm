use crate::sm4::sm4::{sm4_decrypt_block, sm4_encrypt_block, sm4_key_expand};
use zeroize::Zeroize;

pub struct Sm4Key {
    rounds_keys: [u32; 32],
}

impl Sm4Key {
    pub fn new(key: &[u8; 16]) -> Self {
        Sm4Key {
            rounds_keys: sm4_key_expand(key),
        }
    }

    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        sm4_encrypt_block(block, &self.rounds_keys)
    }

    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        sm4_decrypt_block(block, &self.rounds_keys)
    }
}

impl Zeroize for Sm4Key {
    fn zeroize(&mut self) {
        self.rounds_keys.zeroize();
    }
}

pub struct Sm4Ecb {
    cipher: Sm4Key,
}

impl Sm4Ecb {
    pub fn new(key: &[u8; 16]) -> Self {
        Sm4Ecb {
            cipher: Sm4Key::new(key),
        }
    }

    pub fn encrypt(&self, data: &[u8]) -> Vec<u8> {
        let mut result = Vec::new();
        let mut block = [0u8; 16];
        let mut i = 0;

        while i + 16 <= data.len() {
            block.copy_from_slice(&data[i..i + 16]);
            let encrypted = self.cipher.encrypt_block(&block);
            result.extend_from_slice(&encrypted);
            i += 16;
        }

        if i < data.len() {
            let remaining = data.len() - i;
            block[..remaining].copy_from_slice(&data[i..]);
            for j in remaining..16 {
                block[j] = (16 - remaining) as u8;
            }
            let encrypted = self.cipher.encrypt_block(&block);
            result.extend_from_slice(&encrypted);
        }

        result
    }

    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
        if data.len() % 16 != 0 {
            return Err("Ciphertext length must be multiple of 16");
        }

        let mut result = Vec::new();
        let mut block = [0u8; 16];
        let mut i = 0;

        while i + 16 <= data.len() {
            block.copy_from_slice(&data[i..i + 16]);
            let decrypted = self.cipher.decrypt_block(&block);
            result.extend_from_slice(&decrypted);
            i += 16;
        }

        let padding = result[result.len() - 1] as usize;
        if padding == 0 || padding > 16 {
            return Err("Invalid padding");
        }

        result.truncate(result.len() - padding);
        Ok(result)
    }
}

pub struct Sm4Cbc {
    cipher: Sm4Key,
    iv: [u8; 16],
}

impl Sm4Cbc {
    pub fn new(key: &[u8; 16], iv: &[u8; 16]) -> Self {
        Sm4Cbc {
            cipher: Sm4Key::new(key),
            iv: *iv,
        }
    }

    pub fn encrypt(&self, data: &[u8]) -> Vec<u8> {
        let mut result = Vec::new();
        let mut block = [0u8; 16];
        let mut prev = self.iv;

        let mut i = 0;
        while i + 16 <= data.len() {
            block.copy_from_slice(&data[i..i + 16]);
            for j in 0..16 {
                block[j] ^= prev[j];
            }
            let encrypted = self.cipher.encrypt_block(&block);
            result.extend_from_slice(&encrypted);
            prev = encrypted;
            i += 16;
        }

        if i < data.len() {
            let remaining = data.len() - i;
            block[..remaining].copy_from_slice(&data[i..]);
            for j in remaining..16 {
                block[j] = (16 - remaining) as u8;
            }
            for j in 0..16 {
                block[j] ^= prev[j];
            }
            let encrypted = self.cipher.encrypt_block(&block);
            result.extend_from_slice(&encrypted);
        }

        result
    }

    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
        if data.len() % 16 != 0 {
            return Err("Ciphertext length must be multiple of 16");
        }

        let mut result = Vec::new();
        let mut block = [0u8; 16];
        let mut prev = self.iv;
        let mut i = 0;

        while i + 16 <= data.len() {
            block.copy_from_slice(&data[i..i + 16]);
            let decrypted = self.cipher.decrypt_block(&block);
            let mut final_block = decrypted;
            for j in 0..16 {
                final_block[j] ^= prev[j];
            }
            result.extend_from_slice(&final_block);
            prev = block;
            i += 16;
        }

        let padding = result[result.len() - 1] as usize;
        if padding == 0 || padding > 16 {
            return Err("Invalid padding");
        }

        result.truncate(result.len() - padding);
        Ok(result)
    }
}

pub struct Sm4Ctr {
    cipher: Sm4Key,
    nonce: [u8; 16],
}

impl Sm4Ctr {
    pub fn new(key: &[u8; 16], nonce: &[u8; 16]) -> Self {
        Sm4Ctr {
            cipher: Sm4Key::new(key),
            nonce: *nonce,
        }
    }

    fn generate_keystream_block(&self, counter: u64) -> [u8; 16] {
        let mut input = [0u8; 16];
        input[..12].copy_from_slice(&self.nonce[..12]);
        let counter_bytes = counter.to_be_bytes();
        input[12..16].copy_from_slice(&counter_bytes[4..8]);
        self.cipher.encrypt_block(&input)
    }

    pub fn encrypt(&self, data: &[u8]) -> Vec<u8> {
        let mut result = Vec::new();
        let mut counter = 0u64;
        let mut i = 0;

        while i + 16 <= data.len() {
            let keystream = self.generate_keystream_block(counter);
            let mut block = [0u8; 16];
            block.copy_from_slice(&data[i..i + 16]);
            for j in 0..16 {
                block[j] ^= keystream[j];
            }
            result.extend_from_slice(&block);
            counter += 1;
            i += 16;
        }

        if i < data.len() {
            let keystream = self.generate_keystream_block(counter);
            for j in i..data.len() {
                result.push(data[j] ^ keystream[j - i]);
            }
        }

        result
    }

    pub fn decrypt(&self, data: &[u8]) -> Vec<u8> {
        self.encrypt(data)
    }
}
