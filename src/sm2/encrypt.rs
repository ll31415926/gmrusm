use crate::sm2::curve::{scalar_mul, scalar_mul_fixed_base, Point, N};
use crate::sm3::sm3::sm3_hash;
use num_bigint::BigUint;

#[derive(Clone, Debug)]
pub struct Sm2Ciphertext {
    pub c1: Point,
    pub c2: Vec<u8>,
    pub c3: [u8; 32],
}

impl Sm2Ciphertext {
    pub fn new(c1: Point, c2: Vec<u8>, c3: [u8; 32]) -> Self {
        Sm2Ciphertext { c1, c2, c3 }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut result = Vec::new();

        let x1 = self.c1.x.to_bytes_be();
        let y1 = self.c1.y.to_bytes_be();
        result.extend_from_slice(&x1);
        result.extend_from_slice(&y1);

        result.extend_from_slice(&self.c2);

        result.extend_from_slice(&self.c3);

        result
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 96 {
            return Err("Invalid ciphertext length");
        }

        let x1 = BigUint::from_bytes_be(&bytes[0..32]);
        let y1 = BigUint::from_bytes_be(&bytes[32..64]);
        let c1 = Point::new(x1, y1);

        let c3 = bytes[bytes.len() - 32..]
            .try_into()
            .map_err(|_| "Invalid c3")?;
        let c2 = bytes[64..bytes.len() - 32].to_vec();

        Ok(Sm2Ciphertext { c1, c2, c3 })
    }
}

pub fn sm2_encrypt(message: &[u8], public_key: &Point) -> Result<Sm2Ciphertext, &'static str> {
    if public_key.is_identity() {
        return Err("Invalid public key");
    }

    let k = BigUint::from(1234567890u32) % N.clone();

    let c1 = scalar_mul_fixed_base(&k);

    let point_pub_k = scalar_mul(&k, public_key);
    let x2 = pad_to_32_bytes(&point_pub_k.x.to_bytes_be());
    let y2 = pad_to_32_bytes(&point_pub_k.y.to_bytes_be());

    let mut kdf_input = Vec::new();
    kdf_input.extend_from_slice(&x2);
    kdf_input.extend_from_slice(&y2);
    let t = kdf(&kdf_input, message.len());

    if t.iter().all(|&b| b == 0) {
        return Err("KDF failed");
    }

    let c2: Vec<u8> = message.iter().zip(t.iter()).map(|(m, k)| m ^ k).collect();

    let mut hash_input = Vec::new();
    hash_input.extend_from_slice(&x2);
    hash_input.extend_from_slice(message);
    hash_input.extend_from_slice(&y2);
    let c3 = sm3_hash(&hash_input);

    Ok(Sm2Ciphertext { c1, c2, c3 })
}

pub fn sm2_decrypt(
    ciphertext: &Sm2Ciphertext,
    private_key: &BigUint,
) -> Result<Vec<u8>, &'static str> {
    if ciphertext.c1.is_identity() {
        return Err("Invalid ciphertext");
    }

    let point_s = scalar_mul(private_key, &ciphertext.c1);
    let x2 = pad_to_32_bytes(&point_s.x.to_bytes_be());
    let y2 = pad_to_32_bytes(&point_s.y.to_bytes_be());

    let mut kdf_input = Vec::new();
    kdf_input.extend_from_slice(&x2);
    kdf_input.extend_from_slice(&y2);
    let t = kdf(&kdf_input, ciphertext.c2.len());

    if t.iter().all(|&b| b == 0) {
        return Err("KDF failed");
    }

    let plaintext: Vec<u8> = ciphertext
        .c2
        .iter()
        .zip(t.iter())
        .map(|(c, k)| c ^ k)
        .collect();

    let mut hash_input = Vec::new();
    hash_input.extend_from_slice(&x2);
    hash_input.extend_from_slice(&plaintext);
    hash_input.extend_from_slice(&y2);
    let u = sm3_hash(&hash_input);

    if u != ciphertext.c3 {
        return Err("Decryption failed: hash mismatch");
    }

    Ok(plaintext)
}

fn pad_to_32_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut result = [0u8; 32];
    let start = 32 - bytes.len().min(32);
    result[start..].copy_from_slice(&bytes[..bytes.len().min(32)]);
    result
}

fn kdf(z: &[u8], klen: usize) -> Vec<u8> {
    if klen == 0 {
        return Vec::new();
    }

    let mut ct = 1u32;
    let mut k = Vec::new();

    while k.len() < klen {
        let mut input = z.to_vec();
        input.extend_from_slice(&ct.to_be_bytes());
        let h = sm3_hash(&input);
        k.extend_from_slice(&h);
        ct += 1;
    }

    k.truncate(klen);
    k
}
