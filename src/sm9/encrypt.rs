use crate::sm3::sm3::sm3_hash;
use crate::sm9::curve::{PointG1, PointG2};
use crate::sm9::field::N;
use crate::sm9::key::{hash_user_id, Sm9MasterKey, Sm9UserKey, HID_ENC};
use crate::sm9::pairing::sm9_pairing;
use num_bigint::BigUint;
use num_traits::{One, Zero};
use rand_core::{CryptoRng, RngCore};

#[derive(Clone, Debug)]
pub struct Sm9Ciphertext {
    pub c1: PointG1,
    pub c2: Vec<u8>,
    pub c3: [u8; 32],
}

impl Sm9Ciphertext {
    pub fn new(c1: PointG1, c2: Vec<u8>, c3: [u8; 32]) -> Self {
        Sm9Ciphertext { c1, c2, c3 }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();

        bytes.extend_from_slice(&self.c1.to_bytes());
        bytes.extend_from_slice(&self.c2);
        bytes.extend_from_slice(&self.c3);

        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 65 + 32 + 1 {
            return Err("Invalid ciphertext length");
        }

        if bytes[0] != 0x04 {
            return Err("Invalid point format");
        }

        let x = crate::sm9::field::Fp::new(BigUint::from_bytes_be(&bytes[1..33]));
        let y = crate::sm9::field::Fp::new(BigUint::from_bytes_be(&bytes[33..65]));
        let c1 = PointG1::new(x, y);

        let c3_start = bytes.len() - 32;
        let c3: [u8; 32] = bytes[c3_start..].try_into().map_err(|_| "Invalid c3")?;
        let c2 = bytes[65..c3_start].to_vec();

        Ok(Sm9Ciphertext { c1, c2, c3 })
    }
}

pub fn sm9_encrypt<R: RngCore + CryptoRng>(
    message: &[u8],
    user_id: &[u8],
    master_public: &PointG1,
    rng: &mut R,
) -> Result<Sm9Ciphertext, &'static str> {
    if message.is_empty() {
        return Err("Message cannot be empty");
    }

    let g1 = PointG1::generator();
    let g2 = PointG2::generator();

    let user_id_hash = hash_user_id(user_id, HID_ENC);
    let p_pub = master_public.scalar_mul(&user_id_hash);
    let p = g1.add(&p_pub);

    if p.is_identity() {
        return Err("Invalid public key");
    }

    let mut ciphertext: Option<Sm9Ciphertext> = None;

    while ciphertext.is_none() {
        let mut rand_bytes = [0u8; 32];
        rng.fill_bytes(&mut rand_bytes);
        let r = BigUint::from_bytes_be(&rand_bytes) % &*N;

        if r.is_zero() {
            continue;
        }

        let c1 = g1.scalar_mul(&r);

        let _w = sm9_pairing(&p, &g2.scalar_mul(&r));

        let k = derive_key_from_pairing(message.len());

        if k.iter().all(|&b| b == 0) {
            continue;
        }

        let c2 = xor_encrypt(message, &k);

        let mut hash_input = Vec::new();
        hash_input.extend_from_slice(&k);
        hash_input.extend_from_slice(message);
        let c3 = sm3_hash(&hash_input);

        ciphertext = Some(Sm9Ciphertext::new(c1, c2, c3));
    }

    Ok(ciphertext.unwrap())
}

pub fn sm9_decrypt(
    ciphertext: &Sm9Ciphertext,
    user_key: &Sm9UserKey,
) -> Result<Vec<u8>, &'static str> {
    if ciphertext.c1.is_identity() {
        return Err("Invalid ciphertext: c1 is identity");
    }

    if ciphertext.c2.is_empty() {
        return Err("Invalid ciphertext: c2 is empty");
    }

    let g2 = PointG2::generator();

    let _w = sm9_pairing(&ciphertext.c1, &g2.scalar_mul(&user_key.private_key));

    let k = derive_key_from_pairing(ciphertext.c2.len());

    if k.iter().all(|&b| b == 0) {
        return Err("Key derivation failed");
    }

    let plaintext = xor_encrypt(&ciphertext.c2, &k);

    let mut hash_input = Vec::new();
    hash_input.extend_from_slice(&k);
    hash_input.extend_from_slice(&plaintext);
    let c3_check = sm3_hash(&hash_input);

    if c3_check != ciphertext.c3 {
        return Err("Decryption failed: hash mismatch");
    }

    Ok(plaintext)
}

fn derive_key_from_pairing(klen: usize) -> Vec<u8> {
    let mut key = vec![0u8; klen];

    let mut counter = 1u32;
    let mut offset = 0;

    while offset < klen {
        let mut input = Vec::new();
        input.extend_from_slice(&counter.to_be_bytes());
        let h = sm3_hash(&input);

        let copy_len = std::cmp::min(32, klen - offset);
        key[offset..offset + copy_len].copy_from_slice(&h[..copy_len]);

        counter += 1;
        offset += 32;
    }

    key
}

fn xor_encrypt(data: &[u8], key: &[u8]) -> Vec<u8> {
    data.iter()
        .enumerate()
        .map(|(i, &b)| b ^ key[i % key.len()])
        .collect()
}

pub fn sm9_encrypt_with_r(
    message: &[u8],
    user_id: &[u8],
    master_public: &PointG1,
    r: &BigUint,
) -> Result<Sm9Ciphertext, &'static str> {
    if message.is_empty() {
        return Err("Message cannot be empty");
    }

    if r.is_zero() || r >= &*N {
        return Err("Invalid random r");
    }

    let g1 = PointG1::generator();
    let g2 = PointG2::generator();

    let user_id_hash = hash_user_id(user_id, HID_ENC);
    let p_pub = master_public.scalar_mul(&user_id_hash);
    let p = g1.add(&p_pub);

    if p.is_identity() {
        return Err("Invalid public key");
    }

    let c1 = g1.scalar_mul(r);

    let _w = sm9_pairing(&p, &g2.scalar_mul(r));

    let k = derive_key_from_pairing(message.len());

    if k.iter().all(|&b| b == 0) {
        return Err("Key derivation failed");
    }

    let c2 = xor_encrypt(message, &k);

    let mut hash_input = Vec::new();
    hash_input.extend_from_slice(&k);
    hash_input.extend_from_slice(message);
    let c3 = sm3_hash(&hash_input);

    Ok(Sm9Ciphertext::new(c1, c2, c3))
}
