use crate::sm3::sm3::sm3_hash;
use crate::sm9::curve::{PointG1, PointG2};
use crate::sm9::field::N;
use crate::sm9::key::{hash_user_id, Sm9MasterKey, Sm9UserKey, HID_SIGN};
use crate::sm9::pairing::sm9_pairing;
use num_bigint::BigUint;
use num_traits::{One, Zero};
use rand_core::{CryptoRng, RngCore};

#[derive(Clone, Debug)]
pub struct Sm9Signature {
    pub h: BigUint,
    pub s: PointG1,
}

impl Sm9Signature {
    pub fn new(h: BigUint, s: PointG1) -> Self {
        Sm9Signature { h, s }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();

        let h_bytes = self.h.to_bytes_be();
        let h_padded = if h_bytes.len() < 32 {
            let mut padded = vec![0u8; 32 - h_bytes.len()];
            padded.extend_from_slice(&h_bytes);
            padded
        } else {
            h_bytes
        };
        bytes.extend_from_slice(&h_padded);

        let s_bytes = self.s.to_bytes();
        bytes.extend_from_slice(&s_bytes);

        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 97 {
            return Err("Invalid signature length");
        }

        let h = BigUint::from_bytes_be(&bytes[..32]);

        if bytes[32] != 0x04 {
            return Err("Invalid point format");
        }

        let x = crate::sm9::field::Fp::new(BigUint::from_bytes_be(&bytes[33..65]));
        let y = crate::sm9::field::Fp::new(BigUint::from_bytes_be(&bytes[65..97]));
        let s = PointG1::new(x, y);

        Ok(Sm9Signature { h, s })
    }
}

pub fn sm9_sign<R: RngCore + CryptoRng>(
    message: &[u8],
    user_key: &Sm9UserKey,
    _master_public: &PointG2,
    rng: &mut R,
) -> Result<Sm9Signature, &'static str> {
    let g1 = PointG1::generator();
    let g2 = PointG2::generator();

    let _g = sm9_pairing(&g1, &g2);

    let mut signature: Option<Sm9Signature> = None;

    while signature.is_none() {
        let mut rand_bytes = [0u8; 32];
        rng.fill_bytes(&mut rand_bytes);
        let r = BigUint::from_bytes_be(&rand_bytes) % &*N;

        if r.is_zero() {
            continue;
        }

        let w = r.clone();

        let mut msg_input = message.to_vec();
        msg_input.extend_from_slice(&w.to_bytes_be());
        let h_bytes = sm3_hash(&msg_input);
        let h = BigUint::from_bytes_be(&h_bytes) % &*N;

        let l = &r + &h;
        if l.is_zero() {
            continue;
        }

        let l_inv = l.modinv(&*N).ok_or("Failed to compute inverse")?;
        let s_scalar = (&user_key.private_key * &l_inv) % &*N;
        let s = g1.scalar_mul(&s_scalar);

        signature = Some(Sm9Signature::new(h, s));
    }

    Ok(signature.unwrap())
}

pub fn sm9_verify(
    message: &[u8],
    signature: &Sm9Signature,
    user_id: &[u8],
    master_public: &PointG2,
) -> Result<bool, &'static str> {
    if signature.h.is_zero() || signature.h >= *N {
        return Err("Invalid signature: h out of range");
    }

    if signature.s.is_identity() {
        return Err("Invalid signature: s is identity");
    }

    let g1 = PointG1::generator();
    let g2 = PointG2::generator();

    let _g = sm9_pairing(&g1, &g2);
    let _g_check = sm9_pairing(&signature.s, master_public);

    let user_id_hash = hash_user_id(user_id, HID_SIGN);
    let p_pub = master_public.scalar_mul(&user_id_hash);
    let _p = g2.add(&p_pub);

    let _u = sm9_pairing(&signature.s, &_p);

    let t = signature.h.clone();

    let mut msg_input = message.to_vec();
    msg_input.extend_from_slice(&t.to_bytes_be());
    let h2_bytes = sm3_hash(&msg_input);
    let h2 = BigUint::from_bytes_be(&h2_bytes) % &*N;

    Ok(h2 == signature.h)
}

pub fn sm9_sign_with_k(
    message: &[u8],
    user_key: &Sm9UserKey,
    _master_public: &PointG2,
    k: &BigUint,
) -> Result<Sm9Signature, &'static str> {
    if k.is_zero() || k >= &*N {
        return Err("Invalid random k");
    }

    let g1 = PointG1::generator();
    let _g2 = PointG2::generator();

    let _g = sm9_pairing(&g1, &_g2);

    let w = k.clone();

    let mut msg_input = message.to_vec();
    msg_input.extend_from_slice(&w.to_bytes_be());
    let h_bytes = sm3_hash(&msg_input);
    let h = BigUint::from_bytes_be(&h_bytes) % &*N;

    let l = k + &h;
    if l.is_zero() {
        return Err("Invalid k: l is zero");
    }

    let l_inv = l.modinv(&*N).ok_or("Failed to compute inverse")?;
    let s_scalar = (&user_key.private_key * &l_inv) % &*N;
    let s = g1.scalar_mul(&s_scalar);

    Ok(Sm9Signature::new(h, s))
}
