use crate::sm2::curve::{scalar_mul, scalar_mul_fixed_base, Point, A, B, G, N};
use crate::sm3::sm3::sm3_hash as sm3_hash_func;
use num_bigint::BigUint;
use num_traits::{One, Zero};

const DEFAULT_USER_ID: &[u8] = b"1234567812345678";

#[derive(Clone, Debug)]
pub struct Sm2Signature {
    pub r: BigUint,
    pub s: BigUint,
}

impl Sm2Signature {
    pub fn new(r: BigUint, s: BigUint) -> Self {
        Sm2Signature { r, s }
    }

    pub fn to_bytes(&self) -> [u8; 64] {
        let mut bytes = [0u8; 64];
        let r_bytes = self.r.to_bytes_be();
        let s_bytes = self.s.to_bytes_be();
        bytes[32 - r_bytes.len()..32].copy_from_slice(&r_bytes);
        bytes[64 - s_bytes.len()..].copy_from_slice(&s_bytes);
        bytes
    }

    pub fn from_bytes(bytes: &[u8; 64]) -> Result<Self, &'static str> {
        if bytes.len() != 64 {
            return Err("Invalid signature length");
        }
        let r = BigUint::from_bytes_be(&bytes[..32]);
        let s = BigUint::from_bytes_be(&bytes[32..64]);
        Ok(Sm2Signature { r, s })
    }
}

pub fn sm2_sign(
    message: &[u8],
    private_key: &BigUint,
    k: &BigUint,
) -> Result<Sm2Signature, &'static str> {
    if private_key.is_zero() || private_key >= &*N {
        return Err("Invalid private key");
    }

    let za = compute_za(DEFAULT_USER_ID);

    let mut msg_hash_input = Vec::new();
    msg_hash_input.extend_from_slice(&za);
    msg_hash_input.extend_from_slice(message);
    let e_hash = sm3_hash(&msg_hash_input);
    let e = BigUint::from_bytes_be(&e_hash);

    let point_k = scalar_mul_fixed_base(k);
    let x1 = &point_k.x;

    let r = (e + x1) % &*N;
    if r.is_zero() || (&r + k) == *N {
        return Err("Invalid r");
    }

    let d_plus_1 = private_key + BigUint::one();
    let d_plus_1_inv = d_plus_1.modinv(&*N).ok_or("Failed to compute inverse")?;

    let r_times_d = (&r * private_key) % &*N;
    let k_plus_n = k + &*N;
    let k_minus_r_d = if k_plus_n >= r_times_d {
        (k_plus_n - r_times_d) % &*N
    } else {
        (k_plus_n + &*N - r_times_d) % &*N
    };
    let s = (d_plus_1_inv * k_minus_r_d) % &*N;

    if s.is_zero() {
        return Err("Invalid s");
    }

    Ok(Sm2Signature { r, s })
}

pub fn sm2_verify(
    message: &[u8],
    public_key: &Point,
    signature: &Sm2Signature,
    user_id: &[u8],
) -> Result<bool, &'static str> {
    if signature.r.is_zero() || signature.r >= N.clone() {
        return Err("Invalid signature r");
    }

    if signature.s.is_zero() || signature.s >= N.clone() {
        return Err("Invalid signature s");
    }

    let za = compute_za(user_id);

    let mut msg_hash_input = Vec::new();
    msg_hash_input.extend_from_slice(&za);
    msg_hash_input.extend_from_slice(message);
    let e_hash = sm3_hash(&msg_hash_input);
    let e = BigUint::from_bytes_be(&e_hash);

    let t = (&signature.r + &signature.s) % &*N;
    if t.is_zero() {
        return Ok(false);
    }

    let point_s_g = scalar_mul_fixed_base(&signature.s);
    let point_t_pa = scalar_mul(&t, public_key);
    let point = point_s_g.add(&point_t_pa);

    if point.is_identity() {
        return Ok(false);
    }

    let v = (&e + &point.x) % &*N;

    Ok(v == signature.r)
}

fn compute_za(user_id: &[u8]) -> [u8; 32] {
    let entl = (user_id.len() * 8) as u16;

    let mut za_input = Vec::new();
    za_input.extend_from_slice(&entl.to_be_bytes());
    za_input.extend_from_slice(user_id);
    za_input.extend_from_slice(&A.to_bytes_be());
    za_input.extend_from_slice(&B.to_bytes_be());
    za_input.extend_from_slice(&G.x.to_bytes_be());
    za_input.extend_from_slice(&G.y.to_bytes_be());

    sm3_hash(&za_input)
}

fn sm3_hash(data: &[u8]) -> [u8; 32] {
    sm3_hash_func(data)
}
