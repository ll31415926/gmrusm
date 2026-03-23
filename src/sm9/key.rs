use crate::sm3::sm3::sm3_hash;
use crate::sm9::curve::{PointG1, PointG2};
use crate::sm9::field::{Fp, Fp2, B, N};
use num_bigint::BigUint;
use num_traits::{One, Zero};
use rand_core::{CryptoRng, RngCore};

pub const HID_SIGN: u8 = 0x01;
pub const HID_ENC: u8 = 0x03;
pub const HID_EXCHANGE: u8 = 0x02;

#[derive(Clone, Debug)]
pub struct Sm9MasterKey {
    pub private_key: BigUint,
    pub public_key_g1: PointG1,
    pub public_key_g2: PointG2,
}

impl Sm9MasterKey {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut key_bytes = [0u8; 32];
        rng.fill_bytes(&mut key_bytes);

        let mut private_key = BigUint::from_bytes_be(&key_bytes);
        private_key = (&private_key % (&*N - BigUint::one())) + BigUint::one();

        let public_key_g1 = PointG1::generator().scalar_mul(&private_key);
        let public_key_g2 = PointG2::generator().scalar_mul(&private_key);

        Sm9MasterKey {
            private_key,
            public_key_g1,
            public_key_g2,
        }
    }

    pub fn from_private_key(private_key: BigUint) -> Self {
        let public_key_g1 = PointG1::generator().scalar_mul(&private_key);
        let public_key_g2 = PointG2::generator().scalar_mul(&private_key);

        Sm9MasterKey {
            private_key,
            public_key_g1,
            public_key_g2,
        }
    }

    pub fn generate_user_key(&self, user_id: &[u8], hid: u8) -> Sm9UserKey {
        let user_id_hash = hash_user_id(user_id, hid);

        let t1 = (&user_id_hash + &self.private_key) % &*N;
        if t1.is_zero() {
            panic!("Invalid user key: t1 is zero");
        }

        let t1_inv = t1.modinv(&*N).unwrap();
        let t2 = (&self.private_key * &t1_inv) % &*N;

        let user_public_g1 = PointG1::generator().scalar_mul(&t1);
        let user_private_g2 = PointG2::generator().scalar_mul(&t2);

        Sm9UserKey {
            private_key: t2.clone(),
            private_key_g2: user_private_g2,
            public_key_g1: user_public_g1,
            user_id: user_id.to_vec(),
            hid,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Sm9UserKey {
    pub private_key: BigUint,
    pub private_key_g2: PointG2,
    pub public_key_g1: PointG1,
    pub user_id: Vec<u8>,
    pub hid: u8,
}

impl Sm9UserKey {
    pub fn new(private_key: BigUint, user_id: &[u8], hid: u8) -> Self {
        let public_key_g1 = PointG1::generator().scalar_mul(&private_key);
        let private_key_g2 = PointG2::generator().scalar_mul(&private_key);

        Sm9UserKey {
            private_key,
            private_key_g2,
            public_key_g1,
            user_id: user_id.to_vec(),
            hid,
        }
    }

    pub fn sign_key(&self) -> &BigUint {
        &self.private_key
    }

    pub fn decrypt_key(&self) -> &BigUint {
        &self.private_key
    }
}

pub fn hash_user_id(user_id: &[u8], hid: u8) -> BigUint {
    let mut input = Vec::new();
    input.extend_from_slice(user_id);
    input.push(hid);

    let h = sm3_hash(&input);
    BigUint::from_bytes_be(&h)
}

pub fn hash_to_field(data: &[u8]) -> Fp {
    let h = sm3_hash(data);
    let n = BigUint::from_bytes_be(&h);
    Fp::new(n)
}

pub fn hash_to_g1(data: &[u8]) -> PointG1 {
    let fp = hash_to_field(data);

    let mut x = fp;
    loop {
        let x_sq = &x * &x;
        let x_cubed = &x_sq * &x;
        let rhs = Fp::new(&x_cubed.0 + &*B);

        if let Some(y) = rhs.sqrt() {
            return PointG1::new(x, y);
        }

        let h = sm3_hash(&x.to_bytes_be());
        x = Fp::new(BigUint::from_bytes_be(&h));
    }
}

pub fn hash_to_g2(data: &[u8]) -> PointG2 {
    let fp = hash_to_field(data);
    let _fp2 = Fp2::new(fp, Fp::zero());

    let g2 = PointG2::generator();
    let scalar = BigUint::from_bytes_be(&sm3_hash(data));
    g2.scalar_mul(&scalar)
}
