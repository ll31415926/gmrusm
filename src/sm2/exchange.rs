use crate::sm2::curve::{scalar_mul, scalar_mul_fixed_base, Point, N};
use crate::sm3::sm3::sm3_hash;
use num_bigint::BigUint;

#[derive(Clone, Debug)]
pub struct KeyExchangeResult {
    pub shared_key: Vec<u8>,
    pub s1: Vec<u8>,
    pub s2: Vec<u8>,
}

pub struct KeyExchanger {
    private_key: BigUint,
    public_key: Point,
}

impl KeyExchanger {
    pub fn new(private_key: &BigUint) -> Self {
        let public_key = scalar_mul_fixed_base(private_key);
        KeyExchanger {
            private_key: private_key.clone(),
            public_key,
        }
    }

    pub fn initiator_init(&self) -> (Point, BigUint) {
        let k = BigUint::from(987654321u32) % N.clone();
        let r = scalar_mul_fixed_base(&k);
        (r, k)
    }

    pub fn responder_process(
        &self,
        initiator_r: &Point,
        responder_k: &BigUint,
    ) -> Result<(Point, Vec<u8>, Vec<u8>), &'static str> {
        if initiator_r.is_identity() {
            return Err("Invalid initiator point");
        }

        let point_1 = scalar_mul_fixed_base(responder_k);
        let point_2 = scalar_mul(responder_k, initiator_r);
        let x2 = point_2.x.to_bytes_be();
        let y2 = point_2.y.to_bytes_be();

        let mut kdf_input = Vec::new();
        kdf_input.extend_from_slice(&x2);
        kdf_input.extend_from_slice(&y2);
        let t = kdf(&kdf_input, 32);

        let mut hash_input = Vec::new();
        hash_input.extend_from_slice(&x2);
        hash_input.extend_from_slice(&t);
        hash_input.extend_from_slice(&y2);
        let s1 = sm3_hash(&hash_input);

        Ok((point_1, t, s1.to_vec()))
    }

    pub fn initiator_complete(
        &self,
        responder_r: &Point,
        initiator_k: &BigUint,
        t: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
        let point_2 = scalar_mul(initiator_k, responder_r);
        let x2 = point_2.x.to_bytes_be();
        let y2 = point_2.y.to_bytes_be();

        let mut hash_input = Vec::new();
        hash_input.extend_from_slice(&x2);
        hash_input.extend_from_slice(t);
        hash_input.extend_from_slice(&y2);
        let s2 = sm3_hash(&hash_input);

        Ok((t.to_vec(), s2.to_vec()))
    }
}

fn kdf(z: &[u8], klen: usize) -> Vec<u8> {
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
