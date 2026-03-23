use crate::sm3::sm3::sm3_hash;
use crate::sm9::curve::{PointG1, PointG2};
use crate::sm9::field::N;
use crate::sm9::key::{hash_user_id, Sm9MasterKey, Sm9UserKey, HID_EXCHANGE};
use crate::sm9::pairing::sm9_pairing;
use num_bigint::BigUint;
use num_traits::{One, Zero};
use rand_core::{CryptoRng, RngCore};

pub struct Sm9KeyExchange {
    pub user_id: Vec<u8>,
    pub user_key: Sm9UserKey,
    pub other_user_id: Vec<u8>,
    pub master_public_g1: PointG1,
    pub master_public_g2: PointG2,
    pub r: Option<BigUint>,
    pub r_point: Option<PointG1>,
}

impl Sm9KeyExchange {
    pub fn new(
        user_id: &[u8],
        user_key: Sm9UserKey,
        other_user_id: &[u8],
        master_public_g1: PointG1,
        master_public_g2: PointG2,
    ) -> Self {
        Sm9KeyExchange {
            user_id: user_id.to_vec(),
            user_key,
            other_user_id: other_user_id.to_vec(),
            master_public_g1,
            master_public_g2,
            r: None,
            r_point: None,
        }
    }

    pub fn generate_ephemeral<R: RngCore + CryptoRng>(&mut self, rng: &mut R) -> PointG1 {
        let mut rand_bytes = [0u8; 32];
        rng.fill_bytes(&mut rand_bytes);
        let r = BigUint::from_bytes_be(&rand_bytes) % &*N;

        let g1 = PointG1::generator();
        let other_user_id_hash = hash_user_id(&self.other_user_id, HID_EXCHANGE);
        let other_q = g1
            .scalar_mul(&other_user_id_hash)
            .add(&self.master_public_g1);
        let r_point = other_q.scalar_mul(&r);

        self.r = Some(r);
        self.r_point = Some(r_point.clone());

        r_point
    }

    pub fn compute_shared_key(
        &self,
        other_r_point: &PointG1,
        is_initiator: bool,
    ) -> Result<[u8; 32], &'static str> {
        let r = self.r.as_ref().ok_or("Ephemeral key not generated")?;
        let r_point = self
            .r_point
            .as_ref()
            .ok_or("Ephemeral point not generated")?;

        let g2 = PointG2::generator();

        // Compute g1, g2, g3 according to SM9 standard
        // g1 = e(Ppub, P2)^r for initiator, e(R_A, private_key_B) for responder
        // g2 = e(R_B, private_key_A) for initiator, e(Ppub, P2)^r for responder
        // g3 = g2^r for initiator, g1^r for responder
        // This ensures both parties compute the same values

        let (g1, g2_val, g3);

        if is_initiator {
            // Initiator (A): g1 = e(Ppub, G2)^r, g2 = e(R_B, private_key_A), g3 = g2^r
            let g1_pairing = sm9_pairing(&self.master_public_g1, &g2);
            g1 = g1_pairing.pow(r);

            let g2_pairing = sm9_pairing(other_r_point, &self.user_key.private_key_g2);
            g2_val = g2_pairing.clone();
            g3 = g2_pairing.pow(r);
        } else {
            // Responder (B): g1 = e(R_A, private_key_B), g2 = e(Ppub, G2)^r, g3 = g1^r
            let g1_pairing = sm9_pairing(other_r_point, &self.user_key.private_key_g2);
            g1 = g1_pairing.clone();

            let g2_pairing = sm9_pairing(&self.master_public_g1, &g2);
            g2_val = g2_pairing.pow(r);
            g3 = g1_pairing.pow(r);
        }

        let mut kdf_input = Vec::new();

        kdf_input.extend_from_slice(&fp12_to_bytes(&g1.value));
        kdf_input.extend_from_slice(&fp12_to_bytes(&g2_val.value));
        kdf_input.extend_from_slice(&fp12_to_bytes(&g3.value));

        if is_initiator {
            kdf_input.extend_from_slice(&self.user_id);
            kdf_input.extend_from_slice(&self.other_user_id);
            kdf_input.extend_from_slice(&r_point.to_bytes());
            kdf_input.extend_from_slice(&other_r_point.to_bytes());
        } else {
            kdf_input.extend_from_slice(&self.other_user_id);
            kdf_input.extend_from_slice(&self.user_id);
            kdf_input.extend_from_slice(&other_r_point.to_bytes());
            kdf_input.extend_from_slice(&r_point.to_bytes());
        }

        let shared_key = derive_key(&kdf_input, 32);

        let mut result = [0u8; 32];
        result.copy_from_slice(&shared_key);

        Ok(result)
    }
}

fn fp12_to_bytes(fp12: &crate::sm9::field::Fp12) -> Vec<u8> {
    let mut bytes = Vec::new();
    let coeffs = fp12.to_coeffs();
    for c in coeffs.iter() {
        bytes.extend_from_slice(&c.a.to_bytes_be());
        bytes.extend_from_slice(&c.b.to_bytes_be());
    }
    bytes
}

pub fn sm9_key_exchange(
    user_a_id: &[u8],
    user_a_key: &Sm9UserKey,
    user_b_id: &[u8],
    user_b_key: &Sm9UserKey,
    master_public_g1: &PointG1,
    master_public_g2: &PointG2,
) -> Result<([u8; 32], [u8; 32]), &'static str> {
    let mut exchange_a = Sm9KeyExchange::new(
        user_a_id,
        user_a_key.clone(),
        user_b_id,
        master_public_g1.clone(),
        master_public_g2.clone(),
    );

    let mut exchange_b = Sm9KeyExchange::new(
        user_b_id,
        user_b_key.clone(),
        user_a_id,
        master_public_g1.clone(),
        master_public_g2.clone(),
    );

    use rand_core::OsRng;
    let r_a_point = exchange_a.generate_ephemeral(&mut OsRng);
    let r_b_point = exchange_b.generate_ephemeral(&mut OsRng);

    let key_a = exchange_a.compute_shared_key(&r_b_point, true)?;
    let key_b = exchange_b.compute_shared_key(&r_a_point, false)?;

    Ok((key_a, key_b))
}

fn derive_key(input: &[u8], klen: usize) -> Vec<u8> {
    let mut key = vec![0u8; klen];

    let mut counter = 1u32;
    let mut offset = 0;

    while offset < klen {
        let mut hash_input = input.to_vec();
        hash_input.extend_from_slice(&counter.to_be_bytes());
        let h = sm3_hash(&hash_input);

        let copy_len = std::cmp::min(32, klen - offset);
        key[offset..offset + copy_len].copy_from_slice(&h[..copy_len]);

        counter += 1;
        offset += 32;
    }

    key
}
