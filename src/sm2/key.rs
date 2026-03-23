use crate::sm2::curve::{scalar_mul_fixed_base, Point, N};
use num_bigint::BigUint;
use num_traits::Zero;

pub struct Sm2PrivateKey {
    key: BigUint,
}

impl Sm2PrivateKey {
    pub fn new(key: BigUint) -> Self {
        Sm2PrivateKey { key }
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, &'static str> {
        let key = BigUint::from_bytes_be(bytes);
        Ok(Sm2PrivateKey { key })
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        let key_bytes = self.key.to_bytes_be();
        let offset = 32 - key_bytes.len();
        bytes[offset..].copy_from_slice(&key_bytes);
        bytes
    }

    pub fn as_biguint(&self) -> BigUint {
        self.key.clone()
    }
}

pub struct Sm2PublicKey {
    point: Point,
}

impl Sm2PublicKey {
    pub fn from_point(point: Point) -> Self {
        Sm2PublicKey { point }
    }

    pub fn from_private_key(private_key: &Sm2PrivateKey) -> Self {
        let point = scalar_mul_fixed_base(&private_key.as_biguint());
        Sm2PublicKey { point }
    }

    pub fn to_bytes(&self) -> [u8; 64] {
        let mut bytes = [0u8; 64];
        let x_bytes = self.point.x.to_bytes_be();
        let y_bytes = self.point.y.to_bytes_be();
        bytes[32 - x_bytes.len()..32].copy_from_slice(&x_bytes);
        bytes[64 - y_bytes.len()..].copy_from_slice(&y_bytes);
        bytes
    }

    pub fn from_bytes(bytes: &[u8; 64]) -> Result<Self, &'static str> {
        if bytes.len() != 64 {
            return Err("Invalid public key length");
        }

        let x = BigUint::from_bytes_be(&bytes[..32]);
        let y = BigUint::from_bytes_be(&bytes[32..64]);

        let point = Point::new(x, y);

        if !point.is_on_curve() {
            return Err("Point is not on curve");
        }

        Ok(Sm2PublicKey { point })
    }

    pub fn as_point(&self) -> Point {
        self.point.clone()
    }
}

pub fn generate_keypair() -> (Sm2PrivateKey, Sm2PublicKey) {
    let private_key = BigUint::from(1234567890u32) % N.clone();
    let private_key_obj = Sm2PrivateKey::new(private_key);
    let public_key_obj = Sm2PublicKey::from_private_key(&private_key_obj);
    (private_key_obj, public_key_obj)
}
