use crate::sm9::field::{Fp, Fp12, Fp2, Fp6};
use num_bigint::BigUint;
use num_traits::Zero;

pub const SM9_G1_X: &str = "93DE051D62BF718FF5ED0704487D01D6E1E4086909DC3280E8C4E4817C66DDDD";
pub const SM9_G1_Y: &str = "21FE8DDA4F21E607631065125C395BBC1C1C00CBFA6024350C464CD70A3EA616";
pub const SM9_G2_X_A: &str = "85AEF3D078640C98597B6027B441A01FF1DD2C190F5E93C454806C11D8806141";
pub const SM9_G2_X_B: &str = "3722755292130B08D2AAB97FD34EC120EE265948D19C17ABF9B7213BAF82D65B";
pub const SM9_G2_Y_A: &str = "17509B092E845C1266BA0D262CBEE6ED0736A96FA347C8BD856DC76B84EBEB96";
pub const SM9_G2_Y_B: &str = "A7CF28D519BE3DA65F3170153D278FF247EFBA98A71A08116215BBA5C999A7C7";

lazy_static::lazy_static! {
    pub static ref G1: PointG1 = PointG1::new(
        Fp::from_hex(SM9_G1_X),
        Fp::from_hex(SM9_G1_Y)
    );
    // G2 generator - note: gmsm uses x*u + y format (imaginary first)
    // Rust Fp2 uses a + b*u format (real first)
    // So we swap the components: gmsm.x -> Rust.b, gmsm.y -> Rust.a
    pub static ref G2: PointG2 = PointG2 {
        x: Fp2::new(Fp::from_hex(SM9_G2_X_B), Fp::from_hex(SM9_G2_X_A)),
        y: Fp2::new(Fp::from_hex(SM9_G2_Y_B), Fp::from_hex(SM9_G2_Y_A)),
        z: Fp2::one(),
        infinity: false,
    };
}

#[derive(Clone, Debug)]
pub struct PointG1 {
    pub x: Fp,
    pub y: Fp,
    pub infinity: bool,
}

impl PointG1 {
    pub fn new(x: Fp, y: Fp) -> Self {
        PointG1 {
            x,
            y,
            infinity: false,
        }
    }

    pub fn identity() -> Self {
        PointG1 {
            x: Fp::zero(),
            y: Fp::zero(),
            infinity: true,
        }
    }

    pub fn generator() -> Self {
        G1.clone()
    }

    pub fn is_identity(&self) -> bool {
        self.infinity
    }

    /// Convert to affine coordinates (for G1, it's already affine)
    pub fn to_affine(&self) -> PointG1 {
        self.clone()
    }

    pub fn is_on_curve(&self) -> bool {
        if self.is_identity() {
            return true;
        }
        let y_squared = &self.y * &self.y;
        let x_sq = &self.x * &self.x;
        let x_cubed = &x_sq * &self.x;
        let rhs = Fp::new(&x_cubed.0 + &*crate::sm9::field::B);
        y_squared == rhs
    }

    pub fn add(&self, other: &PointG1) -> PointG1 {
        if self.is_identity() {
            return other.clone();
        }
        if other.is_identity() {
            return self.clone();
        }

        if self.x == other.x {
            if self.y == other.y {
                return self.double();
            } else {
                return PointG1::identity();
            }
        }

        let dx: Fp = &other.x - &self.x;
        let dx_inv = dx.modinv().unwrap();
        let lambda = &(&other.y - &self.y) * &dx_inv;

        let lambda_sq = &lambda * &lambda;
        let x3 = &(&lambda_sq - &self.x) - &other.x;
        let y3 = &(&lambda * &(&self.x - &x3)) - &self.y;

        PointG1::new(x3, y3)
    }

    pub fn double(&self) -> PointG1 {
        if self.is_identity() {
            return self.clone();
        }

        let two = Fp::from_u64(2);
        let three = Fp::from_u64(3);

        let x_sq = &self.x * &self.x;
        let numerator = &(&three * &x_sq);
        let denominator = &two * &self.y;
        let denom_inv = denominator.modinv().unwrap();
        let lambda = numerator * &denom_inv;

        let lambda_sq = &lambda * &lambda;
        let two_x = &self.x + &self.x;
        let x3 = &lambda_sq - &two_x;
        let y3 = &(&lambda * &(&self.x - &x3)) - &self.y;

        PointG1::new(x3, y3)
    }

    pub fn neg(&self) -> PointG1 {
        if self.is_identity() {
            return self.clone();
        }
        PointG1::new(self.x.clone(), -&self.y)
    }

    pub fn scalar_mul(&self, scalar: &BigUint) -> PointG1 {
        if scalar.is_zero() || self.is_identity() {
            return PointG1::identity();
        }

        let mut result = PointG1::identity();
        let mut current = self.clone();
        let scalar_bytes = scalar.to_bytes_le();

        for byte in scalar_bytes.iter() {
            for i in 0..8 {
                if (byte >> i) & 1 == 1 {
                    result = result.add(&current);
                }
                current = current.double();
            }
        }

        result
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        if self.is_identity() {
            return vec![0u8; 65];
        }

        let mut bytes = Vec::with_capacity(65);
        bytes.push(0x04);
        bytes.extend_from_slice(&self.x.to_bytes_be());
        bytes.extend_from_slice(&self.y.to_bytes_be());
        bytes
    }
}

#[derive(Clone, Debug)]
pub struct PointG2 {
    pub x: Fp2,
    pub y: Fp2,
    pub z: Fp2,
    pub infinity: bool,
}

impl PointG2 {
    pub fn new(x: Fp2, y: Fp2) -> Self {
        PointG2 {
            x,
            y,
            z: Fp2::one(),
            infinity: false,
        }
    }

    pub fn new_projective(x: Fp2, y: Fp2, z: Fp2) -> Self {
        PointG2 {
            x,
            y,
            z,
            infinity: false,
        }
    }

    pub fn identity() -> Self {
        PointG2 {
            x: Fp2::one(),
            y: Fp2::one(),
            z: Fp2::zero(),
            infinity: true,
        }
    }

    pub fn generator() -> Self {
        G2.clone()
    }

    pub fn is_identity(&self) -> bool {
        self.infinity || self.z.is_zero()
    }

    /// Convert projective coordinates to affine coordinates
    pub fn to_affine(&self) -> PointG2 {
        if self.is_identity() {
            return PointG2::identity();
        }
        if self.z.is_one() {
            return self.clone();
        }
        let z_inv = self.z.modinv().unwrap_or_else(Fp2::one);
        let z_inv_sq = z_inv.squared();
        let z_inv_cu = &z_inv_sq * &z_inv;
        PointG2::new(&self.x * &z_inv_sq, &self.y * &z_inv_cu)
    }

    pub fn add(&self, other: &PointG2) -> PointG2 {
        if self.is_identity() {
            return other.clone();
        }
        if other.is_identity() {
            return self.clone();
        }

        // Matches GmSSL sm9_z256_twist_point_add_full
        let x1 = &self.x;
        let y1 = &self.y;
        let z1 = &self.z;
        let x2 = &other.x;
        let y2 = &other.y;
        let z2 = &other.z;

        let mut t1 = z1.squared();
        let mut t2 = z2.squared();
        let mut t3 = x2 * &t1;
        let mut t4 = x1 * &t2;
        let mut t5 = &t3 + &t4;
        t3 = &t3 - &t4;
        t1 = &t1 * z1;
        t1 = &t1 * y2;
        t2 = &t2 * z2;
        t2 = &t2 * y1;
        let t6 = &t1 + &t2;
        t1 = &t1 - &t2;

        if t1.is_zero() && t3.is_zero() {
            return self.double();
        }
        if t1.is_zero() && t6.is_zero() {
            return PointG2::identity();
        }

        let mut t6 = t1.squared();
        let mut t7 = &t3 * z1;
        t7 = &t7 * z2;
        let t8 = t3.squared();
        t5 = &t5 * &t8;
        t3 = &t3 * &t8;
        t4 = &t4 * &t8;
        t6 = &t6 - &t5;
        t4 = &t4 - &t6;
        t1 = &t1 * &t4;
        t2 = &t2 * &t3;
        let y3 = &t1 - &t2;

        PointG2::new_projective(t6, y3, t7)
    }

    pub fn double(&self) -> PointG2 {
        if self.is_identity() {
            return self.clone();
        }

        // Matches GmSSL sm9_z256_twist_point_dbl
        let x1 = &self.x;
        let y1 = &self.y;
        let z1 = &self.z;

        let mut t2 = x1.squared();
        t2 = t2.triple();
        let mut y3 = y1.double();
        let z3 = &y3 * z1;
        y3 = y3.squared();
        let t3 = &y3 * x1;
        y3 = y3.squared();
        y3 = y3.div2();
        let mut x3 = t2.squared();
        let mut t1 = t3.double();
        x3 = &x3 - &t1;
        t1 = &t3 - &x3;
        t1 = &t1 * &t2;
        y3 = &t1 - &y3;

        PointG2::new_projective(x3, y3, z3)
    }

    pub fn neg(&self) -> PointG2 {
        if self.is_identity() {
            return self.clone();
        }
        PointG2::new_projective(self.x.clone(), -&self.y, self.z.clone())
    }

    pub fn scalar_mul(&self, scalar: &BigUint) -> PointG2 {
        if scalar.is_zero() || self.is_identity() {
            return PointG2::identity();
        }

        let mut result = PointG2::identity();
        let mut current = self.clone();
        let scalar_bytes = scalar.to_bytes_le();

        for byte in scalar_bytes.iter() {
            for i in 0..8 {
                if (byte >> i) & 1 == 1 {
                    result = result.add(&current);
                }
                current = current.double();
            }
        }

        result
    }
}

#[derive(Clone, Debug)]
pub struct PointGT {
    pub value: Fp12,
}

impl PointGT {
    pub fn identity() -> Self {
        PointGT { value: Fp12::one() }
    }

    pub fn is_identity(&self) -> bool {
        self.value.is_one()
    }

    pub fn new(value: Fp12) -> Self {
        PointGT { value }
    }

    /// Raise the GT element to a power
    pub fn pow(&self, exp: &BigUint) -> Self {
        PointGT {
            value: self.value.pow(exp),
        }
    }

    /// Compute the inverse of the GT element
    pub fn inverse(&self) -> Option<Self> {
        self.value.inverse().map(|v| PointGT { value: v })
    }

    /// Multiply two GT elements
    pub fn mul(&self, other: &Self) -> Self {
        PointGT {
            value: self.value.mul(&other.value),
        }
    }
}
