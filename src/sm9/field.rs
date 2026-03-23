use num_bigint::BigUint;
use num_integer::Integer;
use num_traits::{Num, One, Zero};
use std::ops::{Add, Mul, Neg, Sub};

pub const SM9_P: &str = "B640000002A3A6F1D603AB4FF58EC74521F2934B1A7AEEDBE56F9B27E351457D";
pub const SM9_N: &str = "B640000002A3A6F1D603AB4FF58EC74449F2934B18EA8BEEE56EE19CD69ECF25";
pub const SM9_B: &str = "0000000000000000000000000000000000000000000000000000000000000005";

lazy_static::lazy_static! {
    pub static ref P: BigUint = BigUint::from_str_radix(SM9_P, 16).unwrap();
    pub static ref N: BigUint = BigUint::from_str_radix(SM9_N, 16).unwrap();
    pub static ref B: BigUint = BigUint::from_str_radix(SM9_B, 16).unwrap();

    // Frobenius constants from gmsm
    // vToPMinus1 = v^(p-1), vToPMinus1 ^ 2 = p - 1
    pub static ref V_TO_P_MINUS_1: Fp = Fp::from_hex("6c648de5dc0a3f2cf55acc93ee0baf159f9d411806dc5177f5b21fd3da24d011");

    // wToPMinus1 = w^(p-1) = frobConstant
    pub static ref W_TO_P_MINUS_1: Fp = Fp::from_hex("3f23ea58e5720bdb843c6cfa9c08674947c5c86e0ddd04eda91d8354377b698b");

    // w2ToPMinus1 = (w^2)^(p-1)
    pub static ref W2_TO_P_MINUS_1: Fp = Fp::from_hex("0000000000000000f300000002a3a6f2780272354f8b78f4d5fc11967be65334");

    // wToP2Minus1 = w^(p^2-1)
    pub static ref W_TO_P2_MINUS_1: Fp = Fp::from_hex("0000000000000000f300000002a3a6f2780272354f8b78f4d5fc11967be65334");

    // w2ToP2Minus1 = (w^2)^(p^2-1)
    pub static ref W2_TO_P2_MINUS_1: Fp = Fp::from_hex("0000000000000000f300000002a3a6f2780272354f8b78f4d5fc11967be65333");

    // vToPMinus1Mw2ToPMinus1 = vToPMinus1 * w2ToPMinus1
    pub static ref V_TO_P_MINUS_1_M_W2_TO_P_MINUS_1: Fp = Fp::from_hex("2d40a38cf6983351711e5f99520347cc57d778a9f8ff4c8a4c949c7fa2a96686");
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fp(pub BigUint);

impl Fp {
    pub fn new(value: BigUint) -> Self {
        Fp(value.mod_floor(&*P))
    }

    pub fn zero() -> Self {
        Fp(BigUint::zero())
    }

    pub fn one() -> Self {
        Fp(BigUint::one())
    }

    pub fn from_u64(n: u64) -> Self {
        Fp::new(BigUint::from(n))
    }

    pub fn from_hex(s: &str) -> Self {
        Fp::new(BigUint::from_str_radix(s, 16).unwrap())
    }

    pub fn is_zero(&self) -> bool {
        self.0.is_zero()
    }

    pub fn is_one(&self) -> bool {
        self.0 == BigUint::one()
    }

    pub fn modinv(&self) -> Option<Self> {
        if self.is_zero() {
            return None;
        }
        self.0.modinv(&*P).map(Fp)
    }

    pub fn sqrt(&self) -> Option<Self> {
        if self.is_zero() {
            return Some(Fp::zero());
        }

        let p_minus_1 = &*P - BigUint::one();
        let exp = (&p_minus_1 + BigUint::one()) >> 1;

        let result = self.modpow(&exp);
        if &result * &result == *self {
            Some(result)
        } else {
            None
        }
    }

    pub fn modpow(&self, exp: &BigUint) -> Self {
        if exp.is_zero() {
            return Fp::one();
        }

        let mut result = Fp::one();
        let mut base = self.clone();
        let mut e = exp.clone();

        while !e.is_zero() {
            if &e % 2u32 == BigUint::one() {
                result = &result * &base;
            }
            base = &base * &base;
            e >>= 1;
        }

        result
    }

    pub fn to_bytes_be(&self) -> Vec<u8> {
        let bytes = self.0.to_bytes_be();
        let target_len = 32;
        if bytes.len() < target_len {
            let mut padded = vec![0u8; target_len - bytes.len()];
            padded.extend_from_slice(&bytes);
            padded
        } else {
            bytes
        }
    }
}

impl Add for Fp {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        Fp::new(&self.0 + &other.0)
    }
}

impl Add for &Fp {
    type Output = Fp;

    fn add(self, other: Self) -> Fp {
        Fp::new(&self.0 + &other.0)
    }
}

impl Sub for Fp {
    type Output = Self;

    fn sub(self, other: Self) -> Self {
        Fp::new(if self.0 >= other.0 {
            &self.0 - &other.0
        } else {
            &*P - (&other.0 - &self.0)
        })
    }
}

impl Sub for &Fp {
    type Output = Fp;

    fn sub(self, other: Self) -> Fp {
        Fp::new(if &self.0 >= &other.0 {
            &self.0 - &other.0
        } else {
            &*P - (&other.0 - &self.0)
        })
    }
}

impl Mul for Fp {
    type Output = Self;

    fn mul(self, other: Self) -> Self {
        Fp::new(&self.0 * &other.0)
    }
}

impl Mul for &Fp {
    type Output = Fp;

    fn mul(self, other: Self) -> Fp {
        Fp::new(&self.0 * &other.0)
    }
}

impl Neg for Fp {
    type Output = Self;

    fn neg(self) -> Self {
        if self.is_zero() {
            self
        } else {
            Fp(&*P - &self.0)
        }
    }
}

impl Neg for &Fp {
    type Output = Fp;

    fn neg(self) -> Fp {
        if self.is_zero() {
            self.clone()
        } else {
            Fp(&*P - &self.0)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fp2 {
    pub a: Fp,
    pub b: Fp,
}

impl Fp2 {
    pub fn zero() -> Self {
        Fp2 {
            a: Fp::zero(),
            b: Fp::zero(),
        }
    }

    pub fn one() -> Self {
        Fp2 {
            a: Fp::one(),
            b: Fp::zero(),
        }
    }

    pub fn new(a: Fp, b: Fp) -> Self {
        Fp2 { a, b }
    }

    pub fn from_u64(n: u64) -> Self {
        Fp2::new(Fp::from_u64(n), Fp::zero())
    }

    /// Create Fp2 from a single Fp element (imaginary part is zero)
    pub fn from_fp(fp: &Fp) -> Self {
        Fp2::new(fp.clone(), Fp::zero())
    }

    pub fn is_zero(&self) -> bool {
        self.a.is_zero() && self.b.is_zero()
    }

    pub fn is_one(&self) -> bool {
        self.a.is_one() && self.b.is_zero()
    }

    pub fn conjugate(&self) -> Self {
        Fp2 {
            a: self.a.clone(),
            b: -&self.b,
        }
    }

    pub fn modinv(&self) -> Option<Self> {
        // For Fp2 = Fp[u]/(u^2 + 2), (a + b*u)^-1 = (a - b*u)/(a^2 + 2*b^2)
        let b2 = &self.b * &self.b;
        let norm = &self.a * &self.a + b2.clone() + b2;
        norm.modinv().map(|inv| Fp2 {
            a: &self.a * &inv,
            b: (-&self.b) * inv,
        })
    }

    pub fn frobenius(&self) -> Fp2 {
        Fp2::new(self.a.clone(), -&self.b)
    }

    pub fn frobenius_p2(&self) -> Fp2 {
        // (a + b*i)^(p^2) = a + b*i (since p^2 = 1 mod 4 for BN curves)
        // Actually for BN curves, p^2 = 1 mod 12, so i^(p^2) = i
        // So (a + b*i)^(p^2) = a + b*i
        self.clone()
    }

    pub fn squared(&self) -> Fp2 {
        // For Fp2 = Fp[i]/(i^2 + 2), i^2 = -2
        // (a + b*i)^2 = a^2 - 2*b^2 + 2*a*b*i
        // Using Karatsuba: (a+b)(a-b) = a^2 - b^2, but we need a^2 - 2*b^2
        // So: (a + b*i)^2 = (a^2 - 2*b^2) + (2*a*b)*i
        let a_sqr = self.a.modpow(&BigUint::from(2u32));
        let b_sqr = self.b.modpow(&BigUint::from(2u32));
        let ab = &self.a * &self.b;
        Fp2::new(a_sqr - b_sqr.clone() - b_sqr, ab.clone() + ab)
    }

    pub fn inverse(&self) -> Option<Fp2> {
        self.modinv()
    }

    /// Swap a and b components
    /// This is used for converting between gmsm representation (x*u + y) and Rust representation (a + b*u)
    /// where a = y and b = x
    pub fn swap(&self) -> Fp2 {
        Fp2::new(self.b.clone(), self.a.clone())
    }

    pub fn mul_scalar(&self, scalar: &Fp) -> Fp2 {
        Fp2::new(&self.a * scalar, &self.b * scalar)
    }

    pub fn unitary_inverse(&self) -> Fp2 {
        self.conjugate()
    }

    pub fn scale(&self, factor: &Fp2) -> Fp2 {
        self * factor
    }

    pub fn triple(&self) -> Fp2 {
        let a2 = &self.a + &self.a;
        let b2 = &self.b + &self.b;
        let a3 = &a2 + &self.a;
        let b3 = &b2 + &self.b;
        Fp2::new(a3, b3)
    }

    pub fn div2(&self) -> Fp2 {
        let two_inv = Fp::from_u64(2).modinv().unwrap();
        Fp2::new(&self.a * &two_inv, &self.b * &two_inv)
    }

    /// Square and multiply by u (the generator of Fp2)
    /// Based on gmsm gfp2SquareU:
    /// gmsm representation: (x, y) where value = x*u + y
    /// Our representation: (a, b) where value = a + b*i
    /// Mapping: gmsm.x = our.b, gmsm.y = our.a
    ///
    /// gmsm code result:
    /// tx = a.y^2 - 2*a.x^2
    /// ty = -4*a.x*a.y
    ///
    /// In our notation (a = gmsm.y, b = gmsm.x):
    /// new_b = a^2 - 2*b^2
    /// new_a = -4*a*b
    pub fn square_u(&self) -> Fp2 {
        // Based on gmsm gfp2SquareU:
        // (x*u + y)^2 * u = (y^2 - 2*x^2)*u - 4*x*y
        // gmsm gfP2: value = x*u + y, where u^2 = -2
        // Our Fp2: value = a + b*i, where i^2 = -2
        // Mapping: gmsm.x = our.b, gmsm.y = our.a
        //
        // gmsm algorithm:
        // tx = a.x + a.y = b + a
        // ty = 2 * a.x = 2 * b
        // ty = a.y - ty = a - 2*b
        // tx = tx * ty = (b + a) * (a - 2*b)
        // ty = a.x * a.y = b * a
        // tx = tx + ty = (b + a) * (a - 2*b) + b*a
        // ty = 2 * ty = 2 * b * a
        // ty = 2 * ty = 4 * b * a
        // ty = -ty = -4 * b * a
        //
        // Result: c.x = tx, c.y = ty
        // In our representation: new_a = ty = -4*a*b, new_b = tx
        let tx = &self.b + &self.a;
        let mut ty = &self.b + &self.b;
        ty = &self.a - &ty;
        let mut tx = &tx * &ty;
        ty = &self.a * &self.b;
        tx = &tx + &ty;
        ty = &ty + &ty;
        ty = &ty + &ty;
        ty = -&ty;

        Fp2::new(ty, tx)
    }

    pub fn double(&self) -> Fp2 {
        Fp2::new(&self.a + &self.a, &self.b + &self.b)
    }

    /// Multiply by the non-residue (for Fp2 extension)
    /// For Fp2 = Fp[i]/(i^2 + 2), multiply by i
    /// (a + b*i) * i = a*i + b*i^2 = -2*b + a*i
    pub fn mul_by_nonresidue(&self) -> Fp2 {
        let neg_b = -&self.b;
        let neg_b2 = &neg_b - &self.b;
        Fp2::new(neg_b2, self.a.clone())
    }

    /// MulU1: multiply by u (the non-residue i)
    /// Based on gmsm gfp2MulU1: c.x = a.y, c.y = -2*a.x
    /// gmsm gfP2: value = x*u + y, where u^2 = -2
    /// Our Fp2: value = a + b*i, where i^2 = -2
    /// Mapping: gmsm.x = our.b, gmsm.y = our.a
    /// gmsm's MulU1: (x*u + y) * u = x*u^2 + y*u = -2*x + y*u
    /// c.x = y, c.y = -2*x
    /// In our representation: our.a = c.y = -2*x = -2*our.b, our.b = c.x = y = our.a
    pub fn mul_u1(&self) -> Fp2 {
        // Multiply by u where u² = -2 (BN curve non-residue)
        // Our representation: Fp2 = a + b*u where a is constant, b is u coefficient
        // (a + b*u) * u = a*u + b*u² = a*u + b*(-2) = -2b + a*u
        // Result: new_a = -2*old_b, new_b = old_a
        Fp2::new(-(&self.b + &self.b), self.a.clone())
    }
}

impl Add for &Fp2 {
    type Output = Fp2;

    fn add(self, other: Self) -> Fp2 {
        Fp2 {
            a: &self.a + &other.a,
            b: &self.b + &other.b,
        }
    }
}

impl Add for Fp2 {
    type Output = Fp2;

    fn add(self, other: Self) -> Fp2 {
        Fp2 {
            a: &self.a + &other.a,
            b: &self.b + &other.b,
        }
    }
}

impl Add<&Fp2> for Fp2 {
    type Output = Fp2;

    fn add(self, other: &Fp2) -> Fp2 {
        Fp2 {
            a: &self.a + &other.a,
            b: &self.b + &other.b,
        }
    }
}

impl Sub for &Fp2 {
    type Output = Fp2;

    fn sub(self, other: Self) -> Fp2 {
        Fp2 {
            a: &self.a - &other.a,
            b: &self.b - &other.b,
        }
    }
}

impl Sub for Fp2 {
    type Output = Fp2;

    fn sub(self, other: Self) -> Fp2 {
        Fp2 {
            a: &self.a - &other.a,
            b: &self.b - &other.b,
        }
    }
}

impl Sub<&Fp2> for Fp2 {
    type Output = Fp2;

    fn sub(self, other: &Fp2) -> Fp2 {
        Fp2 {
            a: &self.a - &other.a,
            b: &self.b - &other.b,
        }
    }
}

impl Mul for Fp2 {
    type Output = Fp2;

    fn mul(self, other: Self) -> Fp2 {
        // For Fp2 = Fp[i]/(i^2 + 2), i^2 = -2
        // (a + b*i) * (c + d*i) = ac + (ad + bc)*i + bd*i^2
        // = ac - 2*bd + (ad + bc)*i
        let ac = &self.a * &other.a;
        let bd = &self.b * &other.b;
        let ad_bc = &self.a * &other.b + &self.b * &other.a;
        let bd2 = &bd + &bd;
        Fp2 {
            a: ac - bd2, // ac - 2*bd
            b: ad_bc,
        }
    }
}

impl Mul<&Fp2> for Fp2 {
    type Output = Fp2;

    fn mul(self, other: &Fp2) -> Fp2 {
        // For Fp2 = Fp[i]/(i^2 + 2), i^2 = -2
        let ac = &self.a * &other.a;
        let bd = &self.b * &other.b;
        let ad_bc = &self.a * &other.b + &self.b * &other.a;
        let bd2 = &bd + &bd;
        Fp2 {
            a: ac - bd2, // ac - 2*bd
            b: ad_bc,
        }
    }
}

impl Mul<Fp2> for &Fp2 {
    type Output = Fp2;

    fn mul(self, other: Fp2) -> Fp2 {
        // For Fp2 = Fp[i]/(i^2 + 2), i^2 = -2
        let ac = &self.a * &other.a;
        let bd = &self.b * &other.b;
        let ad_bc = &self.a * &other.b + &self.b * &other.a;
        let bd2 = &bd + &bd;
        Fp2 {
            a: ac - bd2, // ac - 2*bd
            b: ad_bc,
        }
    }
}

impl Mul for &Fp2 {
    type Output = Fp2;

    fn mul(self, other: Self) -> Fp2 {
        // For Fp2 = Fp[i]/(i^2 + 2), i^2 = -2
        let ac = &self.a * &other.a;
        let bd = &self.b * &other.b;
        let ad_bc = &self.a * &other.b + &self.b * &other.a;
        let bd2 = &bd + &bd;
        Fp2 {
            a: ac - bd2, // ac - 2*bd
            b: ad_bc,
        }
    }
}

impl Neg for &Fp2 {
    type Output = Fp2;

    fn neg(self) -> Fp2 {
        Fp2 {
            a: -&self.a,
            b: -&self.b,
        }
    }
}

impl Neg for Fp2 {
    type Output = Fp2;

    fn neg(self) -> Fp2 {
        Fp2 {
            a: -&self.a,
            b: -&self.b,
        }
    }
}

impl Mul<&Fp> for Fp2 {
    type Output = Fp2;

    fn mul(self, other: &Fp) -> Fp2 {
        Fp2 {
            a: &self.a * other,
            b: &self.b * other,
        }
    }
}

impl Mul<Fp> for Fp2 {
    type Output = Fp2;

    fn mul(self, other: Fp) -> Fp2 {
        Fp2 {
            a: &self.a * &other,
            b: &self.b * &other,
        }
    }
}

impl Mul<&Fp> for &Fp2 {
    type Output = Fp2;

    fn mul(self, other: &Fp) -> Fp2 {
        Fp2 {
            a: &self.a * other,
            b: &self.b * other,
        }
    }
}

impl Mul<Fp> for &Fp2 {
    type Output = Fp2;

    fn mul(self, other: Fp) -> Fp2 {
        Fp2 {
            a: &self.a * &other,
            b: &self.b * &other,
        }
    }
}

// Fp4: Quadratic extension of Fp2
// Fp4 = Fp2[v] / (v^2 - xi) where xi = 2 + i
#[derive(Clone, Debug, PartialEq)]
pub struct Fp4 {
    pub c0: Fp2,
    pub c1: Fp2,
}

impl Fp4 {
    pub fn zero() -> Self {
        Fp4 {
            c0: Fp2::zero(),
            c1: Fp2::zero(),
        }
    }

    pub fn one() -> Self {
        Fp4 {
            c0: Fp2::one(),
            c1: Fp2::zero(),
        }
    }

    pub fn new(c0: Fp2, c1: Fp2) -> Self {
        Fp4 { c0, c1 }
    }

    pub fn is_zero(&self) -> bool {
        self.c0.is_zero() && self.c1.is_zero()
    }

    pub fn is_one(&self) -> bool {
        self.c0.is_one() && self.c1.is_zero()
    }

    pub fn add(&self, other: &Fp4) -> Fp4 {
        Fp4::new(&self.c0 + &other.c0, &self.c1 + &other.c1)
    }

    pub fn sub(&self, other: &Fp4) -> Fp4 {
        Fp4::new(&self.c0 - &other.c0, &self.c1 - &other.c1)
    }

    pub fn mul(&self, other: &Fp4) -> Fp4 {
        // Based on gmsm MulNC:
        // v0 = a.y * b.y = c0 * other.c0
        // v1 = a.x * b.x = c1 * other.c1
        // tx = (a.x + a.y) * (b.x + b.y) - v0 - v1 = (c1 + c0) * (other.c1 + other.c0) - v0 - v1
        // ty = MulU1(v1) + v0
        // Result: x = tx (c1), y = ty (c0)
        let v0 = &self.c0 * &other.c0;
        let v1 = &self.c1 * &other.c1;

        let tx = (&self.c1 + &self.c0) * (&other.c1 + &other.c0);
        let tx = &tx - &v0 - &v1;

        let ty = v1.mul_u1() + &v0;

        Fp4::new(ty, tx)
    }

    pub fn squared(&self) -> Fp4 {
        // Based on gmsm SquareNC
        // v0 = a.y * a.y = c0 * c0
        // v1 = a.x * a.x = c1 * c1
        // tx = (a.x + a.y)^2 - v0 - v1 = (c1 + c0)^2 - v0 - v1
        // ty = MulU1(v1) + v0
        let v0 = self.c0.squared();
        let v1 = self.c1.squared();

        let tx = (&self.c1 + &self.c0).squared();
        let tx = &tx - &v0 - &v1;

        let ty = v1.mul_u1() + &v0;

        Fp4::new(ty, tx)
    }

    pub fn neg(&self) -> Fp4 {
        Fp4::new(-&self.c0, -&self.c1)
    }

    pub fn scale(&self, factor: &Fp2) -> Fp4 {
        Fp4::new(&self.c0 * factor, &self.c1 * factor)
    }

    pub fn mul_by_nonresidue(&self) -> Fp4 {
        // Based on gmsm MulV1: multiply by v (the non-residue)
        // gmsm gfP4: value = x*v + y
        // Our Fp4: value = c0 + c1*v
        // Mapping: gmsm.x = our.c1, gmsm.y = our.c0
        // gmsm's MulV1: e.x = a.y, e.y = MulU1(a.x)
        // So: new_c1 = c0, new_c0 = MulU1(c1)
        Fp4::new(self.c1.mul_u1(), self.c0.clone())
    }

    pub fn inverse(&self) -> Option<Fp4> {
        // (a + b*v)^(-1) = (a - b*v) / (a^2 - b^2*xi)
        let t0 = self.c0.squared();
        let t1 = self.c1.squared();
        let t2 = mul_by_xi(&t1);
        let denom = &t0 - &t2;

        if denom.is_zero() {
            return None;
        }

        let inv = denom.modinv()?;
        let c0 = &self.c0 * &inv;
        let c1 = (-&self.c1) * &inv;

        Some(Fp4::new(c0, c1))
    }

    pub fn frobenius(&self) -> Fp4 {
        // Frobenius map for Fp4
        let c0_frob = self.c0.frobenius();
        let c1_frob = self.c1.frobenius();

        // Multiply c1 by gamma1 = i^((p-1)/4)
        let gamma1 = Fp2::new(
            Fp::from_hex("3F23EA58E5720BDB84424D868E03F213A1E5CFBDF6A0B7D6B1F7A1BD8F1CE7A5"),
            Fp::from_hex("D9A68D6A6F96D6CE18F9C504E9D1D3E1D2EAF49F578C775D8E5F8BEE0BA4589B"),
        );

        Fp4::new(c0_frob, c1_frob * gamma1)
    }

    pub fn unitary_inverse(&self) -> Fp4 {
        Fp4::new(self.c0.clone(), -&self.c1)
    }

    /// Conjugate: compute the conjugate of Fp4
    /// Based on gmsm: (x*v + y) -> (-x*v + y)
    /// In gmsm representation: x = c1, y = c0
    /// So: new_c0 = c0, new_c1 = -c1
    pub fn conjugate(&self) -> Fp4 {
        Fp4::new(self.c0.clone(), -&self.c1)
    }

    /// Multiply Fp4 by Fp2 scalar
    pub fn mul_scalar(&self, scalar: &Fp2) -> Fp4 {
        Fp4::new(&self.c0 * scalar, &self.c1 * scalar)
    }

    /// MulNC2: multiply by (x*v + y) without constructing Fp4
    /// (a + b*v) * (x*v + y) = a*y + a*x*v + b*y*v + b*x*v^2
    /// = (a*y + b*x*xi) + (a*x + b*y)*v
    pub fn mul_nc2(&self, x: &Fp2, y: &Fp2) -> Fp4 {
        // Based on gmsm MulNC2:
        // v0 = a.y * y = c0 * y
        // v1 = a.x * x = c1 * x
        // tx = (a.x + a.y) * (x + y) - v0 - v1 = (c1 + c0) * (x + y) - v0 - v1
        // ty = MulU1(v1) + v0
        // Result: x = tx (c1), y = ty (c0)
        let v0 = &self.c0 * y;
        let v1 = &self.c1 * x;

        let tx = (&self.c1 + &self.c0) * &(x + y);
        let tx = &tx - &v0 - &v1;

        let ty = v1.mul_u1() + &v0;

        Fp4::new(ty, tx)
    }

    /// Square without copy (NC = No Copy)
    /// Based on gmsm gfp4 SquareNC
    /// Fp4 = Fp2[v]/(v^2 - xi) where xi = u (the generator of Fp2)
    /// (c0 + c1*v)^2 = (c0^2 + c1^2*xi) + (2*c0*c1)*v
    ///
    /// In gmsm representation (x, y) where value = x*v + y:
    /// x = c1, y = c0
    /// Result: (2*c0*c1) + (c0^2 + c1^2*xi)*v
    /// So: new_x = c0^2 + c1^2*xi, new_y = 2*c0*c1
    pub fn square_nc(&self) -> Fp4 {
        // tx = c1^2 * xi (SquareU of c1)
        let tx = self.c1.square_u();
        // ty = c0^2 (Square of c0)
        let ty = self.c0.squared();
        // c0_new = tx + ty = c0^2 + c1^2*xi
        let c0_new = tx + ty;

        // tx = c0 * c1
        let tx = &self.c0 * &self.c1;
        // c1_new = 2 * c0 * c1
        let c1_new = &tx + &tx;

        Fp4::new(c0_new, c1_new)
    }

    /// Square and multiply by v (NC = No Copy)
    /// Based on gmsm gfp4 SquareVNC
    /// v * (c0 + c1*v)^2 = v * [(c0^2 + c1^2*xi) + (2*c0*c1)*v]
    /// = (c0^2 + c1^2*xi)*v + 2*c0*c1*v^2
    /// = (c0^2 + c1^2*xi)*v + 2*c0*c1*xi
    /// = 2*c0*c1*xi + (c0^2 + c1^2*xi)*v
    ///
    /// In gmsm: new_x = c0^2 + c1^2*xi, new_y = 2*c0*c1*xi
    /// But wait, gmsm does:
    /// tx.SquareU(&a.x)  // a.x^2 * u
    /// ty.Square(&a.y)   // a.y^2
    /// tx.Add(tx, ty)    // tx = a.x^2*u + a.y^2
    /// ty.MulU(&a.x, &a.y)  // ty = a.x * a.y * u
    /// ty.Add(ty, ty)    // ty = 2*a.x*a.y*u
    ///
    /// For value = x*v + y:
    /// Result: (x^2*u + y^2) + (2*x*y*u)*v
    /// So: new_x = 2*x*y*u, new_y = x^2*u + y^2
    ///
    /// Mapping to our (c0, c1) where value = c0 + c1*v:
    /// x = c1, y = c0
    /// Result: 2*c1*c0*xi + (c1^2*xi + c0^2)*v
    /// So: new_c0 = 2*c0*c1*xi, new_c1 = c0^2 + c1^2*xi
    pub fn square_v_nc(&self) -> Fp4 {
        // tx = c1^2 * xi (SquareU of c1)
        let tx = self.c1.square_u();
        // ty = c0^2 (Square of c0)
        let ty = self.c0.squared();
        // c1_new = tx + ty = c0^2 + c1^2*xi
        let c1_new = tx + ty;

        // ty = c0 * c1 * xi (MulU of c0 and c1)
        let ty = mul_by_xi(&(&self.c0 * &self.c1));
        // c0_new = 2 * c0 * c1 * xi
        let c0_new = &ty + &ty;

        Fp4::new(c0_new, c1_new)
    }

    pub fn double(&self) -> Fp4 {
        Fp4::new(&self.c0 + &self.c0, &self.c1 + &self.c1)
    }

    pub fn triple(&self) -> Fp4 {
        let c0_2 = &self.c0 + &self.c0;
        let c1_2 = &self.c1 + &self.c1;
        Fp4::new(&c0_2 + &self.c0, &c1_2 + &self.c1)
    }

    /// MulV1: multiply by v (the non-residue)
    /// Based on gmsm MulV1: e.x = a.y, e.y = MulU1(a.x)
    /// gmsm gfP4: value = x*v + y
    /// Our Fp4: value = c0 + c1*v
    /// Mapping: gmsm.x = our.c1, gmsm.y = our.c0
    /// So: new_c1 = c0, new_c0 = MulU1(c1)
    pub fn mul_v1(&self) -> Fp4 {
        Fp4::new(self.c1.mul_u1(), self.c0.clone())
    }
}

impl Mul for Fp4 {
    type Output = Fp4;

    fn mul(self, other: Fp4) -> Fp4 {
        Fp4::mul(&self, &other)
    }
}

impl Mul<&Fp4> for Fp4 {
    type Output = Fp4;

    fn mul(self, other: &Fp4) -> Fp4 {
        Fp4::mul(&self, other)
    }
}

impl Mul<Fp4> for &Fp4 {
    type Output = Fp4;

    fn mul(self, other: Fp4) -> Fp4 {
        Fp4::mul(self, &other)
    }
}

impl Mul for &Fp4 {
    type Output = Fp4;

    fn mul(self, other: Self) -> Fp4 {
        Fp4::mul(self, other)
    }
}

impl Add for Fp4 {
    type Output = Fp4;

    fn add(self, other: Fp4) -> Fp4 {
        Fp4::add(&self, &other)
    }
}

impl Add<&Fp4> for Fp4 {
    type Output = Fp4;

    fn add(self, other: &Fp4) -> Fp4 {
        Fp4::add(&self, other)
    }
}

impl Add for &Fp4 {
    type Output = Fp4;

    fn add(self, other: Self) -> Fp4 {
        Fp4::add(self, other)
    }
}

impl Sub for Fp4 {
    type Output = Fp4;

    fn sub(self, other: Fp4) -> Fp4 {
        Fp4::sub(&self, &other)
    }
}

impl Sub<&Fp4> for Fp4 {
    type Output = Fp4;

    fn sub(self, other: &Fp4) -> Fp4 {
        Fp4::sub(&self, other)
    }
}

impl Sub for &Fp4 {
    type Output = Fp4;

    fn sub(self, other: Self) -> Fp4 {
        Fp4::sub(self, other)
    }
}

impl Neg for Fp4 {
    type Output = Fp4;

    fn neg(self) -> Fp4 {
        Fp4::neg(&self)
    }
}

impl Neg for &Fp4 {
    type Output = Fp4;

    fn neg(self) -> Fp4 {
        Fp4::new((&self.c0).neg(), (&self.c1).neg())
    }
}

// Fp12: Cubic extension of Fp4
// Fp12 = Fp4[w] / (w^3 - v) where v is the generator of Fp4
#[derive(Clone, Debug, PartialEq)]
pub struct Fp12 {
    pub c0: Fp4,
    pub c1: Fp4,
    pub c2: Fp4,
}

impl Fp12 {
    pub fn zero() -> Self {
        Fp12 {
            c0: Fp4::zero(),
            c1: Fp4::zero(),
            c2: Fp4::zero(),
        }
    }

    pub fn one() -> Self {
        Fp12 {
            c0: Fp4::one(),
            c1: Fp4::zero(),
            c2: Fp4::zero(),
        }
    }

    pub fn new(c0: Fp4, c1: Fp4, c2: Fp4) -> Self {
        Fp12 { c0, c1, c2 }
    }

    pub fn is_zero(&self) -> bool {
        self.c0.is_zero() && self.c1.is_zero() && self.c2.is_zero()
    }

    pub fn is_one(&self) -> bool {
        self.c0.is_one() && self.c1.is_zero() && self.c2.is_zero()
    }

    pub fn add(&self, other: &Fp12) -> Fp12 {
        Fp12::new(
            &self.c0 + &other.c0,
            &self.c1 + &other.c1,
            &self.c2 + &other.c2,
        )
    }

    pub fn sub(&self, other: &Fp12) -> Fp12 {
        Fp12::new(
            &self.c0 - &other.c0,
            &self.c1 - &other.c1,
            &self.c2 - &other.c2,
        )
    }

    pub fn mul(&self, other: &Fp12) -> Fp12 {
        // Based on gmsm gfP12.MulNC
        // gmsm gfP12: value = x*w^2 + y*w + z, where w^3 = v (v is the generator of Fp4)
        // Our Fp12: value = c0 + c1*w + c2*w^2
        // Mapping: gmsm.x = our.c2, gmsm.y = our.c1, gmsm.z = our.c0
        //
        // gmsm MulNC:
        // v0 = a.z * b.z = c0 * other.c0
        // v1 = a.y * b.y = c1 * other.c1
        // v2 = a.x * b.x = c2 * other.c2
        // t = (a.y + a.x) * (b.y + b.x) - v1 - v2 = (c1 + c2) * (other.c1 + other.c2) - v1 - v2
        // tz = t.MulV1() + v0
        // t = (a.z + a.y) * (b.z + b.y) - v0 - v1 = (c0 + c1) * (other.c0 + other.c1) - v0 - v1
        // ty = t + v2.MulV1()
        // t = (a.z + a.x) * (b.z + b.x) - v0 + v1 - v2 = (c0 + c2) * (other.c0 + other.c2) - v0 + v1 - v2
        // tx = t

        let v0 = &self.c0 * &other.c0;
        let v1 = &self.c1 * &other.c1;
        let v2 = &self.c2 * &other.c2;

        // tz = ((c1 + c2) * (other.c1 + other.c2) - v1 - v2).MulV1() + v0
        let t = (&self.c1 + &self.c2) * (&other.c1 + &other.c2);
        let t = &t - &v1 - &v2;
        let new_c0 = t.mul_by_nonresidue() + &v0;

        // ty = (c0 + c1) * (other.c0 + other.c1) - v0 - v1 + v2.MulV1()
        let t = (&self.c0 + &self.c1) * (&other.c0 + &other.c1);
        let t = &t - &v0 - &v1;
        let new_c1 = t + &v2.mul_by_nonresidue();

        // tx = (c0 + c2) * (other.c0 + other.c2) - v0 + v1 - v2
        let t = (&self.c0 + &self.c2) * (&other.c0 + &other.c2);
        let new_c2 = &t - &v0 + &v1 - &v2;

        Fp12::new(new_c0, new_c1, new_c2)
    }

    pub fn squared(&self) -> Fp12 {
        // Based on gmsm gfP12.SquareNC
        // gmsm gfP12: value = x*w^2 + y*w + z
        // Our Fp12: value = c0 + c1*w + c2*w^2
        // Mapping: gmsm.x = our.c2, gmsm.y = our.c1, gmsm.z = our.c0
        //
        // v0 = a.z^2 = c0^2
        // v1 = a.y^2 = c1^2
        // v2 = a.x^2 = c2^2
        // t = (a.y + a.x)^2 = (c1 + c2)^2
        // tz = (t - v1 - v2).MulV1() + v0
        // t = (a.z + a.y)^2 = (c0 + c1)^2
        // ty = t - v0 - v1 + v2.MulV1()
        // t = (a.z + a.x)^2 = (c0 + c2)^2
        // tx = t - v0 + v1 - v2

        let v0 = self.c0.squared();
        let v1 = self.c1.squared();
        let v2 = self.c2.squared();

        // tz = ((c1 + c2)^2 - v1 - v2).MulV1() + v0
        let t = (&self.c1 + &self.c2).squared();
        let t = &t - &v1 - &v2;
        let new_c0 = t.mul_by_nonresidue() + &v0;

        // ty = (c0 + c1)^2 - v0 - v1 + v2.MulV1()
        let t = (&self.c0 + &self.c1).squared();
        let t = &t - &v0 - &v1;
        let new_c1 = t + &v2.mul_by_nonresidue();

        // tx = (c0 + c2)^2 - v0 + v1 - v2
        let t = (&self.c0 + &self.c2).squared();
        let new_c2 = &t - &v0 + &v1 - &v2;

        Fp12::new(new_c0, new_c1, new_c2)
    }

    pub fn squared_cyclotomic(&self) -> Fp12 {
        // Optimized squaring for cyclotomic subgroup
        let t0 = self.c0.squared();
        let t1 = self.c1.squared();
        let t2 = self.c2.squared();

        let tmp = &self.c0 + &self.c1;
        let t3 = tmp.squared();

        let c0 = &t0 - &t1.mul_by_nonresidue();
        let c1 = &(&t3 - &t0 - &t1) + &t1;
        let c2 = &(&self.c0 + &self.c2).squared() - &t0 - &t2 + &t2;

        Fp12::new(c0, c1, c2)
    }

    pub fn pow(&self, exp: &BigUint) -> Fp12 {
        if exp.is_zero() {
            return Fp12::one();
        }

        let mut result = Fp12::one();
        let mut base = self.clone();
        let mut e = exp.clone();

        while !e.is_zero() {
            if e.is_odd() {
                result = result.mul(&base);
            }
            base = base.squared();
            e >>= 1;
        }

        result
    }

    pub fn inverse(&self) -> Option<Fp12> {
        // Based on gmsm's Invert function
        // See "Implementing cryptographic pairings", M. Scott, section 3.2.
        // ftp://136.206.11.249/pub/crypto/pairings.pdf
        //
        // Here we can give a short explanation of how it works: let j be a cubic root of
        // unity in GF(p^4) so that 1+j+j²=0.
        // Then (xτ² + yτ + z)(xj²τ² + yjτ + z)(xjτ² + yj²τ + z)
        // = (xτ² + yτ + z)(Cτ²+Bτ+A)
        // = (x³ξ²+y³ξ+z³-3ξxyz) = F is an element of the base field (the norm).
        //
        // On the other hand (xj²τ² + yjτ + z)(xjτ² + yj²τ + z)
        // = τ²(y²-ξxz) + τ(ξx²-yz) + (z²-ξxy)
        //
        // So that's why A = (z²-ξxy), B = (ξx²-yz), C = (y²-ξxz)
        //
        // In our notation: c2 = x, c1 = y, c0 = z, w = τ, xi = v
        // A = c0^2 - xi*c2*c1
        // B = xi*c2^2 - c1*c0
        // C = c1^2 - c2*c0
        // F = C*c1*xi + A*c0 + B*c2*xi

        // t1 = c2 * c1 * xi (MulVNC in gmsm)
        let t1 = (&self.c2).mul(&self.c1).mul_v1();

        // A = c0^2 - t1
        let a = self.c0.squared() - &t1;

        // B = c2^2 * xi - c1 * c0 (SquareVNC in gmsm)
        let b = self.c2.square_v_nc() - (&self.c1).mul(&self.c0);

        // C = c1^2 - c2 * c0
        let c = self.c1.squared() - (&self.c2).mul(&self.c0);

        // F = C * c1 * xi + A * c0 + B * c2 * xi
        let f = (&c).mul(&self.c1).mul_v1() + (&a).mul(&self.c0) + (&b).mul(&self.c2).mul_v1();

        if f.is_zero() {
            return None;
        }

        let f_inv = f.inverse()?;

        // result.c0 = A * F^(-1)
        // result.c1 = B * F^(-1)
        // result.c2 = C * F^(-1)
        Some(Fp12::new(a.mul(&f_inv), b.mul(&f_inv), c.mul(&f_inv)))
    }

    pub fn frobenius(&self) -> Fp12 {
        // Exactly matches GmSSL sm9_z256_fp12_frobenius:
        // ra[0] = conjugate(xa[0])
        // ra[1] = conjugate(xa[1]) * alpha3
        // rb[0] = conjugate(xb[0]) * alpha1
        // rb[1] = conjugate(xb[1]) * alpha4
        // rc[0] = conjugate(xc[0]) * alpha2
        // rc[1] = conjugate(xc[1]) * alpha5
        let c0 = Fp4::new(
            self.c0.c0.conjugate(),
            self.c0.c1.conjugate().mul_scalar(&*V_TO_P_MINUS_1),
        );
        let c1 = Fp4::new(
            self.c1.c0.conjugate().mul_scalar(&*W_TO_P_MINUS_1),
            self.c1.c1.conjugate().mul_scalar(&*W2_TO_P2_MINUS_1),
        );
        let c2 = Fp4::new(
            self.c2.c0.conjugate().mul_scalar(&*W2_TO_P_MINUS_1),
            self.c2
                .c1
                .conjugate()
                .mul_scalar(&*V_TO_P_MINUS_1_M_W2_TO_P_MINUS_1),
        );

        Fp12::new(c0, c1, c2)
    }

    pub fn frobenius_p2(&self) -> Fp12 {
        // Exactly matches GmSSL sm9_z256_fp12_frobenius2:
        // a = conjugate(x[0])
        // b = conjugate(x[1]) * alpha2
        // c = conjugate(x[2]) * alpha4
        let alpha2 = Fp2::from_fp(&*W_TO_P2_MINUS_1);
        let alpha4 = Fp2::from_fp(&*W2_TO_P2_MINUS_1);

        let c0 = self.c0.conjugate();
        let c1 = self.c1.conjugate().mul_scalar(&alpha2);
        let c2 = self.c2.conjugate().mul_scalar(&alpha4);

        Fp12::new(c0, c1, c2)
    }

    pub fn frobenius_p3(&self) -> Fp12 {
        // Exactly matches GmSSL sm9_z256_fp12_frobenius3:
        // ra[0] = conjugate(xa[0])
        // ra[1] = -conjugate(xa[1]) * beta
        // rb[0] = conjugate(xb[0]) * beta
        // rb[1] = conjugate(xb[1])
        // rc[0] = -conjugate(xc[0])
        // rc[1] = conjugate(xc[1]) * beta
        let c0 = Fp4::new(
            self.c0.c0.conjugate(),
            -self.c0.c1.conjugate().mul_scalar(&*V_TO_P_MINUS_1),
        );
        let c1 = Fp4::new(
            self.c1.c0.conjugate().mul_scalar(&*V_TO_P_MINUS_1),
            self.c1.c1.conjugate(),
        );
        let c2 = Fp4::new(
            -self.c2.c0.conjugate(),
            self.c2.c1.conjugate().mul_scalar(&*V_TO_P_MINUS_1),
        );

        Fp12::new(c0, c1, c2)
    }

    pub fn frobenius_p6(&self) -> Fp12 {
        // Based on gmsm gfP12.FrobeniusP6:
        //   tz.Conjugate(&a.z)
        //   ty.Conjugate(&a.y)
        //   ty.Neg(ty)
        //   tx.Conjugate(&a.x)
        // Mapping: gmsm.x = our.c2, gmsm.y = our.c1, gmsm.z = our.c0
        // So: c0.conjugate(), c1.conjugate().neg(), c2.conjugate()
        Fp12::new(
            self.c0.conjugate(),
            self.c1.conjugate().neg(),
            self.c2.conjugate(),
        )
    }

    /// Conjugate for Fp12
    /// Based on gmsm gfP12.Conjugate:
    ///   e.x.Conjugate(&a.x)
    ///   e.y.Conjugate(&a.y)
    ///   e.y.Neg(&e.y)
    ///   e.z.Conjugate(&a.z)
    /// Mapping: gmsm.x = our.c2, gmsm.y = our.c1, gmsm.z = our.c0
    /// So: c0.conjugate(), c1.conjugate().neg(), c2.conjugate()
    pub fn conjugate(&self) -> Fp12 {
        Fp12::new(
            self.c0.conjugate(),
            self.c1.conjugate().neg(),
            self.c2.conjugate(),
        )
    }

    pub fn to_coeffs(&self) -> Vec<Fp2> {
        vec![
            self.c0.c0.clone(),
            self.c0.c1.clone(),
            self.c1.c0.clone(),
            self.c1.c1.clone(),
            self.c2.c0.clone(),
            self.c2.c1.clone(),
        ]
    }
}

impl Mul for Fp12 {
    type Output = Fp12;

    fn mul(self, other: Fp12) -> Fp12 {
        Fp12::mul(&self, &other)
    }
}

impl Mul<&Fp12> for Fp12 {
    type Output = Fp12;

    fn mul(self, other: &Fp12) -> Fp12 {
        Fp12::mul(&self, other)
    }
}

impl Mul<Fp12> for &Fp12 {
    type Output = Fp12;

    fn mul(self, other: Fp12) -> Fp12 {
        Fp12::mul(self, &other)
    }
}

impl Mul for &Fp12 {
    type Output = Fp12;

    fn mul(self, other: Self) -> Fp12 {
        Fp12::mul(self, other)
    }
}

impl Add for Fp12 {
    type Output = Fp12;

    fn add(self, other: Fp12) -> Fp12 {
        Fp12::add(&self, &other)
    }
}

impl Add<&Fp12> for Fp12 {
    type Output = Fp12;

    fn add(self, other: &Fp12) -> Fp12 {
        Fp12::add(&self, other)
    }
}

impl Add for &Fp12 {
    type Output = Fp12;

    fn add(self, other: Self) -> Fp12 {
        Fp12::add(self, other)
    }
}

impl Sub for Fp12 {
    type Output = Fp12;

    fn sub(self, other: Fp12) -> Fp12 {
        Fp12::sub(&self, &other)
    }
}

impl Sub<&Fp12> for Fp12 {
    type Output = Fp12;

    fn sub(self, other: &Fp12) -> Fp12 {
        Fp12::sub(&self, other)
    }
}

impl Sub for &Fp12 {
    type Output = Fp12;

    fn sub(self, other: Self) -> Fp12 {
        Fp12::sub(self, other)
    }
}

impl Neg for Fp12 {
    type Output = Fp12;

    fn neg(self) -> Fp12 {
        Fp12::new(self.c0.neg(), self.c1.neg(), self.c2.neg())
    }
}

impl Neg for &Fp12 {
    type Output = Fp12;

    fn neg(self) -> Fp12 {
        Fp12::new((&self.c0).neg(), (&self.c1).neg(), (&self.c2).neg())
    }
}

fn mul_by_xi(a: &Fp2) -> Fp2 {
    // xi = i (the generator of Fp2) for SM9's Fp4 extension
    // Fp4 = Fp2[v]/(v^2 - xi) where xi = i
    a.mul_by_nonresidue()
}

// Fp6 is kept for backward compatibility but not used in the new Fp12
#[derive(Clone, Debug)]
pub struct Fp6 {
    pub c0: Fp2,
    pub c1: Fp2,
    pub c2: Fp2,
}

impl Fp6 {
    pub fn zero() -> Self {
        Fp6 {
            c0: Fp2::zero(),
            c1: Fp2::zero(),
            c2: Fp2::zero(),
        }
    }

    pub fn one() -> Self {
        Fp6 {
            c0: Fp2::one(),
            c1: Fp2::zero(),
            c2: Fp2::zero(),
        }
    }

    pub fn new(c0: Fp2, c1: Fp2, c2: Fp2) -> Self {
        Fp6 { c0, c1, c2 }
    }

    pub fn is_zero(&self) -> bool {
        self.c0.is_zero() && self.c1.is_zero() && self.c2.is_zero()
    }

    pub fn is_one(&self) -> bool {
        self.c0.is_one() && self.c1.is_zero() && self.c2.is_zero()
    }
}
