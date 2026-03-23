use num_bigint::BigUint;
use num_integer::Integer;
use num_traits::{Num, One, Zero};

pub const SM2P256V1_P: &str = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF";
pub const SM2P256V1_A: &str = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC";
pub const SM2P256V1_B: &str = "28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93";
pub const SM2P256V1_N: &str = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123";
pub const SM2P256V1_GX: &str = "32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7";
pub const SM2P256V1_GY: &str = "BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0";

lazy_static::lazy_static! {
    pub static ref P: BigUint = BigUint::from_str_radix(SM2P256V1_P, 16).unwrap();
    pub static ref A: BigUint = BigUint::from_str_radix(SM2P256V1_A, 16).unwrap();
    pub static ref B: BigUint = BigUint::from_str_radix(SM2P256V1_B, 16).unwrap();
    pub static ref N: BigUint = BigUint::from_str_radix(SM2P256V1_N, 16).unwrap();
    pub static ref G: Point = Point::new(
        BigUint::from_str_radix(SM2P256V1_GX, 16).unwrap(),
        BigUint::from_str_radix(SM2P256V1_GY, 16).unwrap(),
    );
}

fn mod_sub(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    if a >= b {
        (a - b).mod_floor(m)
    } else {
        (m - (b - a)).mod_floor(m)
    }
}

#[derive(Clone, Debug)]
pub struct Point {
    pub x: BigUint,
    pub y: BigUint,
}

impl Point {
    pub fn new(x: BigUint, y: BigUint) -> Self {
        Point { x, y }
    }

    pub fn identity() -> Self {
        Point {
            x: BigUint::zero(),
            y: BigUint::zero(),
        }
    }

    pub fn generator() -> Self {
        G.clone()
    }

    pub fn is_identity(&self) -> bool {
        self.x.is_zero() && self.y.is_zero()
    }

    pub fn is_on_curve(&self) -> bool {
        if self.is_identity() {
            return true;
        }
        let y_squared = (&self.y * &self.y).mod_floor(&*P);
        let x_cubed = (&self.x * &self.x * &self.x).mod_floor(&*P);
        let ax = (&*A * &self.x).mod_floor(&*P);
        let rhs = (x_cubed + ax + &*B).mod_floor(&*P);
        y_squared == rhs
    }

    pub fn add(&self, other: &Point) -> Point {
        if self.is_identity() {
            return other.clone();
        }
        if other.is_identity() {
            return self.clone();
        }

        if self.x == other.x {
            let neg_y = mod_sub(&*P, &other.y, &*P);
            if self.y == neg_y {
                return Point::identity();
            }
            if self.y == other.y {
                return self.double();
            }
        }

        let dx = mod_sub(&other.x, &self.x, &*P);
        let dy = mod_sub(&other.y, &self.y, &*P);
        let dx_inv = dx.modinv(&*P).unwrap();
        let lambda = (dy * dx_inv).mod_floor(&*P);

        let x3 = mod_sub(
            &mod_sub(&(&lambda * &lambda).mod_floor(&*P), &self.x, &*P),
            &other.x,
            &*P,
        );
        let y3 = mod_sub(
            &(&lambda * &mod_sub(&self.x, &x3, &*P)).mod_floor(&*P),
            &self.y,
            &*P,
        );

        Point::new(x3, y3)
    }

    pub fn double(&self) -> Point {
        if self.is_identity() {
            return self.clone();
        }

        let numerator = (BigUint::from(3usize) * &self.x * &self.x + &*A).mod_floor(&*P);
        let denominator = (BigUint::from(2usize) * &self.y).mod_floor(&*P);
        let denom_inv = denominator.modinv(&*P).unwrap();
        let lambda = (numerator * denom_inv).mod_floor(&*P);

        let x3 = mod_sub(
            &mod_sub(
                &(&lambda * &lambda).mod_floor(&*P),
                &(&self.x + &self.x).mod_floor(&*P),
                &*P,
            ),
            &BigUint::zero(),
            &*P,
        );
        let y3 = mod_sub(
            &(&lambda * &mod_sub(&self.x, &x3, &*P)).mod_floor(&*P),
            &self.y,
            &*P,
        );

        Point::new(x3, y3)
    }

    pub fn neg(&self) -> Point {
        if self.is_identity() {
            return self.clone();
        }
        Point::new(self.x.clone(), mod_sub(&*P, &self.y, &*P))
    }

    pub fn scalar_mul(scalar: &BigUint, point: &Point) -> Point {
        let mut result = Point::identity();
        let mut current = point.clone();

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

pub fn scalar_mul(scalar: &BigUint, point: &Point) -> Point {
    Point::scalar_mul(scalar, point)
}

pub fn scalar_mul_fixed_base(scalar: &BigUint) -> Point {
    Point::scalar_mul(scalar, &Point::generator())
}

pub fn generator() -> Point {
    Point::generator()
}

pub fn inv_mod(a: &BigUint, m: &BigUint) -> BigUint {
    a.modinv(m).unwrap()
}
