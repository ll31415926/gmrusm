use crate::sm9::curve::{PointG1, PointG2, PointGT};
use crate::sm9::field::{Fp, Fp12, Fp2, Fp4};
use num_bigint::BigUint;
use num_traits::Num;
use std::ops::{Add, Mul, Neg, Sub};

// GmSSL's abits for R-ate pairing
// '0' = double only
// '1' = double then add Q
// '2' = double then add -Q
const GMSSL_ABITS: &str = "00100000000000000000000000000000000000010000101100020200101000020";

/// G2 point in projective coordinates (Jacobian)
#[derive(Clone, Debug)]
struct G2Projective {
    x: Fp2,
    y: Fp2,
    z: Fp2,
}

impl G2Projective {
    fn from_point(p: &PointG2) -> Self {
        G2Projective {
            x: p.x.clone(),
            y: p.y.clone(),
            z: p.z.clone(),
        }
    }

    fn to_affine(&self) -> PointG2 {
        if self.z.is_zero() {
            panic!("Cannot convert point at infinity to affine");
        }
        if self.z.is_one() {
            return PointG2::new_projective(self.x.clone(), self.y.clone(), self.z.clone());
        }
        let z_inv = self.z.inverse().unwrap();
        let z_inv2 = z_inv.squared();
        let z_inv3 = z_inv2.clone().mul(&z_inv);
        let x = self.x.clone().mul(&z_inv2);
        let y = self.y.clone().mul(&z_inv3);
        PointG2::new_projective(x, y, Fp2::one())
    }
}

/// Line function coefficients: lw[0] + lw[1]*w^2 + lw[2]*w^3
/// This is GmSSL's representation of the line function
#[derive(Clone, Debug)]
struct LineCoefficients {
    lw0: Fp2, // coefficient of w^0 (constant term)
    lw1: Fp2, // coefficient of w^2
    lw2: Fp2, // coefficient of w^3
}

impl LineCoefficients {
    fn new(lw0: Fp2, lw1: Fp2, lw2: Fp2) -> Self {
        LineCoefficients { lw0, lw1, lw2 }
    }
}

/// Precompute values for line function addition
/// Based on GmSSL's pre[5] array in sm9_z256_pairing
fn precompute_line_values(q: &PointG2, p: &PointG1) -> [Fp2; 5] {
    let p_affine = p.to_affine();

    // pre[0] = Q.Y^2
    let pre0 = q.y.squared();
    // pre[4] = 2 * Q.X * Q.Z
    let pre4 = (&q.x * &q.z).double();
    // pre[1] = Q.Z^3
    let pre1 = q.z.squared().mul(&q.z);
    // pre[2] = 2 * pre[1] * P.Y
    let pre2 = pre1.mul_scalar(&p_affine.y).double();
    // pre[3] = -2 * pre[1] * P.X
    let pre3 = pre1.mul_scalar(&p_affine.x).double().neg();

    [pre0, pre1, pre2, pre3, pre4]
}

/// GmSSL-style evaluation of tangent line at point P (doubling)
/// Returns line coefficients and the doubled point R = 2P
/// Based on sm9_z256_eval_g_tangent
fn eval_g_tangent(p: &G2Projective, q: &PointG1) -> (LineCoefficients, G2Projective) {
    let x1 = &p.x;
    let y1 = &p.y;
    let z1 = &p.z;

    // T1 = Z1^2
    let t1 = z1.squared();
    // A = X1^2
    let a = x1.squared();
    // B = Y1^2
    let b = y1.squared();
    // C = B^2
    let c = b.squared();
    // D = (X1 + B)^2 - A - C
    let mut d = x1.add(&b);
    d = d.squared();
    d = d.sub(&a);
    d = d.sub(&c);
    d = d.double();

    // Z3 = (Y1 + Z1)^2 - B - T1
    let mut z3 = y1.add(z1);
    z3 = z3.squared();
    z3 = z3.sub(&b);
    z3 = z3.sub(&t1);

    // lw[0] = 4*B + A
    let mut lw0 = b.double();
    lw0 = lw0.double();
    lw0 = lw0.add(&a);

    // A = 3*A (for X3 calculation)
    let a_tri = a.triple();
    // B_new = (3*A)^2
    let b_new = a_tri.squared();
    // X3 = B_new - 2*D
    let mut x3 = d.double();
    x3 = b_new.clone().sub(&x3);

    // lw[0] = lw[0] + B_new
    lw0 = lw0.add(&b_new);

    // Y3 = (D - X3) * 3*A - 8*C
    let mut y3 = d.sub(&x3);
    y3 = y3.mul(&a_tri.clone());
    let c8 = c.double().double().double();
    y3 = y3.sub(&c8);

    // lw[2] = 2 * Z3 * T1
    let mut lw2 = z3.clone().mul(&t1);
    lw2 = lw2.double();

    // lw[1] = -2 * 3*A * T1
    let mut lw1 = a_tri.clone().mul(&t1);
    lw1 = lw1.double();
    lw1 = lw1.neg();

    // lw[0] = (X1 + 3*A)^2 - lw[0]
    let mut a_sum = x1.add(&a_tri);
    a_sum = a_sum.squared();
    lw0 = a_sum.sub(&lw0);

    // Multiply lw[1] and lw[2] by Q's coordinates
    let q_affine = q.to_affine();
    lw1 = lw1.mul_scalar(&q_affine.x);
    lw2 = lw2.mul_scalar(&q_affine.y);

    let line = LineCoefficients::new(lw0, lw1, lw2);

    let r = G2Projective {
        x: x3,
        y: y3,
        z: z3,
    };

    (line, r)
}

/// GmSSL-style evaluation of line function for addition
/// Returns line coefficients and the resulting point R = P + T
/// Based on sm9_z256_eval_g_line
fn eval_g_line(
    p: &G2Projective,
    t: &G2Projective,
    q: &PointG1,
    pre: &[Fp2; 5],
) -> (LineCoefficients, G2Projective) {
    let x1 = &p.x;
    let y1 = &p.y;
    let z1 = &p.z;
    let x2 = &t.x;
    let y2 = &t.y;
    let z2 = &t.z;

    // T1 = Z1^2
    let t1 = z1.squared();
    // T2 = Z2^2
    let t2 = z2.squared();
    // Z3 = (Z1 + Z2)^2 - T1 - T2
    let mut z3 = z1.add(z2);
    z3 = z3.squared();
    z3 = z3.sub(&t1);
    z3 = z3.sub(&t2);

    // A = X1 * T2
    let a = x1.mul(&t2);
    // B = X2 * T1
    let mut b = x2.mul(&t1);
    // C = Y1 * pre[1] * 2
    let c = y1.mul(&pre[1]).double();
    // D = (Y2 + Z1)^2 - pre[0] - T1
    let mut d = y2.add(z1);
    d = d.squared();
    d = d.sub(&pre[0]);
    d = d.sub(&t1);
    d = d.mul(&t1);

    // B = B - A
    let b_sub_a = b.sub(&a);
    // Z3 = Z3 * B
    z3 = z3.mul(&b_sub_a);
    // T1 = 2*B
    let mut t1_new = b_sub_a.double();
    // T1 = T1^2
    t1_new = t1_new.squared();
    // X3 = B * T1
    let mut x3 = b_sub_a.clone().mul(&t1_new);
    // Y3 = C * X3
    let mut y3 = c.clone().mul(&x3);
    // A = A * T1
    let a_mul = a.mul(&t1_new);
    // B = D - C
    let b_new = d.sub(&c);
    // T2 = 2*A
    let mut t2 = a_mul.clone().double();
    // X3 = X3 + T2
    x3 = x3.add(&t2);
    // T2 = B^2
    t2 = b_new.squared();
    // X3 = T2 - X3
    x3 = t2.sub(&x3);
    // T2 = A - X3
    t2 = a_mul.sub(&x3);
    // T2 = T2 * B
    t2 = t2.mul(&b_new);
    // Y3 = T2 - Y3
    y3 = t2.sub(&y3);

    // lw[2] = Z3 * pre[2]
    let lw2 = z3.clone().mul(&pre[2]);
    // lw[1] = B * pre[3]  (B is now D - C)
    let lw1 = b_new.clone().mul(&pre[3]);
    // B = B * pre[4]  (B is now D - C)
    let b_pre4 = b_new.mul(&pre[4]);
    // lw[0] = Y2 * Z3 * 2
    let mut lw0 = y2.mul(&z3.clone());
    lw0 = lw0.double();
    // lw[0] = B - lw[0]
    lw0 = b_pre4.sub(&lw0);

    let line = LineCoefficients::new(lw0, lw1, lw2);

    let r = G2Projective {
        x: x3,
        y: y3,
        z: z3,
    };

    (line, r)
}

/// GmSSL-style evaluation of line function for addition without precomputation
/// Based on sm9_z256_eval_g_line_no_pre
fn eval_g_line_no_pre(
    p: &G2Projective,
    t: &G2Projective,
    q: &PointG1,
) -> (LineCoefficients, G2Projective) {
    // Compute pre values on the fly, exactly as GmSSL does on projective T
    let q_affine = q.to_affine();

    // pre[0] = T.Y^2
    let pre0 = t.y.squared();
    // pre[4] = 2 * T.X * T.Z
    let pre4 = (&t.x * &t.z).double();
    // pre[1] = T.Z^3
    let pre1 = t.z.squared().mul(&t.z);
    // pre[2] = 2 * pre[1] * Q.Y
    let pre2 = pre1.mul_scalar(&q_affine.y).double();
    // pre[3] = -2 * pre[1] * Q.X
    let pre3 = pre1.mul_scalar(&q_affine.x).double().neg();

    let pre = [pre0, pre1, pre2, pre3, pre4];
    eval_g_line(p, t, q, &pre)
}

/// GmSSL-style Fp12 multiplication with line coefficients
/// Multiplies Fp12 element by line function: lw[0] + lw[1]*w^2 + lw[2]*w^3
/// Based on sm9_z256_fp12_line_mul
fn fp12_line_mul(r: &Fp12, line: &LineCoefficients) -> Fp12 {
    // Create lw4 = lw[0] + lw[2]*v (as Fp4, where v^2 = u)
    let lw4 = Fp4::new(line.lw0.clone(), line.lw2.clone());

    // r0 = r[0] * lw4
    let mut r0 = r.c0.clone().mul(&lw4);
    // r1 = r[1] * lw4
    let mut r1 = r.c1.clone().mul(&lw4);
    // r2 = r[2] * lw4
    let mut r2 = r.c2.clone().mul(&lw4);

    // t = r[0][0] * lw[1]
    let t = r.c0.c0.clone().mul(&line.lw1);
    // r2[0] = r2[0] + t
    r2.c0 = r2.c0.add(&t);

    // t = r[0][1] * lw[1]
    let t = r.c0.c1.clone().mul(&line.lw1);
    // r2[1] = r2[1] + t
    r2.c1 = r2.c1.add(&t);

    // t = r[1][0] * lw[1]
    let t = r.c1.c0.clone().mul(&line.lw1);
    // r0[1] = r0[1] + t
    r0.c1 = r0.c1.add(&t);

    // t = r[1][1] * lw[1] * u (mul_u: multiply by u where u^2 = -2)
    let t = r.c1.c1.clone().mul(&line.lw1);
    let t_u = t.mul_u1(); // Multiply by u
                          // r0[0] = r0[0] + t_u
    r0.c0 = r0.c0.add(&t_u);

    // t = r[2][0] * lw[1]
    let t = r.c2.c0.clone().mul(&line.lw1);
    // r1[1] = r1[1] + t
    r1.c1 = r1.c1.add(&t);

    // t = r[2][1] * lw[1] * u
    let t = r.c2.c1.clone().mul(&line.lw1);
    let t_u2 = t.mul_u1();
    // r1[0] = r1[0] + t_u2
    r1.c0 = r1.c0.add(&t_u2);

    Fp12::new(r0, r1, r2)
}

/// Frobenius map on G2: pi1(Q) = Q^p
/// Based on sm9_z256_twist_point_pi1
fn twist_point_pi1(p: &PointG2) -> PointG2 {
    // c = 0x3f23ea58e5720bdb843c6cfa9c08674947c5c86e0ddd04eda91d8354377b698b
    // This is i^((p-1)/6) in Fp
    let c = Fp::from_hex("3f23ea58e5720bdb843c6cfa9c08674947c5c86e0ddd04eda91d8354377b698b");

    let x = p.x.conjugate();
    let y = p.y.conjugate();
    let z = p.z.conjugate().mul(&Fp2::from_fp(&c));

    PointG2::new_projective(x, y, z)
}

/// Negative Frobenius map on G2: -pi2(Q) = -Q^(p^2)
/// Based on sm9_z256_twist_point_neg_pi2
fn twist_point_neg_pi2(p: &PointG2) -> PointG2 {
    // c = 0xf300000002a3a6f2780272354f8b78f4d5fc11967be65334
    // This is i^((p^2-1)/3) in Fp
    let c = Fp::from_hex("f300000002a3a6f2780272354f8b78f4d5fc11967be65334");

    // For neg_pi2: X = X, Y = -Y, Z = Z * c
    let x = p.x.clone();
    let y = p.y.clone().neg();
    let z = p.z.clone().mul(&Fp2::from_fp(&c));

    PointG2::new_projective(x, y, z)
}

/// Miller loop using GmSSL's algorithm
/// Based on sm9_z256_pairing
fn miller(q: &PointG2, p: &PointG1) -> Fp12 {
    // Initialize T = Q
    let mut t = G2Projective::from_point(q);

    // Precompute values for line function addition
    let pre = precompute_line_values(q, p);

    // Compute -Q for '2' bits in abits
    let q_neg = q.neg();

    // Initialize result to 1
    let mut result = Fp12::one();

    // Miller loop
    for bit in GMSSL_ABITS.chars() {
        // Square the result
        result = result.squared();

        // Compute tangent line and double T
        let (line, new_t) = eval_g_tangent(&t, p);
        result = fp12_line_mul(&result, &line);
        t = new_t;

        // Process the bit
        match bit {
            '1' => {
                // Add Q
                let q_proj = G2Projective::from_point(q);
                let (line, new_t) = eval_g_line(&t, &q_proj, p, &pre);
                result = fp12_line_mul(&result, &line);
                t = new_t;
            }
            '2' => {
                // Add -Q
                let q_neg_proj = G2Projective::from_point(&q_neg);
                let (line, new_t) = eval_g_line(&t, &q_neg_proj, p, &pre);
                result = fp12_line_mul(&result, &line);
                t = new_t;
            }
            _ => {
                // '0' bit, do nothing
            }
        }
    }

    // Final two line additions with Frobenius maps
    let q1 = twist_point_pi1(q);
    let q2 = twist_point_neg_pi2(q);

    let q1_proj = G2Projective::from_point(&q1);
    let (line, new_t) = eval_g_line_no_pre(&t, &q1_proj, p);
    result = fp12_line_mul(&result, &line);
    t = new_t;

    let q2_proj = G2Projective::from_point(&q2);
    let (line, _) = eval_g_line_no_pre(&t, &q2_proj, p);
    result = fp12_line_mul(&result, &line);

    result
}

/// Final exponentiation
/// Computes f^((p^12-1)/r)
fn final_exponentiation(f: &Fp12) -> Fp12 {
    // Easy part: f^((p^6-1)*(p^2+1))
    let f_p6 = f.frobenius_p6();
    let f_inv = f.inverse().unwrap();
    let mut t1 = f_p6.mul(&f_inv);
    let f_p2 = t1.frobenius_p2();
    t1 = t1.mul(&f_p2);
    final_exp_hard_part(&t1)
}

/// Hard part of final exponentiation
/// Based on GmSSL's sm9_z256_final_exponent_hard_part
/// Computes f^((p^4 - p^2 + 1) / r)
fn final_exp_hard_part(f: &Fp12) -> Fp12 {
    // a2 = 0xd8000000019062ed0000b98b0cb27659
    // a3 = 0x2400000000215d941
    // nine = 9
    let a2 = BigUint::from_str_radix("d8000000019062ed0000b98b0cb27659", 16).unwrap();
    let a3 = BigUint::from_str_radix("2400000000215d941", 16).unwrap();
    let nine = BigUint::from(9u32);

    // t0 = f^a3
    let mut t0 = f.pow(&a3);
    // t0 = t0^(-1)
    t0 = t0.inverse().unwrap();
    // t1 = t0^p (Frobenius)
    let t1 = t0.frobenius();
    // t1 = t0 * t1
    let t1 = t0.clone().mul(&t1);

    // t0 = t0 * t1
    let mut t0 = t0.mul(&t1);
    // t2 = f^p (Frobenius)
    let t2 = f.frobenius();
    // t3 = t2 * f
    let t3 = t2.clone().mul(f);
    // t3 = t3^9
    let t3 = t3.pow(&nine);

    // t0 = t0 * t3
    t0 = t0.mul(&t3);
    // t3 = f^2
    let mut t3 = f.squared();
    // t3 = t3^2 = f^4
    t3 = t3.squared();
    // t0 = t0 * t3
    t0 = t0.mul(&t3);
    // t2 = t2^2
    let t2 = t2.squared();
    // t2 = t2 * t1
    let t2 = t2.mul(&t1);
    // t1 = f^(p^2) (Frobenius2)
    let t1 = f.frobenius_p2();
    // t1 = t1 * t2
    let t1 = t1.mul(&t2);

    // t2 = t1^a2
    let t2 = t1.pow(&a2);
    // t0 = t2 * t0
    let mut t0 = t2.mul(&t0);
    // t1 = f^(p^3) (Frobenius3)
    let t1 = f.frobenius_p3();
    // t1 = t1 * t0
    let t1 = t1.mul(&t0);

    t1
}

/// Compute f^u where u = 0x600000000058f98a is the SM9 curve parameter
/// Uses the optimized addition chain
fn pow_to_u(f: &Fp12) -> Fp12 {
    // Addition chain for u = 0x600000000058f98a:
    // _10 = 2*1
    // _100 = 2*_10
    // _101 = 1 + _100
    // _1001 = _100 + _101
    // _1011 = _10 + _1001
    // _1100 = 1 + _1011
    // i56 = (_1100 << 40 + _1011) << 7 + _1011 + _100
    // i69 = (2*(i56 << 4 + _1001) + 1) << 6
    // return 2*(_101 + i69)

    // t2 = f^2
    let t2 = f.squared();
    // t1 = t2^2 = f^4
    let t1 = t2.squared();
    // z = f * t1 = f^5
    let z = f.mul(&t1);
    // t0 = t1 * z = f^9
    let t0 = t1.clone().mul(&z);
    // t2_new = t2 * t0 = f^2 * f^9 = f^11
    let t2_new = t2.mul(&t0);
    // t3 = f * t2_new = f^12
    let mut t3 = f.mul(&t2_new);
    // t3 = t3^(2^40) = f^(12*2^40)
    for _ in 0..40 {
        t3 = t3.squared();
    }
    // t3 = t2_new * t3 = f^11 * f^(12*2^40)
    t3 = t2_new.clone().mul(&t3);
    // t3 = t3^(2^7) = f^((11 + 12*2^40) * 2^7)
    for _ in 0..7 {
        t3 = t3.squared();
    }
    // t2_final = t2_new * t3
    let t2_final = t2_new.mul(&t3);
    // t1_new = t1 * t2_final
    let mut t1_new = t1.mul(&t2_final);
    // t1_new = t1_new^(2^4)
    for _ in 0..4 {
        t1_new = t1_new.squared();
    }
    // t0_new = t0 * t1_new
    let mut t0_new = t0.mul(&t1_new);
    // t0_new = t0_new^2
    t0_new = t0_new.squared();
    // t0_new = f * t0_new
    t0_new = f.mul(&t0_new);
    // t0_new = t0_new^(2^6)
    for _ in 0..6 {
        t0_new = t0_new.squared();
    }
    // z_new = z * t0_new
    let z_new = z.mul(&t0_new);
    // z_new = z_new^2
    z_new.squared()
}

/// Compute the optimal ate pairing e(Q, P)
/// where Q is in G2 and P is in G1
pub fn pairing(p: &PointG1, q: &PointG2) -> PointGT {
    let f = miller(q, p);
    let result = final_exponentiation(&f);
    PointGT::new(result)
}

/// Alias for pairing function for backward compatibility
pub fn sm9_pairing(p: &PointG1, q: &PointG2) -> PointGT {
    pairing(p, q)
}

/// Compute the optimal ate pairing e(Q, P) without final exponentiation
/// For testing purposes
pub fn pairing_miller_only(p: &PointG1, q: &PointG2) -> Fp12 {
    miller(q, p)
}
