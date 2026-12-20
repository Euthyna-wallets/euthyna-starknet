//! ed25519 signature check (RFC 8032, cofactorless) sized for proofs: field elements as three felt
//! limbs (products are felt multiplications, only carries are range-checked), extended coordinates
//! (no inversion per addition), one joint double-and-add for [S]B - [k]A (Straus), the public key's
//! x-coordinate given and checked rather than recovered (no square root), and R compared in its
//! compressed form (one inversion). p = 2^255 - 19.
use core::integer::{u512, u512_safe_div_rem_by_u256};

pub const P: u256 = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed;
const P_NZ: NonZero<u256> = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed;
/// Order of the base point.
pub const L: u256 = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed;
const L_NZ: NonZero<u256> = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed;
const D: u256 = 0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3;
const D2: u256 = 0x2406d9dc56dffce7198e80f2eef3d13000e0149a8283b156ebd69b9426b2f159;
const BX: u256 = 0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a;
const BY: u256 = 0x6666666666666666666666666666666666666666666666666666666666666658;
const BT: u256 = 0x67875f0fd78b766566ea4e8e64abe37d20f09f80775152f56dde8ab3a5b7dda3;

/// A field element as three felt limbs in radix 2^86, loosely reduced (each below 2^90): products
/// are plain felt multiplications, and only carries go through range checks.
#[derive(Copy, Drop)]
struct Fe {
    l0: felt252,
    l1: felt252,
    l2: felt252,
}

#[derive(Copy, Drop)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

const TWO_86_NZ: NonZero<u128> = 0x4000000000000000000000;
const TWO_83_NZ: NonZero<u128> = 0x800000000000000000000;
const TWO_42: felt252 = 0x40000000000;
const TWO_86: felt252 = 0x4000000000000000000000;
// 32p in limbs that are each above 2^87: what a subtraction adds so that no limb goes negative.
const K0: felt252 = 0xfffffffffffffffffffda0; // 2^88 - 608
const K1: felt252 = 0xfffffffffffffffffffffc; // 2^88 - 4
const K2: felt252 = 0xfffffffffffffffffffffc; // 2^88 - 4

/// (v mod 2^86, v div 2^86) for 0 <= v < 2^250.
#[inline(always)]
fn split86(v: felt252) -> (felt252, felt252) {
    let u: u256 = v.into();
    let (q, r) = DivRem::div_rem(u.low, TWO_86_NZ);
    (r.into(), u.high.into() * TWO_42 + q.into())
}

fn fe(v: u256) -> Fe {
    let (q0, r0) = DivRem::div_rem(v.low, TWO_86_NZ); // v.low = q0 * 2^86 + r0, q0 < 2^42
    let l1 = q0.into() + (v.high % 0x100000000000).into() * TWO_42; // bits 86..171
    let l2 = (v.high / 0x100000000000).into(); // bits 172..255
    Fe { l0: r0.into(), l1, l2 }
}

fn fmul(a: Fe, b: Fe) -> Fe {
    let c0 = a.l0 * b.l0;
    let c1 = a.l0 * b.l1 + a.l1 * b.l0;
    let c2 = a.l0 * b.l2 + a.l1 * b.l1 + a.l2 * b.l0;
    let c3 = a.l1 * b.l2 + a.l2 * b.l1;
    let c4 = a.l2 * b.l2;
    // 2^258 = 152 (mod p).
    let (r0, k) = split86(c0 + 152 * c3);
    let (r1, k) = split86(c1 + 152 * c4 + k);
    let (r2, k) = split86(c2 + k);
    let (r0, k) = split86(r0 + 152 * k);
    Fe { l0: r0, l1: r1 + k, l2: r2 }
}

#[inline(always)]
fn fadd(a: Fe, b: Fe) -> Fe {
    Fe { l0: a.l0 + b.l0, l1: a.l1 + b.l1, l2: a.l2 + b.l2 }
}

#[inline(always)]
fn fsub(a: Fe, b: Fe) -> Fe {
    Fe { l0: a.l0 + K0 - b.l0, l1: a.l1 + K1 - b.l1, l2: a.l2 + K2 - b.l2 }
}

/// The canonical value, below p.
fn canonical(a: Fe) -> u256 {
    let n = fmul(a, Fe { l0: 1, l1: 0, l2: 0 });
    let (l1, k) = split86(n.l1);
    let l2: u128 = (n.l2 + k).try_into().unwrap();
    let (q, r2) = DivRem::div_rem(l2, TWO_83_NZ); // bits from 255 up: 2^255 = 19
    let low: felt252 = n.l0 + l1 * TWO_86 + 19 * q.into(); // < 2^173
    let low: u256 = low.into();
    let mut v = low + u256 { low: 0, high: r2 * 0x100000000000 }; // r2 * 2^172 = r2 * 2^44 * 2^128
    while v >= P {
        v -= P;
    }
    v
}

fn identity() -> Point {
    let zero = Fe { l0: 0, l1: 0, l2: 0 };
    let one = Fe { l0: 1, l1: 0, l2: 0 };
    Point { x: zero, y: one, z: one, t: zero }
}

/// add-2008-hwcd-3 (a = -1).
fn add(p: Point, q: Point, d2: Fe) -> Point {
    let a = fmul(fsub(p.y, p.x), fsub(q.y, q.x));
    let b = fmul(fadd(p.y, p.x), fadd(q.y, q.x));
    let c = fmul(fmul(p.t, d2), q.t);
    let d = fmul(fadd(p.z, p.z), q.z);
    let e = fsub(b, a);
    let f = fsub(d, c);
    let g = fadd(d, c);
    let h = fadd(b, a);
    Point { x: fmul(e, f), y: fmul(g, h), t: fmul(e, h), z: fmul(f, g) }
}

/// dbl-2008-hwcd (a = -1).
fn double(p: Point) -> Point {
    let a = fmul(p.x, p.x);
    let b = fmul(p.y, p.y);
    let zz = fmul(p.z, p.z);
    let c = fadd(zz, zz);
    let h = fadd(a, b);
    let xy = fadd(p.x, p.y);
    let e = fsub(h, fmul(xy, xy));
    let g = fsub(a, b);
    let f = fadd(c, g);
    Point { x: fmul(e, f), y: fmul(g, h), t: fmul(e, h), z: fmul(f, g) }
}

fn neg(p: Point) -> Point {
    let zero = Fe { l0: 0, l1: 0, l2: 0 };
    Point { x: fsub(zero, p.x), y: p.y, z: p.z, t: fsub(zero, p.t) }
}


/// The bits of a scalar, least significant first.
fn bits(k: u256) -> Array<bool> {
    let mut out = array![];
    let mut lo = k.low;
    let mut hi = k.high;
    for _ in 0..128_u32 {
        let (q, r) = DivRem::div_rem(lo, 2_u128.try_into().unwrap());
        out.append(r == 1);
        lo = q;
    }
    for _ in 0..128_u32 {
        let (q, r) = DivRem::div_rem(hi, 2_u128.try_into().unwrap());
        out.append(r == 1);
        hi = q;
    }
    out
}

/// The point (x, y) with x, y < p on the curve: -x^2 + y^2 = 1 + d x^2 y^2.
fn on_curve(x: u256, y: u256) -> bool {
    if x >= P || y >= P {
        return false;
    }
    let (fx, fy) = (fe(x), fe(y));
    let xx = fmul(fx, fx);
    let yy = fmul(fy, fy);
    canonical(fsub(yy, xx)) == canonical(fadd(Fe { l0: 1, l1: 0, l2: 0 }, fmul(fmul(fe(D), xx), yy)))
}

fn le_bytes(v: u256, ref out: Array<u8>) {
    let mut lo = v.low;
    let mut hi = v.high;
    for _ in 0..16_u32 {
        let (q, r) = DivRem::div_rem(lo, 256_u128.try_into().unwrap());
        out.append(r.try_into().unwrap());
        lo = q;
    }
    for _ in 0..16_u32 {
        let (q, r) = DivRem::div_rem(hi, 256_u128.try_into().unwrap());
        out.append(r.try_into().unwrap());
        hi = q;
    }
}

/// `public_key`, `r` and `s` as the little-endian numbers of their 32 bytes; `key_x` the public
/// key's x-coordinate (checked: on the curve, with the encoded sign).
pub fn verify(message: Span<u8>, public_key: u256, key_x: u256, r: u256, s: u256) -> bool {
    if s >= L {
        return false;
    }
    let sign_bit: u128 = 0x80000000000000000000000000000000;
    let key_y = u256 { low: public_key.low, high: public_key.high & (sign_bit - 1) };
    let key_odd = public_key.high >= sign_bit;
    if !on_curve(key_x, key_y) || (key_x.low % 2 == 1) != key_odd {
        return false;
    }
    // k = SHA-512(R || A || M) mod L, read little-endian.
    let mut data = array![];
    le_bytes(r, ref data);
    le_bytes(public_key, ref data);
    data.append_span(message);
    let h = alexandria_math::sha512::sha512(data);
    let mut limbs: Array<u128> = array![];
    let mut i: u32 = 0;
    while i < 64 {
        let mut limb: u128 = 0;
        let mut j: u32 = 16;
        while j > 0 {
            j -= 1;
            limb = limb * 256 + (*h[i + j]).into();
        }
        limbs.append(limb);
        i += 16;
    }
    let wide = u512 { limb0: *limbs[0], limb1: *limbs[1], limb2: *limbs[2], limb3: *limbs[3] };
    let (_, k) = u512_safe_div_rem_by_u256(wide, L_NZ);
    // R' = [s]B + [k](-A), one pass (Straus).
    let one = Fe { l0: 1, l1: 0, l2: 0 };
    let d2 = fe(D2);
    let b = Point { x: fe(BX), y: fe(BY), z: one, t: fe(BT) };
    let (kx, ky) = (fe(key_x), fe(key_y));
    let na = neg(Point { x: kx, y: ky, z: one, t: fmul(kx, ky) });
    let both = add(b, na, d2);
    let sb = bits(s);
    let kb = bits(k);
    let mut acc = identity();
    let mut n: u32 = 256;
    while n > 0 {
        n -= 1;
        acc = double(acc);
        let (x, y) = (*sb[n], *kb[n]);
        if x && y {
            acc = add(acc, both, d2);
        } else if x {
            acc = add(acc, b, d2);
        } else if y {
            acc = add(acc, na, d2);
        }
    }
    // Compress R' and compare with R.
    let zinv = match core::math::u256_inv_mod(canonical(acc.z), P_NZ) {
        Some(z) => fe(z.into()),
        None => { return false; },
    };
    let x = canonical(fmul(acc.x, zinv));
    let y = canonical(fmul(acc.y, zinv));
    let encoded = if x.low % 2 == 1 {
        u256 { low: y.low, high: y.high + sign_bit }
    } else {
        y
    };
    encoded == r
}

/// Cost probe (tests): n field multiplications.
pub fn probe_muls(n: u32) -> u256 {
    let mut x = fe(BX);
    let y = fe(BY);
    for _ in 0..n {
        x = fmul(x, y);
    }
    canonical(x)
}
