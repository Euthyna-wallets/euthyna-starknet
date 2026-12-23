//! Email guardians (ZK Email style): a guardian approves by sending an email whose subject is
//! exactly `euthyna approve 0x<digest>` (a reply, "Re: ...", approves nothing); its DKIM signature (RSA-2048, SHA-256) is checked here, inside the proof of
//! a shielded vault, so the guardian's address never appears on chain.
//!
//! A guardian is `Owner { kind: SIGNER_EMAIL, id }` with `id = email_guardian_id(address, key,
//! salt)`:
//! the address, the DKIM key of its provider (the modulus, pinned when the guardian is set) and a
//! salt. The signature is an `EmailSignature`: the signed header block (DKIM relaxed
//! canonicalization, as hashed), where its `from:` and `subject:` lines start, the RSA signature
//! and the steps of `s^65537 mod n` (quotients and remainders, checked by multiplication only).
use core::dict::Felt252Dict;
use core::num::traits::WideMul;
use core::sha256::compute_sha256_byte_array;

pub const EMAIL_TAG: felt252 = 'EUTHYNA_EMAIL_GUARDIAN_V1';
pub const LIMBS: u32 = 16; // RSA-2048 in 128-bit limbs, little-endian
const STEPS: u32 = 17; // 16 squarings, then one multiplication by s (e = 65537)

#[derive(Serde, Drop, Debug)]
pub struct EmailSignature {
    pub header: ByteArray,
    pub from_at: u32,
    pub subject_at: u32,
    pub modulus: Span<u128>,
    pub signature: Span<u128>,
    /// `STEPS * LIMBS` each.
    pub quotients: Span<u128>,
    pub remainders: Span<u128>,
    pub salt: felt252,
}

fn keccak_bytes(data: @ByteArray) -> u256 {
    crate::eth_tx::keccak_be(data)
}

pub fn modulus_hash(modulus: Span<u128>) -> felt252 {
    let mut data = array![];
    for limb in modulus {
        data.append((*limb).into());
    }
    core::poseidon::poseidon_hash_span(data.span())
}

pub fn email_guardian_id(address: @ByteArray, modulus: Span<u128>, salt: felt252) -> felt252 {
    let h = keccak_bytes(address);
    core::poseidon::poseidon_hash_span(
        array![EMAIL_TAG, h.low.into(), h.high.into(), modulus_hash(modulus), salt].span(),
    )
}

/// a * b as 2 * LIMBS limbs.
fn mul(a: Span<u128>, b: Span<u128>) -> Array<u128> {
    let mut r: Felt252Dict<u128> = Default::default();
    let mut i: u32 = 0;
    while i != LIMBS {
        let mut carry: u128 = 0;
        let mut j: u32 = 0;
        while j != LIMBS {
            let p: u256 = (*a[i]).wide_mul(*b[j]);
            let (hi, lo) = (p.high, p.low);
            let k: felt252 = (i + j).into();
            let t: u256 = r.get(k).into() + lo.into() + carry.into();
            r.insert(k, t.low);
            carry = hi + t.high;
            j += 1;
        }
        r.insert((i + LIMBS).into(), carry);
        i += 1;
    }
    let mut out = array![];
    let mut k: u32 = 0;
    while k != 2 * LIMBS {
        out.append(r.get(k.into()));
        k += 1;
    }
    out
}

/// x + y (2 * LIMBS limbs + y of LIMBS limbs), must not overflow.
fn add_small(x: Span<u128>, y: Span<u128>) -> Array<u128> {
    let mut out = array![];
    let mut carry: u128 = 0;
    let mut k: u32 = 0;
    while k != x.len() {
        let yk: u128 = if k < y.len() {
            *y[k]
        } else {
            0
        };
        let t: u256 = (*x[k]).into() + yk.into() + carry.into();
        out.append(t.low);
        carry = t.high;
        k += 1;
    }
    assert(carry == 0, 'RSA_OVERFLOW');
    out
}

fn less_than(a: Span<u128>, b: Span<u128>) -> bool {
    let mut k = a.len();
    while k != 0 {
        k -= 1;
        if *a[k] != *b[k] {
            return *a[k] < *b[k];
        }
    }
    false
}

fn equal(a: Span<u128>, b: Span<u128>) -> bool {
    a == b
}

/// `s^65537 mod n` from the witness: every step `x * y == q * n + r`, `r < n`.
fn modexp_65537(s: Span<u128>, n: Span<u128>, qs: Span<u128>, rs: Span<u128>) -> Span<u128> {
    assert(s.len() == LIMBS && n.len() == LIMBS, 'RSA_SIZE');
    assert(qs.len() == STEPS * LIMBS && rs.len() == STEPS * LIMBS, 'RSA_SIZE');
    assert(less_than(s, n), 'RSA_RANGE');
    let mut x = s;
    let mut step: u32 = 0;
    while step != STEPS {
        let q = qs.slice(step * LIMBS, LIMBS);
        let r = rs.slice(step * LIMBS, LIMBS);
        let y = if step == STEPS - 1 {
            s
        } else {
            x
        };
        let left = mul(x, y);
        let right = add_small(mul(q, n).span(), r);
        assert(equal(left.span(), right.span()), 'RSA_STEP');
        assert(less_than(r, n), 'RSA_RANGE');
        x = r;
        step += 1;
    }
    x
}

/// PKCS#1 v1.5 encoding of a SHA-256 digest for a 2048-bit key, as limbs.
fn pkcs1_sha256(digest: u256) -> Array<u128> {
    // EM = 00 01 FF*202 00 || 3031300d060960864801650304020105000420 || digest (256 bytes)
    // Limbs little-endian: limb 0, 1 = digest; limb 2 = low 16 bytes of the DigestInfo tail...
    let mut em: ByteArray = Default::default();
    em.append_byte(0);
    em.append_byte(1);
    let mut i = 0;
    while i != 202 {
        em.append_byte(0xff);
        i += 1;
    }
    em.append_byte(0);
    em.append_word(0x3031300d060960864801650304020105000420, 19);
    em.append_word(digest.high.into(), 16);
    em.append_word(digest.low.into(), 16);
    let mut out = array![];
    let mut limb: u32 = LIMBS;
    while limb != 0 {
        limb -= 1;
        // limb `limb` holds bytes [256 - 16 * (limb + 1), 256 - 16 * limb)
        let start = 256 - 16 * (limb + 1);
        let mut v: u128 = 0;
        let mut k = 0;
        while k != 16 {
            v = v * 256 + em.at(start + k).unwrap().into();
            k += 1;
        }
        out.append(v);
    }
    // `out` is most significant first: reverse to little-endian.
    let mut le = array![];
    let mut k = LIMBS;
    while k != 0 {
        k -= 1;
        le.append(*out[k]);
    }
    le
}

fn sha256(data: @ByteArray) -> u256 {
    let words = compute_sha256_byte_array(data);
    let mut out: u256 = 0;
    for w in words.span() {
        out = out * 0x100000000 + (*w).into();
    }
    out
}

fn at_line_start(header: @ByteArray, at: u32) -> bool {
    at == 0 || (at >= 2 && header.at(at - 2).unwrap() == 13 && header.at(at - 1).unwrap() == 10)
}

fn starts_with_at(header: @ByteArray, at: u32, prefix: @ByteArray) -> bool {
    if header.len() < at + prefix.len() {
        return false;
    }
    let mut i = 0;
    while i != prefix.len() {
        if header.at(at + i).unwrap() != prefix.at(i).unwrap() {
            return false;
        }
        i += 1;
    }
    true
}

/// End of the line starting at `at` (index of its CR, or the end of the block).
fn line_end(header: @ByteArray, at: u32) -> u32 {
    let mut i = at;
    while i < header.len() {
        if header.at(i).unwrap() == 13 {
            return i;
        }
        i += 1;
    }
    i
}

/// The address of a `from:` line. Only the two plain forms, so that nobody reads another sender
/// than the mailbox's provider does:
/// - `alice@example.com`
/// - `Alice <alice@example.com>`, the name being plain words or one quoted string.
/// No comments (`(...)`), no second address, nothing after the `>`: else none.
pub fn sender_address(header: @ByteArray, at: u32) -> Option<ByteArray> {
    let mut start = at + 5;
    let end = line_end(header, at);
    while start < end && header.at(start).unwrap() == ' ' {
        start += 1;
    }
    if start >= end {
        return None;
    }
    let mut a = start;
    let mut b = end;
    if header.at(end - 1).unwrap() == '>' {
        // The name: up to the only `<`, outside of which nothing but the quoted string may hold
        // the characters that structure an address.
        let mut quotes: u32 = 0;
        let mut open: Option<u32> = None;
        let mut i = start;
        while i != end - 1 {
            let c = header.at(i).unwrap();
            if c == '<' || c == '>' || c == 92 { // backslash
                if c != '<' || open.is_some() || quotes == 1 {
                    return None;
                }
                open = Some(i);
            } else if open.is_none() {
                if c == '"' {
                    // One quoted string, that starts the name.
                    if quotes == 0 && i != start || quotes == 2 {
                        return None;
                    }
                    quotes += 1;
                } else if quotes != 1 && !is_name(c, quotes == 2) {
                    return None;
                }
            }
            i += 1;
        }
        a = open? + 1;
        b = end - 1;
    }
    // The address itself: one `@`, no space, quote, comment or list.
    let mut out: ByteArray = Default::default();
    let mut ats: u32 = 0;
    let mut k = a;
    while k != b {
        let c = header.at(k).unwrap();
        if c == '@' {
            ats += 1;
        } else if !is_address(c) {
            return None;
        }
        out.append_byte(c);
        k += 1;
    }
    if ats != 1 {
        return None;
    }
    Some(out)
}

fn is_alphanumeric(c: u8) -> bool {
    (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

/// Characters of an unquoted name (words and encoded words; no `( ) , : ; @ [ ]`). After a quoted
/// string, only the space before `<`.
fn is_name(c: u8, after_quotes: bool) -> bool {
    if after_quotes {
        return c == ' ';
    }
    c != '(' && c != ')' && c != ',' && c != ':' && c != ';' && c != '@' && c != '[' && c != ']'
}

/// Characters of an address besides its `@` (RFC 5322 dot-atoms).
fn is_address(c: u8) -> bool {
    is_alphanumeric(c)
        || c == '.'
        || c == '-'
        || c == '_'
        || c == '+'
        || c == '='
        || c == '!'
        || c == '#'
        || c == '$'
        || c == '%'
        || c == '&'
        || c == 39 // '
        || c == '*'
        || c == '/'
        || c == '?'
        || c == '^'
        || c == '`'
        || c == '{'
        || c == '|'
        || c == '}'
        || c == '~'
}

fn hex_digest(digest: felt252) -> ByteArray {
    // 64 nibbles, lowest first, then written highest first.
    let mut v: u256 = digest.into();
    let mut nibbles: Array<u8> = array![];
    let mut i: u32 = 0;
    while i != 64 {
        nibbles.append((v % 16).try_into().unwrap());
        v /= 16;
        i += 1;
    }
    let mut out: ByteArray = "0x";
    let mut k: u32 = 64;
    while k != 0 {
        k -= 1;
        let nibble = *nibbles[k];
        out.append_byte(if nibble < 10 {
            nibble + 48
        } else {
            nibble + 87
        });
    }
    out
}

/// The whole line at `at` is `line`.
fn is_line(header: @ByteArray, at: u32, line: @ByteArray) -> bool {
    starts_with_at(header, at, line) && line_end(header, at) == at + line.len()
}

/// Lines of the signed block that start with `name` (a second `from:` or `subject:` would leave a
/// doubt about which one the mailbox's provider checked).
fn count_lines(header: @ByteArray, name: @ByteArray) -> u32 {
    let mut n = 0;
    let mut at = 0;
    while at < header.len() {
        if starts_with_at(header, at, name) {
            n += 1;
        }
        at = line_end(header, at) + 2;
    }
    n
}

/// The subject line of an approval, as DKIM signs it (relaxed canonicalization).
pub fn approval_line(digest: felt252) -> ByteArray {
    let mut line: ByteArray = "subject:euthyna approve ";
    line.append(@hex_digest(digest));
    line
}

/// Whether the email approves `digest` for guardian `id`.
pub fn verify_email_approval(id: felt252, digest: felt252, sig: @EmailSignature) -> bool {
    let header = sig.header;
    let from_at = *sig.from_at;
    let subject_at = *sig.subject_at;
    if !at_line_start(header, from_at) || !starts_with_at(header, from_at, @"from:") {
        return false;
    }
    if !at_line_start(header, subject_at)
        || !is_line(header, subject_at, @approval_line(digest)) {
        return false;
    }
    if count_lines(header, @"from:") != 1 || count_lines(header, @"subject:") != 1 {
        return false;
    }
    let address = match sender_address(header, from_at) {
        Some(a) => a,
        None => { return false; },
    };
    if email_guardian_id(@address, *sig.modulus, *sig.salt) != id {
        return false;
    }
    let em = pkcs1_sha256(sha256(header));
    let m = modexp_65537(*sig.signature, *sig.modulus, *sig.quotients, *sig.remainders);
    equal(m, em.span())
}

/// For tests and the client: the subject an approval needs.
pub fn approval_subject_hex(digest: felt252) -> ByteArray {
    hex_digest(digest)
}
