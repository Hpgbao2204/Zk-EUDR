//! CellCover in plain Rust, the same algorithm as the gnark circuit's witness
//! generator (internal/geom), for a zkVM baseline. The guest recomputes the
//! exact cover instead of checking a witness, which is the natural way to
//! write the predicate for a general-purpose zkVM.
#![no_std]
extern crate alloc;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub type H = [u8; 32];

#[derive(Serialize, Deserialize, Clone)]
pub struct Word {
    pub tx: u32,
    pub ty: u32,
    pub y: u32,
    pub f: Vec<u64>, // T bits, little-endian within each u64
    pub l: Vec<u64>,
    pub path: Vec<H>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Input {
    pub d: i64,
    pub t: u32,
    pub ntx: u32,
    pub map_ver: u64,
    pub kappa: i64,  // negative = no limit
    pub kappa_l: i64,
    pub verts: Vec<(i64, i64)>,
    pub salt: H,
    pub pk: H,
    pub cap: u64,
    pub reg_idx: u32,
    pub reg_path: Vec<H>,
    pub reg_root: H,
    pub map_root: H,
    pub words: Vec<Word>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Output {
    pub cm: H,
    pub map_ver: u64,
    pub map_root: H,
    pub reg_root: H,
    pub pass: bool,
    pub k: i64,
    pub k_l: i64,
    pub cells: i64,
}

fn h2(a: &H, b: &H) -> H {
    let mut s = Sha256::new();
    s.update(a);
    s.update(b);
    s.finalize().into()
}

pub fn root_from_path(mut leaf: H, mut idx: u64, path: &[H]) -> H {
    for sib in path {
        leaf = if idx & 1 == 0 { h2(&leaf, sib) } else { h2(sib, &leaf) };
        idx >>= 1;
    }
    leaf
}

pub fn commit_poly(verts: &[(i64, i64)], salt: &H) -> H {
    let mut s = Sha256::new();
    s.update(salt);
    for (x, y) in verts {
        s.update(x.to_le_bytes());
        s.update(y.to_le_bytes());
    }
    s.finalize().into()
}

pub fn reg_leaf(cm: &H, pk: &H, cap: u64) -> H {
    let mut s = Sha256::new();
    s.update(b"reg");
    s.update(cm);
    s.update(pk);
    s.update(cap.to_le_bytes());
    s.finalize().into()
}

pub fn word_leaf(w: &Word, ver: u64) -> H {
    let mut s = Sha256::new();
    s.update(b"row");
    s.update(w.tx.to_le_bytes());
    s.update(w.ty.to_le_bytes());
    s.update(w.y.to_le_bytes());
    s.update(ver.to_le_bytes());
    for v in &w.f {
        s.update(v.to_le_bytes());
    }
    for v in &w.l {
        s.update(v.to_le_bytes());
    }
    s.finalize().into()
}

pub fn word_index(tx: u32, ty: u32, y: u32, t: u32, ntx: u32) -> u64 {
    ((ty as u64 * ntx as u64 + tx as u64) * t as u64) + y as u64
}

// ------------------------------------------------------------- exact geometry
// rationals n/m with m > 0, i128

fn floor_div(a: i128, b: i128) -> i128 {
    let q = a / b;
    if (a % b != 0) && ((a < 0) != (b < 0)) { q - 1 } else { q }
}
fn ceil_div(a: i128, b: i128) -> i128 { -floor_div(-a, b) }

#[derive(Clone, Copy)]
struct Rat { n: i128, m: i128 }
fn cmp(a: Rat, b: Rat) -> core::cmp::Ordering { (a.n * b.m).cmp(&(b.n * a.m)) }

/// Returns per row (from j0) the merged covered column intervals.
pub fn cover(p: &[(i64, i64)], d: i64) -> (i64, Vec<Vec<(i64, i64)>>) {
    let n = p.len();
    let (mut ymin, mut ymax) = (p[0].1, p[0].1);
    for q in p { ymin = ymin.min(q.1); ymax = ymax.max(q.1); }
    let mut j0 = ymin / d;
    let mut h = ymax / d - j0 + 1;
    if j0 > 0 && p.iter().any(|q| q.1 == j0 * d) { j0 -= 1; h += 1; }
    let mut rows: Vec<Vec<(i64, i64)>> = (0..h).map(|_| Vec::new()).collect();
    let dd = d as i128;
    // boundary cells
    for k in 0..n {
        let (mut a, mut b) = (p[k], p[(k + 1) % n]);
        if a.1 > b.1 { core::mem::swap(&mut a, &mut b); }
        let mut jlo = a.1 / d;
        if a.1 % d == 0 && a.1 > 0 { jlo -= 1; }
        let jhi = b.1 / d;
        for j in jlo..=jhi {
            let lo = a.1.max(j * d);
            let hi = b.1.min((j + 1) * d);
            if lo > hi { continue; }
            let (xa, xb) = if a.1 == b.1 {
                (Rat { n: a.0.min(b.0) as i128, m: 1 }, Rat { n: a.0.max(b.0) as i128, m: 1 })
            } else {
                let dy = (b.1 - a.1) as i128;
                let dx = (b.0 - a.0) as i128;
                let at = |y: i64| Rat { n: a.0 as i128 * dy + (y - a.1) as i128 * dx, m: dy };
                let (u, v) = (at(lo), at(hi));
                if cmp(u, v) == core::cmp::Ordering::Greater { (v, u) } else { (u, v) }
            };
            let mut il = ceil_div(xa.n, xa.m * dd) - 1;
            let ih = floor_div(xb.n, xb.m * dd);
            if il < 0 { il = 0; }
            rows[(j - j0) as usize].push((il as i64, ih as i64));
        }
    }
    // inner-centre cells
    for r in 0..h {
        let j = j0 + r;
        let e2 = (2 * j + 1) * d;
        let mut xs: Vec<Rat> = Vec::new();
        for k in 0..n {
            let (mut a, mut b) = (p[k], p[(k + 1) % n]);
            if a.1 == b.1 { continue; }
            if a.1 > b.1 { core::mem::swap(&mut a, &mut b); }
            if !(2 * a.1 <= e2 && e2 < 2 * b.1) { continue; }
            let dy = (b.1 - a.1) as i128;
            xs.push(Rat { n: 2 * a.0 as i128 * dy + (e2 - 2 * a.1) as i128 * (b.0 - a.0) as i128, m: 2 * dy });
        }
        xs.sort_by(|a, b| cmp(*a, *b));
        let mut t = 0;
        while t + 1 < xs.len() {
            let (lo, hi) = (xs[t], xs[t + 1]);
            let mut i_lo = floor_div(2 * lo.n - dd * lo.m, 2 * dd * lo.m) + 1;
            let i_hi = ceil_div(2 * hi.n - dd * hi.m, 2 * dd * hi.m) - 1;
            if i_lo < 0 { i_lo = 0; }
            if i_lo <= i_hi { rows[r as usize].push((i_lo as i64, i_hi as i64)); }
            t += 2;
        }
    }
    for row in rows.iter_mut() {
        row.sort();
        let mut out: Vec<(i64, i64)> = Vec::new();
        for &(lo, hi) in row.iter() {
            if let Some(last) = out.last_mut() {
                if lo <= last.1 + 1 { if hi > last.1 { last.1 = hi; } continue; }
            }
            out.push((lo, hi));
        }
        *row = out;
    }
    (j0, rows)
}

fn count_bits(w: &[u64], lo: u32, hi: u32) -> i64 { // bits lo..=hi
    let mut c = 0i64;
    for b in lo..=hi {
        if (w[(b / 64) as usize] >> (b % 64)) & 1 == 1 { c += 1; }
    }
    c
}
fn count_bits2(f: &[u64], l: &[u64], lo: u32, hi: u32) -> i64 {
    let mut c = 0i64;
    for b in lo..=hi {
        let i = (b / 64) as usize;
        if ((f[i] & l[i]) >> (b % 64)) & 1 == 1 { c += 1; }
    }
    c
}

/// The whole relation: commitments, registry and map openings, exact cover,
/// forest count and verdict. Panics (no proof) on any failed check.
pub fn run(inp: &Input) -> Output {
    let cm = commit_poly(&inp.verts, &inp.salt);
    let leaf = reg_leaf(&cm, &inp.pk, inp.cap);
    assert!(root_from_path(leaf, inp.reg_idx as u64, &inp.reg_path) == inp.reg_root, "registry path");
    let t = inp.t;
    // authenticate every supplied row word
    let mut keys: Vec<(u32, u32, u32)> = Vec::with_capacity(inp.words.len());
    for w in &inp.words {
        let idx = word_index(w.tx, w.ty, w.y, t, inp.ntx);
        assert!(root_from_path(word_leaf(w, inp.map_ver), idx, &w.path) == inp.map_root, "map path");
        keys.push((w.ty, w.y, w.tx));
    }
    let find = |tx: u32, ty: u32, y: u32| -> &Word {
        let i = keys.iter().position(|k| *k == (ty, y, tx)).expect("row word not supplied");
        &inp.words[i]
    };
    let (j0, rows) = cover(&inp.verts, inp.d);
    let (mut k, mut kl, mut cells) = (0i64, 0i64, 0i64);
    for (r, row) in rows.iter().enumerate() {
        let j = j0 + r as i64;
        let (ty, y) = ((j / t as i64) as u32, (j % t as i64) as u32);
        for &(lo, hi) in row {
            cells += hi - lo + 1;
            let mut a = lo;
            while a <= hi {
                let tx = (a / t as i64) as u32;
                let end = ((tx as i64 + 1) * t as i64 - 1).min(hi);
                let w = find(tx, ty, y);
                let (bl, bh) = ((a % t as i64) as u32, (end % t as i64) as u32);
                k += count_bits(&w.f, bl, bh);
                kl += count_bits2(&w.f, &w.l, bl, bh);
                a = end + 1;
            }
        }
    }
    let pass = (inp.kappa < 0 || k <= inp.kappa) && (inp.kappa_l < 0 || kl <= inp.kappa_l);
    Output { cm, map_ver: inp.map_ver, map_root: inp.map_root, reg_root: inp.reg_root, pass, k, k_l: kl, cells }
}
