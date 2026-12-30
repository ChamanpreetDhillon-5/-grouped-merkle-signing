//! ECDSA P-256 with SHA-256 from OpenSSL, as an optimised reference.
//!
//! Only built with `--features openssl`. The program then needs
//! `libcrypto-4-x64.dll` (part of Git for Windows) on the PATH.
#![allow(non_camel_case_types)]

use std::ffi::{c_char, c_int, c_void};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;

enum EVP_PKEY {}
enum EVP_MD_CTX {}
enum EVP_MD {}

extern "system" {
    fn LoadLibraryA(name: *const c_char) -> *mut c_void;
    fn GetProcAddress(lib: *mut c_void, name: *const c_char) -> *mut c_void;
}

type Init = unsafe extern "C" fn(
    *mut EVP_MD_CTX,
    *mut *mut c_void,
    *const EVP_MD,
    *mut c_void,
    *mut EVP_PKEY,
) -> c_int;

/// The functions of the library, loaded when the first key is made.
#[allow(non_snake_case)]
struct Lib {
    EVP_PKEY_Q_keygen: unsafe extern "C" fn(
        *mut c_void,
        *const c_char,
        *const c_char,
        ...
    ) -> *mut EVP_PKEY,
    EVP_PKEY_free: unsafe extern "C" fn(*mut EVP_PKEY),
    EVP_PKEY_get1_encoded_public_key: unsafe extern "C" fn(*mut EVP_PKEY, *mut *mut u8) -> usize,
    EVP_MD_CTX_new: unsafe extern "C" fn() -> *mut EVP_MD_CTX,
    EVP_MD_CTX_free: unsafe extern "C" fn(*mut EVP_MD_CTX),
    EVP_sha256: unsafe extern "C" fn() -> *const EVP_MD,
    EVP_DigestSignInit: Init,
    EVP_DigestSign: unsafe extern "C" fn(*mut EVP_MD_CTX, *mut u8, *mut usize, *const u8, usize) -> c_int,
    EVP_DigestVerifyInit: Init,
    EVP_DigestVerify: unsafe extern "C" fn(*mut EVP_MD_CTX, *const u8, usize, *const u8, usize) -> c_int,
}

fn lib() -> &'static Lib {
    static LIB: OnceLock<Lib> = OnceLock::new();
    LIB.get_or_init(|| unsafe {
        let h = LoadLibraryA(c"libcrypto-4-x64.dll".as_ptr());
        assert!(!h.is_null(), "libcrypto-4-x64.dll is not on the PATH");
        macro_rules! f {
            ($name:literal) => {{
                let p = GetProcAddress(h, $name.as_ptr());
                assert!(!p.is_null());
                std::mem::transmute(p)
            }};
        }
        Lib {
            EVP_PKEY_Q_keygen: f!(c"EVP_PKEY_Q_keygen"),
            EVP_PKEY_free: f!(c"EVP_PKEY_free"),
            EVP_PKEY_get1_encoded_public_key: f!(c"EVP_PKEY_get1_encoded_public_key"),
            EVP_MD_CTX_new: f!(c"EVP_MD_CTX_new"),
            EVP_MD_CTX_free: f!(c"EVP_MD_CTX_free"),
            EVP_sha256: f!(c"EVP_sha256"),
            EVP_DigestSignInit: f!(c"EVP_DigestSignInit"),
            EVP_DigestSign: f!(c"EVP_DigestSign"),
            EVP_DigestVerifyInit: f!(c"EVP_DigestVerifyInit"),
            EVP_DigestVerify: f!(c"EVP_DigestVerify"),
        }
    })
}

/// A key pair. The verifier uses the public half only.
pub struct Key(*mut EVP_PKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe { (lib().EVP_PKEY_free)(self.0) }
    }
}

/// Appends a 32-byte big-endian number as a DER integer.
fn put(out: &mut Vec<u8>, x: &[u8]) {
    let skip = x.iter().take(31).take_while(|b| **b == 0).count();
    let x = &x[skip..];
    let pad = usize::from(x[0] >= 0x80);
    out.extend([2, (x.len() + pad) as u8]);
    out.extend(std::iter::repeat(0).take(pad));
    out.extend(x);
}

/// Reads a DER integer into 32 bytes and returns the rest.
fn get<'a>(der: &'a [u8], out: &mut [u8]) -> &'a [u8] {
    let (x, rest) = der[2..].split_at(der[1] as usize);
    let x = if x.len() > 32 { &x[x.len() - 32..] } else { x };
    out[32 - x.len()..].copy_from_slice(x);
    rest
}

impl Key {
    /// Returns a new key and its encoded public key.
    pub fn new() -> (Key, Vec<u8>) {
        unsafe {
            let k = (lib().EVP_PKEY_Q_keygen)(null_mut(), null(), c"EC".as_ptr(), c"P-256".as_ptr());
            assert!(!k.is_null());
            let mut p = null_mut();
            let n = (lib().EVP_PKEY_get1_encoded_public_key)(k, &mut p);
            assert!(n > 0);
            // The few bytes at `p` are not freed; a key is made once per run.
            (Key(k), std::slice::from_raw_parts(p, n).to_vec())
        }
    }

    /// Signature as the 64 bytes r and s.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let (mut der, mut n) = ([0u8; 80], 80usize);
        unsafe {
            let c = (lib().EVP_MD_CTX_new)();
            assert_eq!((lib().EVP_DigestSignInit)(c, null_mut(), (lib().EVP_sha256)(), null_mut(), self.0), 1);
            assert_eq!((lib().EVP_DigestSign)(c, der.as_mut_ptr(), &mut n, msg.as_ptr(), msg.len()), 1);
            (lib().EVP_MD_CTX_free)(c);
        }
        let mut out = vec![0u8; 64];
        let (r, s) = out.split_at_mut(32);
        get(get(&der[2..n], r), s);
        out
    }

    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        if sig.len() != 64 {
            return false;
        }
        let mut der = vec![0x30, 0];
        put(&mut der, &sig[..32]);
        put(&mut der, &sig[32..]);
        der[1] = (der.len() - 2) as u8;
        unsafe {
            let c = (lib().EVP_MD_CTX_new)();
            assert_eq!((lib().EVP_DigestVerifyInit)(c, null_mut(), (lib().EVP_sha256)(), null_mut(), self.0), 1);
            let ok = (lib().EVP_DigestVerify)(c, der.as_ptr(), der.len(), msg.as_ptr(), msg.len());
            (lib().EVP_MD_CTX_free)(c);
            ok == 1
        }
    }
}
