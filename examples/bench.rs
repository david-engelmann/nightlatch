//! Deterministic throughput microbenchmark for nightlatch primitives.

use std::collections::HashMap;
use std::hint::black_box;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nightlatch::custody::{
    derive_key, CustodyError, CustodyLoad, KeyCustody, StoreKey, KEY_LEN, SALT_LEN,
};
use nightlatch::envelope::{open_sealed, parse_envelope, seal, Header};
use nightlatch::{grant, redeem, status, PassphraseSource, Route, Scope, Unlock, Zeroizing};

struct MemoryCustody {
    keys: Mutex<HashMap<String, StoreKey>>,
}

impl MemoryCustody {
    fn new() -> Self {
        Self {
            keys: Mutex::new(HashMap::new()),
        }
    }
}

impl KeyCustody for MemoryCustody {
    fn store_key(&self, store_id: &str, key: &StoreKey) -> Result<(), CustodyError> {
        self.keys
            .lock()
            .unwrap()
            .insert(store_id.to_string(), StoreKey::new(*key.as_bytes()));
        Ok(())
    }

    fn load_key(&self, store_id: &str) -> CustodyLoad {
        match self.keys.lock().unwrap().get(store_id) {
            Some(k) => CustodyLoad::Key(StoreKey::new(*k.as_bytes())),
            None => CustodyLoad::Absent,
        }
    }

    fn delete_key(&self, store_id: &str) -> Result<(), CustodyError> {
        self.keys.lock().unwrap().remove(store_id);
        Ok(())
    }
}

struct NoPassphrase;

impl PassphraseSource for NoPassphrase {
    fn passphrase(&self) -> Option<Zeroizing<Vec<u8>>> {
        None
    }
}

fn measure<F: FnMut()>(name: &str, iters: u32, mut f: F) {
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let elapsed: Duration = start.elapsed();
    let per_ns = elapsed.as_nanos() as f64 / f64::from(iters);
    let ops_sec = if per_ns > 0.0 {
        1_000_000_000.0 / per_ns
    } else {
        0.0
    };
    println!("{name:<42} {per_ns:>10.1} ns/op ({ops_sec:>10.1} ops/s)");
}

fn main() {
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).expect("system RNG failed");
    let mut raw_key = [0u8; KEY_LEN];
    getrandom::fill(&mut raw_key).expect("system RNG failed");
    let key = StoreKey::new(raw_key);
    let header = Header {
        payload: nightlatch::FORMAT.to_string(),
        route: Route::Keychain,
        store: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        kdf: None,
    };
    let sample_doc = b"{\"format\":\"nightlatch-state/1\",\"store_id\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\",\"credentials\":[],\"grants\":[],\"audit\":[]}";
    let sealed_text = seal(&header, &key, sample_doc).expect("seal");

    println!(
        "nightlatch {} benchmark (release build recommended)",
        env!("CARGO_PKG_VERSION")
    );
    measure("argon2id derive_key (64 MiB, t=3)", 8, || {
        let k = derive_key(b"SYNTHETIC-TEST-VALUE-bench-passphrase", &salt).expect("derive");
        black_box(k);
    });
    measure("envelope seal (XChaCha20-Poly1305)", 10_000, || {
        let s = seal(&header, &key, sample_doc).expect("seal");
        black_box(s);
    });
    measure("envelope parse + open (XChaCha20+AAD)", 10_000, || {
        let parsed = parse_envelope(&sealed_text).expect("parse");
        let plain = open_sealed(&parsed, &key).expect("open");
        black_box(plain);
    });

    let scratch = std::env::temp_dir().join(format!("nightlatch-bench-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).expect("mkdir");
    let state_path = scratch.join("bench-vault.json");
    let custody = MemoryCustody::new();
    let no_pass = NoPassphrase;
    let create_unlock = Unlock {
        route: Some(Route::Keychain),
        custody: &custody,
        passphrase: &no_pass,
    };
    let open_unlock = Unlock {
        route: None,
        custody: &custody,
        passphrase: &no_pass,
    };
    let scope = Scope {
        resource: "bucket".to_string(),
        action: "read".to_string(),
    };
    let now = 1_794_116_000;
    nightlatch::enroll(
        &state_path,
        &create_unlock,
        "bench-key",
        "SYNTHETIC-TEST-VALUE-bench-secret",
        std::slice::from_ref(&scope),
        now,
    )
    .expect("enroll");
    let receipt = grant(
        &state_path,
        &open_unlock,
        "bench-key",
        &scope,
        3600,
        Some("bench-run"),
        now,
    )
    .expect("grant");

    measure("vault status (keychain custody)", 500, || {
        let s = status(&state_path, &open_unlock, now + 1).expect("status");
        black_box(s);
    });
    measure("vault redeem (keychain custody)", 500, || {
        let v = redeem(&state_path, &open_unlock, &receipt.token, &scope, now + 2).expect("redeem");
        black_box(v);
    });

    let _ = std::fs::remove_dir_all(&scratch);
}
