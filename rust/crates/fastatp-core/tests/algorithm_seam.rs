//! The algorithm seam (ADR 0004, decision 4): every algorithm is chosen in
//! `fastatp_core::crypto`, and no other module picks a curve.
//!
//! Allowed outside it: the browser's WebCrypto key (P-256 is all atproto and
//! WebCrypto share), named once as `WEBCRYPTO_CURVE`; a TPM's key (P-256 is
//! all atproto and TPMs share), named once as `TPM_CURVE`; and the
//! `fastatp-cross` harness, which exercises both curves on purpose.

use std::fs;
use std::path::{Path, PathBuf};

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn no_other_module_picks_a_curve() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    for name in ["fastatp-core", "fastatp-wasm", "fastatp"] {
        rust_sources(&crates.join(name).join("src"), &mut files);
    }
    let mut offenders = Vec::new();
    for path in files {
        let rel = path
            .strip_prefix(crates)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == "fastatp-core/src/crypto.rs" {
            continue;
        }
        for (number, line) in fs::read_to_string(&path).unwrap().lines().enumerate() {
            let picks = line.contains("Curve::K256")
                || line.contains("Curve::P256")
                || line.contains("Curve::parse(")
                || line.contains("Algorithm::parse(");
            let allowed = matches!(
                (rel.as_str(), line.trim()),
                (
                    "fastatp-wasm/src/webcrypto.rs",
                    "const WEBCRYPTO_CURVE: Curve = Curve::P256;"
                ) | (
                    "fastatp/src/tpm.rs",
                    "const TPM_CURVE: Curve = Curve::P256;"
                )
            );
            if picks && !allowed {
                offenders.push(format!("{rel}:{}: {}", number + 1, line.trim()));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "curves picked outside the seam:\n{}",
        offenders.join("\n")
    );
}
