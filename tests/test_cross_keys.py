"""Cross-implementation keys: Python and Rust agree on ML-DSA-87 (ADR 0004).

The same 32-byte seed gives the same did:key on both sides, and each verifies
the other's signatures under the continuity context. Skips cleanly when no Rust
toolchain is present.
"""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from fastatp import crypto

REPO_ROOT = Path(__file__).resolve().parent.parent
RUST_DIR = REPO_ROOT / "rust"
CARGO = shutil.which("cargo") or str(Path.home() / ".cargo" / "bin" / "cargo")

if not (Path(CARGO).exists() and RUST_DIR.exists()):
    pytest.skip("rust toolchain/workspace not present", allow_module_level=True)

ALGORITHMS = ["k256", "p256", crypto.MLDSA87]
SEED = bytes(range(1, 33))  # a valid scalar on both curves, and an ML-DSA seed
MESSAGE = b"a continuity page"


@pytest.fixture(scope="session")
def cross_bin() -> Path:
    env = dict(os.environ, PATH=f"{Path(CARGO).parent}:{os.environ.get('PATH', '')}")
    subprocess.run(
        [CARGO, "build", "-q", "-p", "fastatp-cross"],
        cwd=RUST_DIR,
        env=env,
        check=True,
        timeout=600,
    )
    return RUST_DIR / "target" / "debug" / "fastatp-cross"


def _run(cross_bin: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([str(cross_bin), *args], capture_output=True, text=True, timeout=60)


def _context(algorithm: str) -> bytes:
    # ECDSA signatures carry no context; ML-DSA rotation signatures do
    return b"fastatp/continuity" if algorithm == crypto.MLDSA87 else b""


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_the_same_seed_gives_the_same_did_key(cross_bin, algorithm):
    key = crypto.load_key(SEED, algorithm)
    result = _run(cross_bin, "any-did-key", algorithm, SEED.hex())
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == crypto.encode_any_did_key(key.public_key())


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_a_rust_signature_verifies_in_python(cross_bin, algorithm):
    context = _context(algorithm)
    result = _run(cross_bin, "sign-any", algorithm, SEED.hex(), context.decode(), MESSAGE.hex())
    assert result.returncode == 0, result.stderr
    signature = bytes.fromhex(result.stdout.strip())
    public = crypto.load_key(SEED, algorithm).public_key()
    assert crypto.verify_any(public, MESSAGE, signature, context=context)
    assert not crypto.verify_any(public, b"tampered", signature, context=context)


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_a_python_signature_verifies_in_rust(cross_bin, algorithm):
    context = _context(algorithm)
    key = crypto.load_key(SEED, algorithm)
    signature = crypto.sign_any(key, MESSAGE, context=context)
    did = crypto.encode_any_did_key(key.public_key())
    ok = _run(cross_bin, "verify-any", did, context.decode(), MESSAGE.hex(), signature.hex())
    assert ok.returncode == 0, ok.stderr
    tampered = _run(
        cross_bin, "verify-any", did, context.decode(), b"tampered".hex(), signature.hex()
    )
    assert tampered.returncode == 1


def test_rust_refuses_an_mldsa_signature_under_another_context(cross_bin):
    key = crypto.load_key(SEED, crypto.MLDSA87)
    signature = crypto.sign_any(key, MESSAGE, context=b"fastatp/continuity")
    did = crypto.encode_any_did_key(key.public_key())
    result = _run(cross_bin, "verify-any", did, "another/context", MESSAGE.hex(), signature.hex())
    assert result.returncode == 1
