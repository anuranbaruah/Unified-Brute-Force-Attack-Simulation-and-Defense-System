
import os
from pathlib import Path
from hashlib import sha256
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def derive_key(password: str, salt: bytes = None):
    if salt is None:
        salt = os.urandom(16)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100_000,
        backend=default_backend()
    )
    key = kdf.derive(password.encode())
    return key, salt

def make_test_enc(password: str, in_plain=b"this is a test\n", out_path=Path("uploads/locked_files/test.enc")):
    out_path.parent.mkdir(parents=True, exist_ok=True)
    key, salt = derive_key(password)
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, in_plain, None)
    out_bytes = salt + nonce + ct
    out_path.write_bytes(out_bytes)
    # write .hash file (sha256 hex)
    with open(str(out_path) + ".hash", "w") as f:
        f.write(sha256(password.encode()).hexdigest())
    print(f"Wrote {out_path} and {out_path}.hash with password: {password}")

if __name__ == "__main__":
    # choose a very short password so brute force runs quickly (we'll use "Ab1")
    make_test_enc("Ab1")
