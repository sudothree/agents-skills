# A04 Python Example: Cryptographic Failures

## Vulnerable

```python
def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

STATIC_IV = b"0123456789abcdef"

def encrypt(plaintext: bytes, key: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CBC(STATIC_IV))
    encryptor = cipher.encryptor()
    padded = plaintext + b"\x00" * (-len(plaintext) % 16)
    return encryptor.update(padded) + encryptor.finalize()
```

## Fixed

```python
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_password_hasher = PasswordHasher()

def hash_password(password: str) -> str:
    return _password_hasher.hash(password)

def verify_password(password: str, stored: str) -> bool:
    try:
        return _password_hasher.verify(stored, password)
    except (VerifyMismatchError, InvalidHashError):
        return False

def encrypt(plaintext: bytes, key: bytes) -> bytes:
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, None)
```

## Why it is fixed

Each password gets a unique salt and an adaptive memory-hard hash, so identical passwords do not collide and offline guessing is costly. Encryption uses an authenticated mode, detects tampering, and prefixes a fresh CSPRNG nonce to every ciphertext. The Argon2 result embeds the algorithm and parameters, which makes later upgrades possible without breaking existing hashes.

## Test idea

Hash the same password twice and assert the two outputs differ. Seal two plaintexts under the same key and assert the ciphertexts differ. Flip one ciphertext byte and assert `AESGCM.decrypt` raises `InvalidTag`. Confirm the hash parser rejects a stored value whose parameters are below the configured minimum.
