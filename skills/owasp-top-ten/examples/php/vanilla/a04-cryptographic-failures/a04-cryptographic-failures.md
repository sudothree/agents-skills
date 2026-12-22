# A04 Vanilla PHP Example: Cryptographic Failures

## Vulnerable

```php
function hash_password(string $password): string
{
    return hash('sha256', $password);
}

function encrypt(string $plaintext, string $key): string
{
    $iv = str_repeat("\0", 16);
    $ciphertext = openssl_encrypt(
        $plaintext,
        'aes-256-cbc',
        $key,
        OPENSSL_RAW_DATA,
        $iv,
    );
    if ($ciphertext === false) {
        throw new RuntimeException('encryption failed');
    }
    return $ciphertext;
}
```

## Fixed

```php
function hash_password(string $password): string
{
    return password_hash($password, PASSWORD_ARGON2ID);
}

function verify_password(string $password, string $stored): bool
{
    return password_verify($password, $stored);
}

function encrypt(string $plaintext, string $key): string
{
    $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
    $ciphertext = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
        $plaintext,
        '',
        $nonce,
        $key,
    );
    return $nonce . $ciphertext;
}

function decrypt(string $payload, string $key): string
{
    $nonceLength = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
    $nonce = substr($payload, 0, $nonceLength);
    $ciphertext = substr($payload, $nonceLength);
    $plaintext = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(
        $ciphertext,
        '',
        $nonce,
        $key,
    );
    if ($plaintext === false) {
        throw new RuntimeException('decryption failed');
    }
    return $plaintext;
}
```

## Why it is fixed

Each password gets a unique salt and an adaptive memory-hard hash, so identical passwords do not collide and offline guessing is costly. Encryption uses an authenticated mode, detects tampering, and prefixes a fresh CSPRNG nonce to every ciphertext. The Argon2id result embeds the algorithm and parameters, which makes later upgrades possible without breaking existing hashes.

## Test idea

Hash the same password twice and assert the two outputs differ. Encrypt the same plaintext twice and assert the ciphertexts differ. Flip one ciphertext byte and assert decryption throws. Confirm the stored hash uses Argon2id and that `password_get_info` reports memory, time, and thread parameters at or above the configured minimum.
