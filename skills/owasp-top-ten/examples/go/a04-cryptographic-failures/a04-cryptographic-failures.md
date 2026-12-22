# A04 Go Example: Cryptographic Failures

## Vulnerable

```go
func HashPassword(pw string) string {
	sum := sha256.Sum256([]byte(pw))
	return hex.EncodeToString(sum[:])
}

var staticIV = []byte("0123456789abcdef")

func Encrypt(plain, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(plain)+aes.BlockSize)
	iv := out[:aes.BlockSize]
	copy(iv, staticIV)
	stream := cipher.NewCBCEncrypter(block, iv)
	stream.CryptBlocks(out[aes.BlockSize:], plain)
	return out, nil
}
```

## Fixed

```go
func HashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(pw), salt, 1, 64*1024, 4, 32)
	return fmt.Sprintf("argon2id$v=19$m=65536,t=1,p=4$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash)), nil
}

func Encrypt(plain, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}
```

## Why it is fixed

Each password gets a unique salt and an adaptive memory-hard hash, so identical passwords do not collide and offline guessing is costly. Encryption uses an authenticated mode, detects tampering, and prefixes a fresh CSPRNG nonce to every ciphertext. The format string stores the algorithm and parameters, which makes later upgrades possible without breaking existing hashes.

## Test idea

Hash the same password twice and assert the two outputs differ. Seal two plaintexts under the same key and assert the ciphertexts differ. Flip one ciphertext byte and assert `gcm.Open` fails. Confirm the hash parser rejects a stored value whose parameters are below the configured minimum.

## Depth case: TLS certificate verification

### Vulnerable

```go
func NewClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}
}
```

### Fixed

```go
func NewClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}}
}
```

### Why it is fixed

The vulnerable client accepts any certificate, including a self-signed or attacker-supplied one, so TLS does not prove the server identity. The fixed client keeps chain and hostname verification enabled and requires TLS 1.2 or later. `MinVersion` also blocks downgrade to older protocol versions.

### Test idea

Call an HTTPS endpoint with a self-signed or wrong-host certificate and expect the handshake to fail. Call an endpoint with a trusted certificate and expect success. Send a request to a listener that only offers TLS 1.0 and expect the handshake to fail.
