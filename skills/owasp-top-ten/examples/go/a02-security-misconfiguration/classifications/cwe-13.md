# A02:2025 Security Misconfiguration: CWE-13 ASP.NET Misconfiguration: Password in Configuration File

Reference: [CWE-13](../../../../references/a02-security-misconfiguration/classifications/cwe-13.md)

## Vulnerable

```yaml
# deploy/config.yaml
server:
  addr: ":8080"
database:
  host: db
  name: app
  user: app
  password: Pr0d-Passw0rd
```

```go
func Load(path string) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}

	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}
```

The production password is a plaintext value in a configuration file that is committed to the repository and copied into the image. The image keeps the default file mode, so any account on the host, any backup, and any reader of the repository has the database credential.

## Fixed

```yaml
# deploy/config.yaml
server:
  addr: ":8080"
database:
  host: db
  name: app
  user: app
  password_file: /run/secrets/db_password
```

```go
func (d Database) Password() (string, error) {
	info, err := os.Stat(d.PasswordFile)
	if err != nil {
		return "", fmt.Errorf("database password file: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("database password file is readable by group or other")
	}

	raw, err := os.ReadFile(d.PasswordFile)
	if err != nil {
		return "", fmt.Errorf("database password file: %w", err)
	}

	password := strings.TrimSpace(string(raw))
	switch password {
	case "", "changeme", "postgres", "password":
		return "", errors.New("refusing empty or default database password")
	}
	return password, nil
}
```

## Why it is fixed

The configuration file now holds a path instead of a value. The secret itself is mounted at `/run/secrets/db_password` by the orchestrator, so it never enters the repository, the image layer, or a config backup. The loader refuses a file that is readable by group or other, which stops a deployment from dropping the secret with the default mode, and it refuses an empty or well-known default value, so a copied example cannot reach production.

## Test idea

Run `grep -rn "Pr0d-Passw0rd" .` on the repository and expect no match. Start the binary without the secret mount and expect a non-zero exit with `database password file: no such file or directory` before it binds a port. Mount the secret with mode 0644 and expect `database password file is readable by group or other`. Mount it with mode 0400 and a strong value and expect the server to bind and connect.
