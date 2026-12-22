# A02:2025 Security Misconfiguration: CWE-13 ASP.NET Misconfiguration: Password in Configuration File

Reference: [CWE-13](../../../../references/a02-security-misconfiguration/classifications/cwe-13.md)

## Vulnerable

```ini
# settings.ini
[database]
host = db
name = app
user = app
password = Pr0d-Passw0rd
```

```python
import configparser

def load_settings(path: str = "settings.ini") -> dict[str, str]:
    parser = configparser.ConfigParser()
    parser.read(path)
    return dict(parser["database"])
```

The production password is written in an INI file that is committed and copied into the image. The parser reads it from a path relative to the working directory, so the value also lands in any container that mounts the source tree for debugging.

## Fixed

```ini
# settings.ini
[database]
host = db
name = app
user = app
password_file = /run/secrets/db_password
```

```python
import configparser
import stat
from pathlib import Path

DEFAULT_PASSWORDS = {"", "changeme", "postgres", "password"}

def database_password(path: str) -> str:
    secret = Path(path)
    mode = secret.stat().st_mode

    if mode & (stat.S_IRGRP | stat.S_IROTH):
        raise ConfigError("database password file must be mode 0600")

    password = secret.read_text(encoding="utf-8").strip()
    if password in DEFAULT_PASSWORDS:
        raise ConfigError("refusing empty or default database password")
    return password


def load_settings(path: str = "/etc/app/settings.ini") -> dict[str, str]:
    parser = configparser.ConfigParser()
    if not parser.read(path):
        raise ConfigError(f"cannot read {path}")

    settings = dict(parser["database"])
    settings["password"] = database_password(settings.pop("password_file"))
    return settings
```

## Why it is fixed

The file holds a path, not the credential. The value is mounted at `/run/secrets/db_password` by the platform, so it never enters the repository history or an image layer, and the loader reads the settings from `/etc/app` instead of the working directory. The mode check rejects a secret that group or other can read, and the allowlist of rejected defaults stops a copied sample value from being used.

## Test idea

Run `grep -rn "Pr0d-Passw0rd" .` and expect no match outside test fixtures. Start the app without the secret mounted and expect `ConfigError: cannot read /run/secrets/db_password` in the log and a 500 with a generic body. Mount the secret with mode 0644 and expect `database password file must be mode 0600`. Mount it with mode 0600 and a strong value and expect the first request to return 200.
