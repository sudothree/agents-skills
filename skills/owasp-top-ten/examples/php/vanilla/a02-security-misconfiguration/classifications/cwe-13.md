# A02:2025 Security Misconfiguration: CWE-13 ASP.NET Misconfiguration: Password in Configuration File

Reference: [CWE-13](../../../../../references/a02-security-misconfiguration/classifications/cwe-13.md)

## Vulnerable

```ini
; /var/www/html/config.ini
[database]
host = db
name = app
user = app
password = Pr0d-Passw0rd
```

```php
// index.php
$config = parse_ini_file(__DIR__ . '/config.ini', true, INI_SCANNER_TYPED);

$pdo = new PDO(
    sprintf('mysql:host=%s;dbname=%s', $config['database']['host'], $config['database']['name']),
    $config['database']['user'],
    $config['database']['password'],
);
```

The password is a plaintext value in an INI file that sits inside the document root. The web server serves the file as static content, so `GET /config.ini` returns the credential to any caller without touching the application.

## Fixed

```ini
; /etc/app/config.ini, deployed outside the document root
[database]
host = db
name = app
user = app
password_file = /run/secrets/db_password
```

```php
// bootstrap.php
$config = parse_ini_file('/etc/app/config.ini', true, INI_SCANNER_TYPED);

$secretPath = $config['database']['password_file'];
if ((fileperms($secretPath) & 0077) !== 0) {
    throw new RuntimeException('database password file must be mode 0600');
}

$password = trim((string) file_get_contents($secretPath));
if ($password === '' || in_array($password, ['changeme', 'postgres', 'password'], true)) {
    throw new RuntimeException('refusing empty or default database password');
}

$config['database']['password'] = $password;
```

## Why it is fixed

The configuration file holds a path and is deployed to `/etc/app`, outside the document root, so no URL maps to it and a request for `/config.ini` finds nothing. The credential is mounted at `/run/secrets/db_password` and read at bootstrap, so it never enters the repository or a release archive. The mode check refuses a secret that group or other can read, and the default value check stops a copied sample password from being used.

## Test idea

Request `GET /config.ini` and expect 404 with a body that contains no `[database]` section and no `Pr0d-Passw0rd`. Request `GET /../etc/app/config.ini` and expect 400 from the server. Start the app with the secret mounted as mode 0644 and expect 500 with a generic body and one log entry naming the file mode. Mount it with mode 0600 and expect the first page to return 200.
