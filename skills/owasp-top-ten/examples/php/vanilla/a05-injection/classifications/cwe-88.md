# A05:2025 Injection: CWE-88 Improper Neutralization of Argument Delimiters in a Command ('Argument Injection')

Reference: [CWE-88](../../../../../references/a05-injection/classifications/cwe-88.md)

## Vulnerable

```php
$name = (string) ($_GET['archive'] ?? '');

$process = proc_open(
    ['tar', '-xzf', $name],
    [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ],
    $pipes,
    '/srv/import',
);

if (! is_resource($process)) {
    throw new RuntimeException('import failed');
}

fclose($pipes[0]);
stream_get_contents($pipes[1]);
$errors = stream_get_contents($pipes[2]);
fclose($pipes[1]);
fclose($pipes[2]);

if (proc_close($process) !== 0) {
    $logger->error('import failed', ['error' => $errors]);
    http_response_code(500);
    exit;
}

http_response_code(204);
```

The argument array avoids the shell, but `tar` still decides whether each array item is an option, so a name that starts with `--` is read as an option and `--checkpoint-action=exec=sh` runs a command.

## Fixed

```php
$name = (string) ($_GET['archive'] ?? '');

if (preg_match('/\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z/', $name) !== 1) {
    http_response_code(400);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'invalid archive name'], JSON_THROW_ON_ERROR);
    exit;
}

$process = proc_open(
    ['tar', '-xzf', '--', $name],
    [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ],
    $pipes,
    '/srv/import',
);

if (! is_resource($process)) {
    throw new RuntimeException('import failed');
}

fclose($pipes[0]);
stream_get_contents($pipes[1]);
$errors = stream_get_contents($pipes[2]);
fclose($pipes[1]);
fclose($pipes[2]);

if (proc_close($process) !== 0) {
    $logger->error('import failed', ['error' => $errors]);
    http_response_code(500);
    exit;
}

http_response_code(204);
```

## Why it is fixed

The name must match `\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z`, so a value that opens with `-` or `--` returns 400 with `invalid archive name` before `proc_open` is called. The `--` item ends option parsing, so the filename cannot be reinterpreted as an option even if the pattern changes. The extraction directory is the `cwd` argument of `proc_open`, which leaves exactly one operand after the separator instead of a `-C` option.

## Test idea

Request `/import.php?archive=--checkpoint-action=exec=sh` and assert the fixed script returns 400 with `{"error":"invalid archive name"}` and `/srv/import` stays empty, while the vulnerable script runs `sh` and creates the checkpoint file. Request `archive=orders-2026.tar.gz` and assert 204.
