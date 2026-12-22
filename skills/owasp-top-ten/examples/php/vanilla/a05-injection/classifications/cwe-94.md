# A05:2025 Injection: CWE-94 Improper Control of Generation of Code ('Code Injection')

Reference: [CWE-94](../../../../../references/a05-injection/classifications/cwe-94.md)

## Vulnerable

```php
$name = (string) ($_POST['name'] ?? '');

$source = "<?php\necho 'hook: " . $name . "';\n";
file_put_contents('/var/lib/app/hooks/current.php', $source);

ob_start();
include '/var/lib/app/hooks/current.php';
$output = (string) ob_get_clean();

header('Content-Type: text/plain; charset=UTF-8');
echo $output;
```

The request value is concatenated into PHP source, written to a file, and included, so a quote ends the string and the rest of the value runs as part of the generated script.

## Fixed

```php
// /var/lib/app/hooks/run.php is checked in and never generated.
// It reads the label from argv:
//
//   $name = $argv[1] ?? '';
//   echo 'hook: ' . $name . PHP_EOL;

$name = (string) ($_POST['name'] ?? '');

$process = proc_open(
    [PHP_BINARY, '/var/lib/app/hooks/run.php', $name],
    [
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ],
    $pipes,
);

if (! is_resource($process)) {
    throw new RuntimeException('hook failed');
}

$output = (string) stream_get_contents($pipes[1]);
$errors = (string) stream_get_contents($pipes[2]);
fclose($pipes[1]);
fclose($pipes[2]);

if (proc_close($process) !== 0) {
    $logger->error('hook failed', ['error' => $errors]);
    http_response_code(500);
    exit;
}

header('Content-Type: text/plain; charset=UTF-8');
echo $output;
```

## Why it is fixed

The runner is a checked-in script whose source never changes, so no request value can close a quote or append a statement to the file that the interpreter loads. The label is passed as `argv[1]` and printed as data, which keeps the value that used to become code. The write and include pair is gone, so the application no longer generates and loads executable files from request data.

## Test idea

Post `name='; system('id'); echo '` and assert the fixed response is `hook: '; system('id'); echo '` and no uid line appears, while the vulnerable script prints the uid of the PHP process. Post `name=ada` and assert the fixed response is `hook: ada`.
