# A05 Vanilla PHP Example: Injection

## Vulnerable

```php
$q = $_GET['q'] ?? '';

$rows = $pdo->query(
    "SELECT id, name FROM products WHERE name = '" . $q . "'"
)->fetchAll(PDO::FETCH_ASSOC);

shell_exec('report --filter ' . $q);

header('Content-Type: text/html');
echo '<li>' . $q . '</li>';
```

## Fixed

```php
$q = $_GET['q'] ?? '';

try {
    $stmt = $pdo->prepare('SELECT id, name FROM products WHERE name = ?');
    $stmt->execute([$q]);
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
} catch (PDOException $error) {
    $logger->error('product search failed', ['error' => $error]);
    http_response_code(500);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'internal error'], JSON_THROW_ON_ERROR);
    exit;
}

$process = proc_open(
    ['report', '--filter', $q],
    [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ],
    $pipes,
);
if (!is_resource($process)) {
    throw new RuntimeException('command failed');
}
fclose($pipes[0]);
stream_get_contents($pipes[1]);
stream_get_contents($pipes[2]);
fclose($pipes[1]);
fclose($pipes[2]);
if (proc_close($process) !== 0) {
    throw new RuntimeException('command failed');
}

header('Content-Type: text/html; charset=UTF-8');
echo '<li>' . htmlspecialchars($q, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</li>';
```

## Why it is fixed

The query binds `q` as a parameter, so the database treats it as data even when it contains quotes or SQL comments. The subprocess receives `q` as one argument with no shell, so metacharacters have no interpreter. `htmlspecialchars` escapes the value for the HTML context. Database errors are logged with detail and returned as a generic message.

## Test idea

Send `q = ' OR 1=1 --` and assert no product rows come back and no database error is exposed. Send `q = "; touch /tmp/pwned"` and assert the command receives it as a literal argument. Send `q = <script>alert(1)</script>` and assert the rendered HTML contains an escaped entity. Send `q = {{7*7}}` and assert the response contains literal text, not `49`.
