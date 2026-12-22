# A05:2025 Injection: CWE-89 Improper Neutralization of Special Elements used in an SQL Command

Reference: [CWE-89](../../../../../references/a05-injection/classifications/cwe-89.md)

## Vulnerable

```php
$status = $_GET['status'] ?? 'open';

$stmt = $pdo->query(
    "SELECT id, total FROM orders WHERE status = '" . $status . "'"
);
$rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

header('Content-Type: application/json');
echo json_encode(['rows' => $rows], JSON_THROW_ON_ERROR);
```

## Fixed

```php
$status = $_GET['status'] ?? 'open';

try {
    $stmt = $pdo->prepare('SELECT id, total FROM orders WHERE status = ?');
    $stmt->execute([$status]);
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
} catch (PDOException $error) {
    $logger->error('order lookup failed', ['error' => $error]);
    http_response_code(500);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'internal error'], JSON_THROW_ON_ERROR);
    exit;
}

header('Content-Type: application/json');
echo json_encode(['rows' => $rows], JSON_THROW_ON_ERROR);
```

## Why it is fixed

`PDO::prepare` sends the statement text first and `execute` sends `$status` separately, so the value is always parsed as a string literal even when it contains a quote or a comment. The vulnerable version concatenates the value, so `open' OR '1'='1` makes the predicate true for every row. Emulation mode is irrelevant here because the value never becomes part of the SQL text. The `PDOException` handler logs detail and returns a generic message, so query text and driver errors stay out of the response.

## Test idea

Send `status = open' OR '1'='1` and assert zero rows come back and the response contains no SQL error text. Send `status = open'; DROP TABLE orders; --` and assert the table still exists and the response is 200 with zero rows. Send `status = open` and assert only open orders are returned.
