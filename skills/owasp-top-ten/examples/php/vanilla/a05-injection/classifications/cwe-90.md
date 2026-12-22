# A05:2025 Injection: CWE-90 Improper Neutralization of Special Elements used in an LDAP Query

Reference: [CWE-90](../../../../../references/a05-injection/classifications/cwe-90.md)

## Vulnerable

```php
$name = $_GET['name'] ?? '';

$result = ldap_search($conn, 'ou=users,dc=example,dc=com', '(uid=' . $name . ')');
$entries = ldap_get_entries($conn, $result);

header('Content-Type: application/json');
echo json_encode(['entries' => $entries], JSON_THROW_ON_ERROR);
```

## Fixed

```php
const USER_BASE_DN = 'ou=users,dc=example,dc=com';

$name = $_GET['name'] ?? '';
if ($name === '' || strlen($name) > 64) {
    http_response_code(400);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'invalid uid'], JSON_THROW_ON_ERROR);
    exit;
}

$filter = '(uid=' . ldap_escape($name, '', LDAP_ESCAPE_FILTER) . ')';

$result = ldap_search($conn, USER_BASE_DN, $filter, ['mail'], 0, 10);
if ($result === false) {
    $logger->error('ldap search failed', ['error' => ldap_error($conn)]);
    http_response_code(500);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'internal error'], JSON_THROW_ON_ERROR);
    exit;
}

$entries = ldap_get_entries($conn, $result);

header('Content-Type: application/json');
echo json_encode(['entries' => $entries], JSON_THROW_ON_ERROR);
```

## Why it is fixed

`ldap_escape` with `LDAP_ESCAPE_FILTER` encodes `*`, `(`, `)`, `\`, and NUL, so the value cannot close the `uid=` assertion or add another clause. The base DN is a constant, so no request value can move the search outside the user subtree. The attribute list and the `10` result limit keep the response small, and empty or oversized input is rejected before the directory is contacted. The vulnerable version interpolates the raw value, so `*)(uid=*` becomes a wildcard search over the whole subtree.

## Test idea

Send `name = *)(uid=*)` and assert the `entries` count is zero and that the served filter shows `\2a`, `\28`, and `\29`. Send `name = ` (empty) and assert 400 with no LDAP call. Send `name = ada` and assert one entry returns with a `mail` attribute.
