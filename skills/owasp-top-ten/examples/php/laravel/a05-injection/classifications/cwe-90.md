# A05:2025 Injection: CWE-90 Improper Neutralization of Special Elements used in an LDAP Query

Reference: [CWE-90](../../../../../references/a05-injection/classifications/cwe-90.md)

## Vulnerable

```php
Route::get('/directory', function (Request $request) {
    $name = (string) $request->query('name', '');

    $conn = ldap_connect((string) config('ldap.host'));
    $result = ldap_search($conn, (string) config('ldap.base_dn'), '(uid=' . $name . ')');
    $entries = ldap_get_entries($conn, $result);

    return response()->json(['entries' => $entries]);
});
```

## Fixed

```php
Route::get('/directory', function (Request $request) {
    $name = (string) $request->query('name', '');
    if ($name === '' || strlen($name) > 64) {
        return response()->json(['error' => 'invalid uid'], 400);
    }

    $filter = '(uid=' . ldap_escape($name, '', LDAP_ESCAPE_FILTER) . ')';

    $conn = ldap_connect((string) config('ldap.host'));
    $result = ldap_search($conn, (string) config('ldap.base_dn'), $filter, ['mail'], 0, 10);
    if ($result === false) {
        Log::error('ldap search failed', ['error' => ldap_error($conn)]);
        return response()->json(['error' => 'internal error'], 500);
    }

    return response()->json(['entries' => ldap_get_entries($conn, $result)]);
});
```

## Why it is fixed

`ldap_escape` with `LDAP_ESCAPE_FILTER` encodes `*`, `(`, `)`, `\`, and NUL, so the value cannot close the `uid=` assertion or add another clause. The base DN comes from configuration rather than the request, so the search cannot be moved to another subtree. The attribute list and the `10` result limit bound the response, and empty or oversized input is rejected before the directory is contacted. The vulnerable version interpolates the raw value, so `*)(uid=*` becomes a wildcard search.

## Test idea

Send `name = *)(uid=*)` and assert `entries` is empty and the logged filter contains `\2a`, `\28`, and `\29`. Send `name = ` (empty) and assert 400 with no LDAP call. Send `name = ada` and assert one entry returns with a `mail` attribute.
