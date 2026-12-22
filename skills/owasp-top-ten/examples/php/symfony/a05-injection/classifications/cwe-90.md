# A05:2025 Injection: CWE-90 Improper Neutralization of Special Elements used in an LDAP Query

Reference: [CWE-90](../../../../../references/a05-injection/classifications/cwe-90.md)

## Vulnerable

```php
#[Route('/directory', methods: ['GET'])]
public function directory(Request $request): JsonResponse
{
    $name = (string) $request->query->get('name', '');

    $conn = ldap_connect($this->ldapHost);
    $result = ldap_search($conn, $this->baseDn, '(uid=' . $name . ')');

    return new JsonResponse(['entries' => ldap_get_entries($conn, $result)]);
}
```

## Fixed

```php
#[Route('/directory', methods: ['GET'])]
public function directory(Request $request, LoggerInterface $logger): JsonResponse
{
    $name = (string) $request->query->get('name', '');
    if ($name === '' || strlen($name) > 64) {
        return new JsonResponse(['error' => 'invalid uid'], 400);
    }

    $filter = '(uid=' . ldap_escape($name, '', LDAP_ESCAPE_FILTER) . ')';

    $conn = ldap_connect($this->ldapHost);
    $result = ldap_search($conn, $this->baseDn, $filter, ['mail'], 0, 10);
    if ($result === false) {
        $logger->error('ldap search failed', ['error' => ldap_error($conn)]);
        return new JsonResponse(['error' => 'internal error'], 500);
    }

    return new JsonResponse(['entries' => ldap_get_entries($conn, $result)]);
}
```

## Why it is fixed

`ldap_escape` with `LDAP_ESCAPE_FILTER` encodes `*`, `(`, `)`, `\`, and NUL, so the value cannot close the `uid=` assertion or add another one. The base DN is service configuration, so the search cannot be redirected to another subtree. The attribute list and the `10` result limit bound the response, and empty or oversized input is rejected before the directory is contacted. The vulnerable version interpolates the raw value, so `*)(uid=*` matches every entry in the subtree.

## Test idea

Send `name = *)(uid=*)` and assert `entries` is empty and the logged filter contains `\2a`, `\28`, and `\29`. Send `name = ` (empty) and assert 400 with no LDAP call. Send `name = ada` and assert one entry returns with a `mail` attribute.
