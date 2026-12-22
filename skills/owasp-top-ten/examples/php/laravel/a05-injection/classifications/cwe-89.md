# A05:2025 Injection: CWE-89 Improper Neutralization of Special Elements used in an SQL Command

Reference: [CWE-89](../../../../../references/a05-injection/classifications/cwe-89.md)

## Vulnerable

```php
Route::get('/orders', function (Request $request) {
    $status = (string) $request->query('status', 'open');

    $rows = DB::select(
        "SELECT id, total FROM orders WHERE status = '" . $status . "'"
    );

    return response()->json(['rows' => $rows]);
});
```

## Fixed

```php
Route::get('/orders', function (Request $request) {
    $status = (string) $request->query('status', 'open');

    try {
        $rows = DB::select(
            'SELECT id, total FROM orders WHERE status = ?',
            [$status],
        );
    } catch (Throwable $error) {
        Log::error('order lookup failed', ['error' => $error]);
        return response()->json(['error' => 'internal error'], 500);
    }

    return response()->json(['rows' => $rows]);
});
```

## Why it is fixed

`DB::select` with a `?` placeholder sends the statement and `$status` as separate values, so a quote or comment in the parameter stays data. The vulnerable version concatenates the value into the statement, so `open' OR '1'='1` makes the predicate true for every row. The placeholder list is the only place the value appears, so no part of the query text comes from the request. The catch block logs detail and returns a generic message, so SQLSTATE text stays out of the response.

## Test idea

Send `status = open' OR '1'='1` and assert an empty `rows` array and no SQL error in the body. Send `status = open'; DROP TABLE orders; --` and assert the table still exists and the response is 200 with zero rows. Send `status = open` and assert only open orders are returned.
