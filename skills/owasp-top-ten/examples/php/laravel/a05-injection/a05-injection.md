# A05 Laravel Example: Injection

## Vulnerable

```php
Route::get('/search', function (Request $request) {
    $q = (string) $request->query('q', '');

    $rows = DB::select("SELECT id, name FROM products WHERE name = '" . $q . "'");
    Process::run('report --filter ' . $q);

    return response('<li>' . $q . '</li>');
});
```

## Fixed

```php
Route::get('/search', function (Request $request) {
    $q = (string) $request->query('q', '');

    try {
        $rows = DB::select('SELECT id, name FROM products WHERE name = ?', [$q]);
        $result = Process::run(['report', '--filter', $q]);
        if ($result->failed()) {
            throw new RuntimeException('command failed');
        }
    } catch (Throwable $error) {
        Log::error('product search failed', ['error' => $error]);
        return response()->json(['error' => 'internal error'], 500);
    }

    return response()->view('search', ['items' => $rows]);
});
```

```blade
<ul>
  @foreach ($items as $item)
    <li>{{ $item->name }}</li>
  @endforeach
</ul>
```

## Why it is fixed

The query binds `q` as a parameter, so the database treats it as data even when it contains quotes or SQL comments. The subprocess receives `q` as one argument with no shell, so metacharacters have no interpreter. The Blade template source is static and `{{ }}` escapes the product name for the HTML context. Errors are logged with detail and returned as a generic message.

## Test idea

Send `q = ' OR 1=1 --` and assert no product rows come back and no database error is exposed. Send `q = "; touch /tmp/pwned"` and assert the command receives it as a literal argument. Send `q = <script>alert(1)</script>` and assert the rendered HTML contains an escaped entity. Send `q = {{7*7}}` and assert the response contains literal text, not `49`.
