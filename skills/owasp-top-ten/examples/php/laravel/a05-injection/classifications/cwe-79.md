# A05:2025 Injection: CWE-79 Improper Neutralization of Input During Web Page Generation

Reference: [CWE-79](../../../../../references/a05-injection/classifications/cwe-79.md)

## Vulnerable

```php
Route::get('/greet', function (Request $request) {
    return view('greet', ['name' => (string) $request->query('name', '')]);
});
```

```blade
<p>Hello {!! $name !!}</p>
```

## Fixed

```php
Route::get('/greet', function (Request $request) {
    return view('greet', ['name' => (string) $request->query('name', '')]);
});
```

```blade
<p>Hello {{ $name }}</p>
```

## Why it is fixed

`{{ }}` runs the value through `e()`, which calls `htmlspecialchars` with `ENT_QUOTES` and `ENT_SUBSTITUTE` in UTF-8, so tags and quotes become entities. `{!! !!}` writes the value into the document unescaped, so a closing tag and a `script` element in `name` become live markup. The template source stays static and the request value is data, so no Blade directive is compiled from the input. The route itself needs no change; the escaping contract lives in the template.

## Test idea

Send `name = </p><script>alert(1)</script>` and assert the body contains `&lt;script&gt;` and no `<script>` element. Send `name = "><img src=x onerror=alert(1)>` and assert the quote appears as `&quot;` and no `onerror` attribute exists. Send `name = ada` and assert the body contains `<p>Hello ada</p>`.
