# A05:2025 Injection: CWE-79 Improper Neutralization of Input During Web Page Generation

Reference: [CWE-79](../../../../../references/a05-injection/classifications/cwe-79.md)

## Vulnerable

```php
$name = $_GET['name'] ?? '';

header('Content-Type: text/html; charset=UTF-8');
echo '<p>Hello ' . $name . '</p>';
```

## Fixed

```php
$name = $_GET['name'] ?? '';

header('Content-Type: text/html; charset=UTF-8');
echo '<p>Hello '
    . htmlspecialchars($name, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')
    . '</p>';
```

## Why it is fixed

`htmlspecialchars` with `ENT_QUOTES` converts `<`, `>`, `&`, `"`, and `'` to entities, so the browser parses the value as text and not as markup. `ENT_SUBSTITUTE` replaces invalid byte sequences with a replacement character instead of returning an empty string, which keeps the output well formed. The explicit `UTF-8` charset matches the response header and the escaping table. The vulnerable line concatenates the request value into the document, so a closing tag and a `script` element become live markup.

## Test idea

Send `name = </p><script>alert(1)</script>` and assert the body contains `&lt;script&gt;` and no `<script>` element. Send `name = "><img src=x onerror=alert(1)>` and assert the quote appears as `&quot;` and no `onerror` attribute exists. Send `name = ada` and assert the body contains `<p>Hello ada</p>`.
