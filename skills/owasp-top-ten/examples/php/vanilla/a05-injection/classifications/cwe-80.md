# A05:2025 Injection: CWE-80 Improper Neutralization of Script-Related HTML Tags in a Web Page (Basic XSS)

Reference: [CWE-80](../../../../../references/a05-injection/classifications/cwe-80.md)

## Vulnerable

```php
$body = (string) ($_POST['body'] ?? '');
$cleaned = preg_replace('#<script[^>]*>.*?</script>#is', '', $body);

header('Content-Type: text/html; charset=UTF-8');
echo '<article>' . $cleaned . '</article>';
```

The page deletes `<script>` blocks with a regular expression and then writes the rest of the comment into the document, so any tag the pattern does not name, such as `<iframe>` or `<object>`, is delivered as markup and runs script.

## Fixed

```php
$body = (string) ($_POST['body'] ?? '');

header('Content-Type: text/html; charset=UTF-8');
echo '<article>'
    . htmlspecialchars($body, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')
    . '</article>';
```

## Why it is fixed

`htmlspecialchars` with `ENT_QUOTES` and `ENT_SUBSTITUTE` turns `<`, `>`, `&`, and both quote characters into entities for the HTML body context, so the comment cannot introduce an element at all. The pattern that only removed named tags is gone, so there is no tag outside the list to exploit. Encoding happens at the echo, which keeps the stored value unchanged for other readers.

## Test idea

Post `body=<object data="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="></object>` and assert the fixed script returns `&lt;object` and no `<object` element, while the vulnerable script returns the live element that renders the embedded document.
