# A05:2025 Injection: CWE-83 Improper Neutralization of Script in Attributes in a Web Page

Reference: [CWE-83](../../../../../references/a05-injection/classifications/cwe-83.md)

## Vulnerable

```php
$link = (string) ($_GET['link'] ?? '');

header('Content-Type: text/html; charset=UTF-8');
echo '<a class="profile-link" href="' . htmlspecialchars($link, ENT_QUOTES, 'UTF-8') . '">'
    . 'Profile</a>';
```

The link is encoded for the quoted attribute, so it cannot add an event handler, but the URL scheme is not restricted, so `javascript:alert(document.cookie)` runs as script when the link is clicked.

## Fixed

```php
$link = (string) ($_GET['link'] ?? '');
$parts = parse_url($link);
$scheme = strtolower((string) ($parts['scheme'] ?? ''));
$host = (string) ($parts['host'] ?? '');

if (! in_array($scheme, ['http', 'https'], true) || $host === '') {
    http_response_code(400);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'invalid link'], JSON_THROW_ON_ERROR);
    exit;
}

header('Content-Type: text/html; charset=UTF-8');
echo '<a class="profile-link" href="'
    . htmlspecialchars((string) filter_var($link, FILTER_SANITIZE_URL), ENT_QUOTES, 'UTF-8')
    . '">Profile</a>';
```

## Why it is fixed

The handler now requires an `http` or `https` scheme and a host before it writes the anchor, so `javascript:` and `data:` links receive 400 with `invalid link` and never reach the page. `htmlspecialchars` with `ENT_QUOTES` still encodes the attribute for the quoted context, so a quote in the path cannot open a new attribute. Both controls are needed: escaping keeps the value inside `href`, and the scheme allowlist stops a URL that needs no breakout at all.

## Test idea

Request `/profile.php?link=javascript:alert(document.cookie)` and assert the fixed page returns 400 with `{"error":"invalid link"}` and no anchor. Request `/profile.php?link=https://example.com/ada` and assert 200 and `href="https://example.com/ada"` in the body.
