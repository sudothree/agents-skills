# A05:2025 Injection: CWE-86 Improper Neutralization of Invalid Characters in Identifiers in Web Pages

Reference: [CWE-86](../../../../../references/a05-injection/classifications/cwe-86.md)

## Vulnerable

```php
$label = (string) ($_GET['label'] ?? '');
$escaped = htmlspecialchars($label, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

header('Content-Type: text/html; charset=UTF-8');
echo '<section id=' . $escaped . ' data-share=' . $escaped . '>'
    . '<h2>Shared note</h2></section>';
```

The label is escaped and then placed in an unquoted identifier attribute, so a space ends the `id` value and the remaining characters become new attributes on the element.

## Fixed

```php
function share_id(string $label): string
{
    $slug = trim((string) preg_replace('/[^a-z0-9]+/', '-', strtolower($label)), '-');

    return $slug === '' ? 'share-note' : 'share-' . $slug;
}

$id = share_id((string) ($_GET['label'] ?? ''));
$escaped = htmlspecialchars($id, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

header('Content-Type: text/html; charset=UTF-8');
echo '<section id="' . $escaped . '" data-share="' . $escaped . '">'
    . '<h2>Shared note</h2></section>';
```

## Why it is fixed

`share_id` reduces the label to `a-z`, `0-9`, and single dashes behind a fixed prefix, so the result is a valid identifier with no space or quote to end the attribute. The echo now quotes both attributes, which keeps the escaped value inside them even if the pattern changes. The same generated id goes into `data-share`, so any client lookup uses the identifier the server produced instead of the request value.

## Test idea

Request `/share.php?label=guest%20onmouseover%3Dalert(1)` and assert the fixed page contains `id="share-guest-onmouseover-alert-1"` and no `onmouseover` attribute, while the vulnerable page prints `id=guest onmouseover=alert(1)` and the handler fires on hover.
