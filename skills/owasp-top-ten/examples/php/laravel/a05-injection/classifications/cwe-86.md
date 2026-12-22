# A05:2025 Injection: CWE-86 Improper Neutralization of Invalid Characters in Identifiers in Web Pages

Reference: [CWE-86](../../../../../references/a05-injection/classifications/cwe-86.md)

## Vulnerable

```php
final class ShareController
{
    public function show(Request $request): View
    {
        return view('share', ['label' => (string) $request->query('label', '')]);
    }
}
```

```blade
<section id={{ $label }} data-share={{ $label }}><h2>Shared note</h2></section>
```

Blade escapes the label, but the attribute is unquoted, so a space in the value ends the identifier and the rest of the input is parsed as new attributes on the element.

## Fixed

```php
final class ShareController
{
    public function show(Request $request): View
    {
        $label = (string) $request->query('label', '');
        $slug = trim((string) preg_replace('/[^a-z0-9]+/', '-', strtolower($label)), '-');

        return view('share', [
            'shareId' => $slug === '' ? 'share-note' : 'share-'.$slug,
        ]);
    }
}
```

```blade
<section id="{{ $shareId }}" data-share="{{ $shareId }}"><h2>Shared note</h2></section>
```

## Why it is fixed

The controller builds the identifier behind a fixed `share-` prefix from a slug that allows only lowercase letters, digits, and dashes, so the value cannot contain the space that ended the unquoted attribute. The Blade template now quotes the attribute and prints the generated id, so escaping and quoting agree on the same value. Client script reads `shareId` rather than the raw query value, which keeps every lookup on the identifier the server wrote.

## Test idea

Request `/share?label=guest%20onmouseover%3Dalert(1)` and assert the fixed view returns `id="share-guest-onmouseover-alert-1"` and no `onmouseover` attribute, while the vulnerable view returns `id=guest onmouseover=alert(1)` and the handler fires on hover.
