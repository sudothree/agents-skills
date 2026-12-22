# A05:2025 Injection: CWE-83 Improper Neutralization of Script in Attributes in a Web Page

Reference: [CWE-83](../../../../../references/a05-injection/classifications/cwe-83.md)

## Vulnerable

```php
final class ProfileController
{
    public function show(Request $request): View
    {
        $link = (string) $request->query('link', '');

        return view('profile', ['link' => $link]);
    }
}
```

```blade
<a class="profile-link" href="{{ $link }}">Profile</a>
```

Blade escapes the value for the quoted attribute, so it cannot add a second attribute, but `href` is a URL context and a `javascript:` value runs when the link is followed.

## Fixed

```php
final class ProfileController
{
    public function show(Request $request): View
    {
        $link = (string) $request->query('link', '');
        $parts = parse_url($link);
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));

        abort_unless(
            in_array($scheme, ['http', 'https'], true) && ($parts['host'] ?? '') !== '',
            400,
            'invalid link',
        );

        return view('profile', ['link' => $link]);
    }
}
```

```blade
<a class="profile-link" href="{{ $link }}">Profile</a>
```

## Why it is fixed

The controller checks the parsed scheme and host before the view renders, so `javascript:`, `data:`, and `vbscript:` links stop at `abort_unless` with a 400 and the `invalid link` message. Blade `{{ }}` still escapes the attribute for the quoted context, which keeps a quote in the path inside `href`. Escaping alone cannot fix this case because the payload needs no quote: the scheme is what makes the link execute.

## Test idea

Request `/profile?link=javascript:alert(document.cookie)` and assert the fixed route returns 400 with `invalid link` and no anchor. Request `/profile?link=https://example.com/ada` and assert 200 and `href="https://example.com/ada"` in the response.
