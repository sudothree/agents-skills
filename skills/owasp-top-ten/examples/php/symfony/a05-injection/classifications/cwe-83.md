# A05:2025 Injection: CWE-83 Improper Neutralization of Script in Attributes in a Web Page

Reference: [CWE-83](../../../../../references/a05-injection/classifications/cwe-83.md)

## Vulnerable

```php
#[Route('/profile', methods: ['GET'])]
public function show(Request $request, Environment $twig): Response
{
    $link = (string) $request->query->get('link', '');

    return new Response($twig->render('profile.html.twig', [
        'link' => $link,
    ]));
}
```

```twig
<a class="profile-link" href="{{ link }}">Profile</a>
```

Twig escapes the value for the quoted attribute, so it cannot add an event handler, but the attribute is a URL and a `javascript:` or `data:` scheme executes when the link is clicked.

## Fixed

```php
#[Route('/profile', methods: ['GET'])]
public function show(Request $request, Environment $twig): Response
{
    $link = (string) $request->query->get('link', '');
    $parts = parse_url($link);
    $scheme = strtolower((string) ($parts['scheme'] ?? ''));
    $host = (string) ($parts['host'] ?? '');

    if (! in_array($scheme, ['http', 'https'], true) || $host === '') {
        return new JsonResponse(['error' => 'invalid link'], 400);
    }

    return new Response($twig->render('profile.html.twig', [
        'link' => $link,
    ]));
}
```

```twig
<a class="profile-link" href="{{ link }}">Profile</a>
```

## Why it is fixed

The controller parses the value and requires an `http` or `https` scheme with a host, so a `javascript:` or `data:` link returns 400 with `invalid link` and never reaches the template. Twig keeps escaping the attribute for the quoted context, which stops a quote in the path from adding a second attribute. The scheme check is the decisive control for this variant, because the payload executes without any attribute breakout.

## Test idea

Request `/profile?link=javascript:alert(document.cookie)` and assert the fixed controller returns 400 with `{"error":"invalid link"}` and no anchor in the body. Request `/profile?link=https://example.com/ada` and assert 200 and `href="https://example.com/ada"` in the response.
