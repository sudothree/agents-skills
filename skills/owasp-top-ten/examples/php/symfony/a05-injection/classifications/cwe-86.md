# A05:2025 Injection: CWE-86 Improper Neutralization of Invalid Characters in Identifiers in Web Pages

Reference: [CWE-86](../../../../../references/a05-injection/classifications/cwe-86.md)

## Vulnerable

```php
#[Route('/share', methods: ['GET'])]
public function show(Request $request, Environment $twig): Response
{
    return new Response($twig->render('share.html.twig', [
        'label' => (string) $request->query->get('label', ''),
    ]));
}
```

```twig
<section id={{ label }} data-share={{ label }}><h2>Shared note</h2></section>
```

Twig escapes the label, but the attribute is not quoted, so a space ends the identifier and the characters after it are parsed as additional attributes on the element.

## Fixed

```php
#[Route('/share', methods: ['GET'])]
public function show(Request $request, Environment $twig): Response
{
    $label = (string) $request->query->get('label', '');
    $slug = trim((string) preg_replace('/[^a-z0-9]+/', '-', strtolower($label)), '-');

    return new Response($twig->render('share.html.twig', [
        'shareId' => $slug === '' ? 'share-note' : 'share-'.$slug,
    ]));
}
```

```twig
<section id="{{ shareId }}" data-share="{{ shareId }}"><h2>Shared note</h2></section>
```

## Why it is fixed

The controller generates the identifier from a fixed prefix and a slug that keeps only lowercase letters, digits, and dashes, so the value contains no space, quote, or `>` that could end the attribute. The Twig template quotes `id` and `data-share` around the same generated value, which keeps escaping and quoting consistent. Any client code that looks the element up by id reads the server value, so the request cannot supply an identifier that changes how the markup parses.

## Test idea

Request `/share?label=guest%20onfocus%3Dalert(1)%20autofocus` and assert the fixed response contains `id="share-guest-onfocus-alert-1-autofocus"` and no `onfocus` attribute, while the vulnerable response prints `id=guest onfocus=alert(1) autofocus` and runs the handler on load.
