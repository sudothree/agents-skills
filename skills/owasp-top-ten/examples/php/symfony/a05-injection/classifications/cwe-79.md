# A05:2025 Injection: CWE-79 Improper Neutralization of Input During Web Page Generation

Reference: [CWE-79](../../../../../references/a05-injection/classifications/cwe-79.md)

## Vulnerable

```php
#[Route('/greet', methods: ['GET'])]
public function greet(Request $request): Response
{
    $name = (string) $request->query->get('name', '');

    return new Response('<p>Hello ' . $name . '</p>');
}
```

## Fixed

```php
#[Route('/greet', methods: ['GET'])]
public function greet(Request $request, Environment $twig, LoggerInterface $logger): Response
{
    $name = (string) $request->query->get('name', '');

    try {
        return new Response($twig->render('greet.html.twig', ['name' => $name]));
    } catch (Throwable $error) {
        $logger->error('greeting render failed', ['error' => $error]);
        return new Response('internal error', 500);
    }
}
```

```twig
<p>Hello {{ name }}</p>
```

## Why it is fixed

Twig autoescapes by default, so `{{ name }}` runs the value through the HTML escaper and tags, quotes, and ampersands become entities. The template source is a file, so the request value is data and never template syntax. Building the HTML with string concatenation in the controller bypasses every output encoder, so a closing tag and a `script` element in `name` become live markup. The `try` block logs render failures and returns a fixed message instead of an exception page.

## Test idea

Send `name = </p><script>alert(1)</script>` and assert the body contains `&lt;script&gt;` and no `<script>` element. Send `name = "><img src=x onerror=alert(1)>` and assert the quote appears as `&quot;` and no `onerror` attribute exists. Send `name = ada` and assert the body contains `<p>Hello ada</p>`.
