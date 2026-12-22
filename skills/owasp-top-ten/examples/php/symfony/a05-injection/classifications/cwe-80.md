# A05:2025 Injection: CWE-80 Improper Neutralization of Script-Related HTML Tags in a Web Page (Basic XSS)

Reference: [CWE-80](../../../../../references/a05-injection/classifications/cwe-80.md)

## Vulnerable

```php
#[Route('/comments', methods: ['POST'])]
public function store(Request $request, Environment $twig): Response
{
    $body = (string) $request->request->get('body', '');
    $cleaned = (string) preg_replace('#<script[^>]*>.*?</script>#is', '', $body);

    return new Response($twig->render('comment.html.twig', [
        'body' => $cleaned,
    ]));
}
```

```twig
<article>{{ body|raw }}</article>
```

The controller removes `<script>` blocks by pattern and the Twig template prints the result through `|raw`, so tags outside the pattern, such as `<iframe>` or `<embed>`, are rendered as markup and execute in the page.

## Fixed

```php
#[Route('/comments', methods: ['POST'])]
public function store(Request $request, Environment $twig): Response
{
    $body = (string) $request->request->get('body', '');

    return new Response($twig->render('comment.html.twig', [
        'body' => $body,
    ]));
}
```

```twig
<article>{{ body }}</article>
```

## Why it is fixed

Twig autoescapes with HTML escaping for a `{{ }}` in the body context, so `<`, `>`, `&`, and quotes are emitted as entities and a tag in the comment never becomes an element. The `|raw` filter and the pattern filter are both gone, which removes the tag deny list that a different element could bypass. The stored comment stays raw so every later render applies the encoder for its own context.

## Test idea

Post `body=<iframe src="javascript:alert(document.cookie)"></iframe>` and assert the fixed response contains `&lt;iframe` and no `<iframe` element, while the vulnerable response returns the element and clicking it runs the script in the page origin.
