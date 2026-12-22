# A05 Symfony Example: Injection

## Vulnerable

```php
#[Route('/search', methods: ['GET'])]
public function search(Request $request, Connection $db): Response
{
    $q = (string) $request->query->get('q', '');

    $rows = $db->fetchAllAssociative(
        "SELECT id, name FROM products WHERE name = '" . $q . "'"
    );
    Process::fromShellCommandline('report --filter ' . $q)->run();

    return new Response('<li>' . $q . '</li>');
}
```

## Fixed

```php
#[Route('/search', methods: ['GET'])]
public function search(
    Request $request,
    Connection $db,
    Environment $twig,
    LoggerInterface $logger,
): Response {
    $q = (string) $request->query->get('q', '');

    try {
        $rows = $db->fetchAllAssociative(
            'SELECT id, name FROM products WHERE name = ?',
            [$q],
        );
        (new Process(['report', '--filter', $q]))->mustRun();
    } catch (Throwable $error) {
        $logger->error('product search failed', ['error' => $error]);
        return new JsonResponse(['error' => 'internal error'], 500);
    }

    return new Response($twig->render('search.html.twig', [
        'q' => $q,
        'items' => $rows,
    ]));
}
```

```twig
<ul>
  {% for item in items %}
    <li>{{ item.name }}</li>
  {% endfor %}
</ul>
<p>{{ q }}</p>
```

## Why it is fixed

The query binds `q` as a parameter, so the database treats it as data even when it contains quotes or SQL comments. The subprocess receives `q` as one argument with no shell, so metacharacters have no interpreter. Twig autoescapes both the product name and `q` for the HTML context. Errors are logged with detail and returned as a generic message.

## Test idea

Send `q = ' OR 1=1 --` and assert no product rows come back and no database error is exposed. Send `q = "; touch /tmp/pwned"` and assert the command receives it as a literal argument. Send `q = <script>alert(1)</script>` and assert the rendered HTML contains an escaped entity. Send `q = {{7*7}}` and assert the response contains literal text, not `49`.
