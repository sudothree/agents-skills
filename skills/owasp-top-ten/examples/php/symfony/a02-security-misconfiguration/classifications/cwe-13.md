# A02:2025 Security Misconfiguration: CWE-13 ASP.NET Misconfiguration: Password in Configuration File

Reference: [CWE-13](../../../../../references/a02-security-misconfiguration/classifications/cwe-13.md)

## Vulnerable

```yaml
# config/packages/framework.yaml
framework:
  secret: 'Pr0d-App-Secret'
  session:
    handler_id: null
```

```php
// src/Controller/ReportController.php
#[Route('/reports/{id}', methods: ['GET'])]
public function download(string $id, Request $request, ParameterBagInterface $params): Response
{
    $expected = hash_hmac('sha256', $id, (string) $params->get('kernel.secret'));
    if (!hash_equals($expected, (string) $request->query->get('s'))) {
        throw $this->createAccessDeniedException();
    }

    return $this->file($this->getParameter('reports_dir') . '/' . $id . '.pdf');
}
```

The application secret is a literal in a configuration file that is committed with the project, and the download route derives its signature from that value. Anyone who can read the repository can compute a valid `s` for any report id and fetch files they were never given a link to.

## Fixed

```yaml
# config/packages/framework.yaml
framework:
  secret: '%env(APP_SECRET)%'
  session:
    handler_id: null
```

```dotenv
# .env.example, committed with an empty placeholder
APP_SECRET=
```

## Why it is fixed

The secret is no longer in the repository. `%env(APP_SECRET)%` resolves from the environment at container compile time, so each environment gets a distinct value supplied by the platform secret store, and a signature minted from the old repository value no longer verifies. When the variable is missing, Symfony fails to build the container with `Environment variable not found: APP_SECRET` instead of starting with a known value.

## Test idea

Compute `s = hash_hmac('sha256', 'q4-2025', 'Pr0d-App-Secret')` offline, request `/reports/q4-2025.pdf?s=<value>`, and expect 403 with an access denied body. Request the same path with the signature produced from the deployed `APP_SECRET` value and expect 200 with the PDF. Clear `APP_SECRET`, run `bin/console cache:clear --env=prod`, and expect the command to fail with `Environment variable not found: APP_SECRET`.
