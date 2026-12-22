# A05:2025 Injection: CWE-94 Improper Control of Generation of Code ('Code Injection')

Reference: [CWE-94](../../../../../references/a05-injection/classifications/cwe-94.md)

## Vulnerable

```php
#[Route('/hooks/run', methods: ['POST'])]
public function run(Request $request, FilesystemInterface $filesystem): Response
{
    $name = (string) $request->request->get('name', '');
    $path = $this->getParameter('kernel.project_dir').'/var/hooks/current.php';

    $filesystem->dumpFile($path, "<?php\necho 'hook: ".$name."';\n");

    $process = new Process([PHP_BINARY, $path]);
    $process->mustRun();

    return new Response($process->getOutput(), 200, [
        'Content-Type' => 'text/plain; charset=UTF-8',
    ]);
}
```

The request value is concatenated into PHP source, dumped into the project directory, and executed as a program, so a quote ends the string literal and the remaining value becomes code in the generated file.

## Fixed

```php
#[Route('/hooks/run', methods: ['POST'])]
public function run(Request $request, LoggerInterface $logger): Response
{
    $name = (string) $request->request->get('name', '');

    // hooks/run.php is tracked in the repository and never rewritten. It
    // prints 'hook: ' . ($argv[1] ?? '').
    $process = new Process([PHP_BINARY, $this->getParameter('kernel.project_dir').'/hooks/run.php', $name]);
    $process->setTimeout(10);
    $process->run();

    if (! $process->isSuccessful()) {
        $logger->error('hook failed', ['error' => $process->getErrorOutput()]);

        return new JsonResponse(['error' => 'internal error'], 500);
    }

    return new Response($process->getOutput(), 200, [
        'Content-Type' => 'text/plain; charset=UTF-8',
    ]);
}
```

## Why it is fixed

The executed script is a tracked file with fixed source, so request data never becomes part of a program that PHP loads. The label is passed as `argv[1]` and printed as data, which leaves a quote, a semicolon, or a `<?php` sequence inert. `dumpFile` is gone from the request path, so the application no longer writes generated code into the project directory.

## Test idea

Post `name='; system('id'); echo '` and assert the fixed controller returns `hook: '; system('id'); echo '` with no uid output, while the vulnerable controller prints the uid of the PHP worker. Post `name=ada` and assert the fixed response body is `hook: ada`.
