# A05:2025 Injection: CWE-95 Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')

Reference: [CWE-95](../../../../../references/a05-injection/classifications/cwe-95.md)

## Vulnerable

```php
#[Route('/quote', methods: ['GET'])]
public function show(Request $request): JsonResponse
{
    $formula = (string) $request->query->get('formula', '');

    try {
        /** @var mixed $total */
        $total = eval('return ' . $formula . ';');
    } catch (Throwable $error) {
        return new JsonResponse(['error' => 'invalid formula'], 400);
    }

    return new JsonResponse(['total' => $total]);
}
```

The request value is concatenated into a statement and evaluated, so the caller writes the PHP that computes the price and can also call `system`, read environment values, or reach any service in the container.

## Fixed

```php
#[Route('/quote', methods: ['GET'])]
public function show(Request $request): JsonResponse
{
    $name = (string) $request->query->get('rule', '');
    $unitPrice = 2500;

    $rules = [
        'list' => static fn (float $quantity): float => $unitPrice * $quantity,
        'volume10' => static fn (float $quantity): float => $quantity >= 10
            ? $unitPrice * $quantity * 0.9
            : $unitPrice * $quantity,
    ];

    if (! array_key_exists($name, $rules)) {
        return new JsonResponse(['error' => 'invalid rule'], 400);
    }

    $quantity = filter_var($request->query->get('quantity', ''), FILTER_VALIDATE_FLOAT);
    if ($quantity === false || $quantity <= 0 || $quantity > 1000) {
        return new JsonResponse(['error' => 'invalid quantity'], 400);
    }

    return new JsonResponse(['total' => $rules[$name]($quantity)]);
}
```

## Why it is fixed

`eval` is removed from the controller, so no request text becomes PHP. The request selects a key in a fixed list of closures and the closure computes the total, which keeps `system`, the environment, and the container out of reach. An unknown key returns 400 with `invalid rule`, and the quantity is parsed as a float and bounded, so the discount branch runs only inside reviewed limits.

## Test idea

Request `/quote?formula=system('id')` and assert the vulnerable controller returns the uid of the PHP worker, while the fixed controller returns 400 with `{"error":"invalid rule"}` for `rule=system`. Request `/quote?rule=list&quantity=3` and assert `{"total":7500}`.
