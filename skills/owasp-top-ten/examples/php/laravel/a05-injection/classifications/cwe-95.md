# A05:2025 Injection: CWE-95 Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')

Reference: [CWE-95](../../../../../references/a05-injection/classifications/cwe-95.md)

## Vulnerable

```php
final class QuoteController
{
    private const UNIT_PRICE = 2500;

    public function show(Request $request): JsonResponse
    {
        $formula = (string) $request->query('formula', '');

        try {
            /** @var mixed $total */
            $total = eval('return '.$formula.';');
        } catch (Throwable $error) {
            return response()->json(['error' => 'invalid formula'], 400);
        }

        return response()->json(['total' => $total]);
    }
}
```

The request value is concatenated into a statement and passed to `eval`, so the caller writes the PHP that computes the price and can also run `system` or touch the container bindings.

## Fixed

```php
final class QuoteController
{
    private const UNIT_PRICE = 2500;

    public function show(Request $request): JsonResponse
    {
        $name = (string) $request->query('rule', '');

        $rules = [
            'list' => fn (float $quantity): float => self::UNIT_PRICE * $quantity,
            'volume10' => fn (float $quantity): float => $quantity >= 10
                ? self::UNIT_PRICE * $quantity * 0.9
                : self::UNIT_PRICE * $quantity,
        ];

        if (! array_key_exists($name, $rules)) {
            return response()->json(['error' => 'invalid rule'], 400);
        }

        $quantity = filter_var($request->query('quantity', ''), FILTER_VALIDATE_FLOAT);
        if ($quantity === false || $quantity <= 0 || $quantity > 1000) {
            return response()->json(['error' => 'invalid quantity'], 400);
        }

        return response()->json(['total' => $rules[$name]($quantity)]);
    }
}
```

## Why it is fixed

The controller no longer evaluates text. The request selects a key in a fixed array of closures, so no request value is parsed as PHP and nothing in the service container becomes reachable through the input. An unknown key returns 400 with `invalid rule`, and the quantity passes through `FILTER_VALIDATE_FLOAT` plus a range check, which keeps the discount logic in reviewed code.

## Test idea

Request `/quote?formula=system('id')` and assert the vulnerable route returns the uid in the body, while the fixed route returns 400 with `{"error":"invalid rule"}` for `rule=system`. Request `/quote?rule=volume10&quantity=12` and assert `{"total":27000}`.
