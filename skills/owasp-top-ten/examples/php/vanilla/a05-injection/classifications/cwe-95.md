# A05:2025 Injection: CWE-95 Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')

Reference: [CWE-95](../../../../../references/a05-injection/classifications/cwe-95.md)

## Vulnerable

```php
$formula = (string) ($_GET['formula'] ?? '');

try {
    /** @var mixed $total */
    $total = eval('return ' . $formula . ';');
} catch (Throwable $error) {
    http_response_code(400);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'invalid formula'], JSON_THROW_ON_ERROR);
    exit;
}

header('Content-Type: application/json');
echo json_encode(['total' => $total], JSON_THROW_ON_ERROR);
```

The request value is concatenated into a statement and passed to `eval`, so the caller writes the PHP that computes the price and can also call `system` or read any superglobal.

## Fixed

```php
const UNIT_PRICE = 2500;

$rules = [
    'list' => static fn (float $quantity): float => UNIT_PRICE * $quantity,
    'volume10' => static fn (float $quantity): float => $quantity >= 10
        ? UNIT_PRICE * $quantity * 0.9
        : UNIT_PRICE * $quantity,
];

$name = (string) ($_GET['rule'] ?? '');
if (! array_key_exists($name, $rules)) {
    http_response_code(400);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'invalid rule'], JSON_THROW_ON_ERROR);
    exit;
}

$quantity = filter_var($_GET['quantity'] ?? '', FILTER_VALIDATE_FLOAT);
if ($quantity === false || $quantity <= 0 || $quantity > 1000) {
    http_response_code(400);
    header('Content-Type: application/json');
    echo json_encode(['error' => 'invalid quantity'], JSON_THROW_ON_ERROR);
    exit;
}

header('Content-Type: application/json');
echo json_encode(['total' => $rules[$name]($quantity)], JSON_THROW_ON_ERROR);
```

## Why it is fixed

`eval` is removed. The request selects a key in a fixed array of closures and the closure computes the total, so no request text is read as PHP and `system`, `$_ENV`, and the rest of the runtime stay out of reach. An unknown key returns 400 with `invalid rule`, and the quantity is parsed with `FILTER_VALIDATE_FLOAT` and bounded before the discount branch, so the pricing logic stays in reviewed code.

## Test idea

Request `/quote.php?formula=system('id')` and assert the vulnerable script returns the uid in the response body, while the fixed script returns 400 with `{"error":"invalid rule"}` for `rule=system`. Request `/quote.php?rule=volume10&quantity=12` and assert `{"total":27000}`.
