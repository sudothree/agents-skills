# A10 Vanilla PHP Example: Mishandling of Exceptional Conditions

## Vulnerable

```php
$amount = (int) ($_GET['amount'] ?? 0);

$mode = $_GET['mode'] ?? '';
$allowed = match ($mode) {
    'standard' => true,
    default => true, // unknown mode fails open
};
if (!$allowed) {
    http_response_code(403);
    echo json_encode(['error' => 'forbidden'], JSON_THROW_ON_ERROR);
    exit;
}

$pdo->beginTransaction();
$stmt = $pdo->prepare('UPDATE invoices SET paid = true, amount = ? WHERE id = ?');
try {
    $stmt->execute([$amount, (int) ($_GET['id'] ?? 0)]);
    if ($stmt->rowCount() !== 1) {
        throw new RuntimeException('invoice update failed');
    }
    $pdo->commit();
} catch (Throwable $error) {
    echo json_encode(['error' => $error->getMessage()], JSON_THROW_ON_ERROR);
    exit;
}

http_response_code(204);
```

## Fixed

```php
final class BadInputException extends RuntimeException
{
}

final class NotFoundException extends RuntimeException
{
}

$requestId = $_SERVER['HTTP_X_REQUEST_ID'] ?? bin2hex(random_bytes(8));
$writeError = function (Throwable $error) use ($requestId, $logger): void {
    if ($error instanceof BadInputException) {
        $status = 400;
        $message = 'invalid request';
    } elseif ($error instanceof NotFoundException) {
        $status = 404;
        $message = 'not found';
    } else {
        $status = 500;
        $message = 'internal error';
    }

    $logger->error('request failed', [
        'request_id' => $requestId,
        'status' => $status,
        'error' => $error,
    ]);
    http_response_code($status);
    header('Content-Type: application/json');
    echo json_encode([
        'error' => $message . ' (' . $requestId . ')',
    ], JSON_THROW_ON_ERROR);
};

$amount = filter_var($_GET['amount'] ?? null, FILTER_VALIDATE_INT, [
    'options' => ['min_range' => 1],
]);
if ($amount === false) {
    $writeError(new BadInputException('missing or invalid amount'));
    exit;
}

$mode = $_GET['mode'] ?? '';
if (!in_array($mode, ['standard', 'installment'], true)) {
    $writeError(new BadInputException('unknown mode'));
    exit;
}

$invoiceId = filter_var($_GET['id'] ?? null, FILTER_VALIDATE_INT, [
    'options' => ['min_range' => 1],
]);
if ($invoiceId === false) {
    $writeError(new BadInputException('invalid invoice id'));
    exit;
}

try {
    $pdo->beginTransaction();
    $stmt = $pdo->prepare('UPDATE invoices SET paid = true, amount = ? WHERE id = ?');
    $stmt->execute([$amount, $invoiceId]);
    if ($stmt->rowCount() !== 1) {
        throw new NotFoundException('invoice missing');
    }
    $pdo->commit();
} catch (Throwable $error) {
    try {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
    } catch (Throwable $rollbackError) {
        $logger->error('rollback failed', [
            'request_id' => $requestId,
            'error' => $rollbackError,
        ]);
    }
    $writeError($error);
    exit;
}

http_response_code(204);
```

## Why it is fixed

Every parse and write failure is checked, and a missing amount or unknown mode rejects instead of taking a permissive default. The rollback runs on every failure path and its error is logged, while the row-count check prevents a silent partial update. The centralized error closure maps known exceptions to safe statuses and messages, logs the detail server-side, and adds a correlation ID. The client never sees the raw error or a partial state.

## Test idea

Call with no `amount`, with `amount=abc`, with `mode=unknown`, and with a valid amount. Expect 400 for the first three with a correlation ID and a logged error, and no database change. Force a failure after the update and assert the invoice stays unpaid and the rollback error path is covered.
