# A10 Symfony Example: Mishandling of Exceptional Conditions

## Vulnerable

```php
#[Route('/invoices/{invoiceId}/pay', methods: ['POST'])]
public function payInvoice(int $invoiceId, Request $request, Connection $db): Response
{
    $amount = (int) $request->query->get('amount', 0);

    $mode = (string) $request->query->get('mode', '');
    $allowed = match ($mode) {
        'standard' => true,
        default => true, // unknown mode fails open
    };
    if (!$allowed) {
        return new JsonResponse(['error' => 'forbidden'], 403);
    }

    $db->beginTransaction();
    try {
        $updated = $db->executeStatement(
            'UPDATE invoices SET paid = true, amount = ? WHERE id = ?',
            [$amount, $invoiceId],
        );
        if ($updated !== 1) {
            throw new RuntimeException('invoice missing');
        }
        $db->commit();
    } catch (Throwable $error) {
        return new JsonResponse(['error' => $error->getMessage()], 500);
    }

    return new Response('', 204);
}
```

## Fixed

```php
final class InvoiceNotFoundException extends RuntimeException
{
}
```

```php
#[Route('/invoices/{invoiceId}/pay', methods: ['POST'])]
public function payInvoice(
    int $invoiceId,
    Request $request,
    Connection $db,
    LoggerInterface $logger,
): Response {
    $requestId = (string) $request->attributes->get('request_id', bin2hex(random_bytes(8)));
    $writeError = function (string $message, int $status, Throwable $error) use ($requestId, $logger): JsonResponse {
        $logger->error('request failed', [
            'request_id' => $requestId,
            'status' => $status,
            'error' => $error,
        ]);
        return new JsonResponse([
            'error' => $message . ' (' . $requestId . ')',
        ], $status);
    };

    $amount = filter_var($request->query->get('amount'), FILTER_VALIDATE_INT, [
        'options' => ['min_range' => 1],
    ]);
    if ($amount === false) {
        return $writeError('invalid request', 400, new InvalidArgumentException('missing or invalid amount'));
    }

    $mode = (string) $request->query->get('mode', '');
    if (!in_array($mode, ['standard', 'installment'], true)) {
        return $writeError('invalid request', 400, new InvalidArgumentException('unknown mode'));
    }

    $db->beginTransaction();
    try {
        $updated = $db->executeStatement(
            'UPDATE invoices SET paid = true, amount = ? WHERE id = ?',
            [$amount, $invoiceId],
        );
        if ($updated !== 1) {
            throw new InvoiceNotFoundException('invoice missing');
        }
        $db->commit();
    } catch (Throwable $error) {
        try {
            if ($db->isTransactionActive()) {
                $db->rollBack();
            }
        } catch (Throwable $rollbackError) {
            $logger->error('rollback failed', [
                'request_id' => $requestId,
                'error' => $rollbackError,
            ]);
        }
        if ($error instanceof InvoiceNotFoundException) {
            return $writeError('not found', 404, $error);
        }
        return $writeError('internal error', 500, $error);
    }

    return new Response('', 204);
}
```

## Why it is fixed

Every parse and write failure is checked, and a missing amount or unknown mode rejects instead of taking a permissive default. The rollback runs on every failure path and its error is logged, while the row-count check prevents a silent partial update. The centralized error closure maps known exceptions to safe statuses and messages, logs the detail server-side, and adds a correlation ID. The client never sees the raw error or a partial state.

## Test idea

Call with no `amount`, with `amount=abc`, with `mode=unknown`, and with a valid amount. Expect 400 for the first three with a correlation ID and a logged error, and no database change. Force a failure after the update and assert the invoice stays unpaid and the rollback error path is covered.
