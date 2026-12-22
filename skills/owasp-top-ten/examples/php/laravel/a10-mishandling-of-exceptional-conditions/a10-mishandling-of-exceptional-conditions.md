# A10 Laravel Example: Mishandling of Exceptional Conditions

## Vulnerable

```php
Route::post('/invoices/{invoiceId}/pay', function (Request $request) {
    $amount = (int) $request->query('amount', 0);

    $mode = (string) $request->query('mode', '');
    $allowed = match ($mode) {
        'standard' => true,
        default => true, // unknown mode fails open
    };
    if (!$allowed) {
        return response()->json(['error' => 'forbidden'], 403);
    }

    DB::beginTransaction();
    $updated = DB::table('invoices')
        ->where('id', $request->route('invoiceId'))
        ->update(['paid' => true, 'amount' => $amount]);
    if ($updated !== 1) {
        return response()->json(['error' => 'invoice missing'], 500);
    }
    DB::commit();

    return response('', 204);
});
```

## Fixed

```php
final class InvoiceNotFoundException extends RuntimeException
{
}
```

```php
Route::post('/invoices/{invoiceId}/pay', function (Request $request) {
    $requestId = (string) $request->attributes->get(
        'request_id',
        bin2hex(random_bytes(8)),
    );
    $writeError = function (string $statusMessage, int $status, Throwable $error) use ($requestId): JsonResponse {
        Log::error('request failed', [
            'request_id' => $requestId,
            'status' => $status,
            'error' => $error,
        ]);
        return response()->json([
            'error' => $statusMessage . ' (' . $requestId . ')',
        ], $status);
    };

    $amount = filter_var($request->query('amount'), FILTER_VALIDATE_INT, [
        'options' => ['min_range' => 1],
    ]);
    if ($amount === false) {
        return $writeError('invalid request', 400, new InvalidArgumentException('missing or invalid amount'));
    }

    $mode = (string) $request->query('mode', '');
    if (!in_array($mode, ['standard', 'installment'], true)) {
        return $writeError('invalid request', 400, new InvalidArgumentException('unknown mode'));
    }

    $invoiceId = filter_var($request->route('invoiceId'), FILTER_VALIDATE_INT, [
        'options' => ['min_range' => 1],
    ]);
    if ($invoiceId === false) {
        return $writeError('invalid request', 400, new InvalidArgumentException('invalid invoice id'));
    }

    DB::beginTransaction();
    try {
        $updated = DB::table('invoices')
            ->where('id', $invoiceId)
            ->update(['paid' => true, 'amount' => $amount]);
        if ($updated !== 1) {
            throw new InvoiceNotFoundException('invoice missing');
        }
        DB::commit();
    } catch (Throwable $error) {
        try {
            DB::rollBack();
        } catch (Throwable $rollbackError) {
            Log::error('rollback failed', [
                'request_id' => $requestId,
                'error' => $rollbackError,
            ]);
        }
        if ($error instanceof InvoiceNotFoundException) {
            return $writeError('not found', 404, $error);
        }
        return $writeError('internal error', 500, $error);
    }

    return response('', 204);
});
```

## Why it is fixed

Every parse and write failure is checked, and a missing amount or unknown mode rejects instead of taking a permissive default. The rollback runs on every failure path and its error is logged, while the row-count check prevents a silent partial update. The centralized error closure maps known exceptions to safe statuses and messages, logs the detail server-side, and adds a correlation ID. The client never sees the raw error or a partial state.

## Test idea

Call with no `amount`, with `amount=abc`, with `mode=unknown`, and with a valid amount. Expect 400 for the first three with a correlation ID and a logged error, and no database change. Force a failure after the update and assert the invoice stays unpaid and the rollback error path is covered.
