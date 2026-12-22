# A08 Python Example: Software or Data Integrity Failures

## Vulnerable

```python
@app.post("/webhooks/payments")
def payment_webhook():
    event = pickle.loads(request.get_data())
    process_event(event)
    return "", 200
```

Any caller can post an arbitrary event, a crafted pickle payload runs code, and an old captured request can be replayed.

## Fixed

```python
from pydantic import BaseModel, ConfigDict, ValidationError

class WebhookEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    user_id: str
    amount_cents: int

@app.post("/webhooks/payments")
def payment_webhook():
    if request.content_length is None or request.content_length > 64 * 1024:
        return jsonify(error="bad request"), 400
    body = request.get_data(cache=False)

    timestamp_header = request.headers.get("X-Timestamp", "")
    signature_hex = request.headers.get("X-Signature", "")
    try:
        timestamp = int(timestamp_header)
        signature = bytes.fromhex(signature_hex)
    except ValueError:
        return jsonify(error="unauthorized"), 401
    if abs(time.time() - timestamp) > 5 * 60:
        return jsonify(error="stale request"), 401

    expected = hmac.new(
        webhook_secret,
        timestamp_header.encode() + b"." + body,
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(expected, signature):
        app.logger.warning("webhook signature rejected")
        return jsonify(error="unauthorized"), 401

    try:
        event = WebhookEvent.model_validate_json(body)
    except ValidationError:
        return jsonify(error="bad request"), 400

    try:
        process_event(event)
    except ProcessError:
        app.logger.exception("event failed", extra={"event_id": event.id})
        return jsonify(error="internal error"), 500
    return "", 202
```

## Why it is fixed

The signature is checked over the exact body bytes before any parsing, so re-serialization cannot change the signed content. The comparison uses `hmac.compare_digest`, and the timestamp bounds replay to a five-minute window. The body is size-limited, and `MAX_CONTENT_LENGTH` enforces the same cap at the server. Untrusted bytes are validated into a narrow model that rejects extra fields, and `pickle` is gone, so no attacker-controlled object is ever deserialized. Failures are logged without leaking the signature or secret.

## Test idea

Send a valid signed JSON body and expect 202. Change one byte of the body and expect 401. Send a valid body signed with an old timestamp and expect 401. Send a body larger than the limit and expect 400 or 413. Send a crafted `pickle` payload and expect 400 or 401 without deserialization.
