# A05:2025 Injection: CWE-77 Improper Neutralization of Special Elements used in a Command ('Command Injection')

Reference: [CWE-77](../../../../references/a05-injection/classifications/cwe-77.md)

## Vulnerable

```python
import re

import structlog
from flask import Flask, request

app = Flask(__name__)
log = structlog.get_logger()

INDEX = re.compile(r"\A[a-z0-9][a-z0-9-]{0,63}\Z")


@app.post("/index/rescan")
def rescan():
    index = request.args.get("index", "")

    if not INDEX.match(index):
        return {"error": "invalid index"}, 400

    try:
        appliance.execute(["rescan", "index", index])
    except ApplianceError:
        log.exception("appliance rescan failed")
        return {"error": "internal error"}, 500

    return "", 202
```

The index name is appended to a command line that the appliance console splits on `;` and `|`, so a separator in the value queues a second command on the device even though the application never starts a shell.

## Fixed

```python
import re

import structlog
from flask import Flask, request

app = Flask(__name__)
log = structlog.get_logger()

INDEX = re.compile(r"\A[a-z0-9][a-z0-9-]{0,63}\Z")


@app.post("/index/rescan")
def rescan():
    index = request.args.get("index", "")

    if not INDEX.match(index):
        return {"error": "invalid index"}, 400

    try:
        # execute() takes the verb and each operand as separate items, so the
        # value is data on the wire and never command syntax.
        appliance.execute(["rescan", "index", index])
    except ApplianceError:
        log.exception("appliance rescan failed")
        return {"error": "internal error"}, 500

    return "", 202
```

## Why it is fixed

The console call passes a list instead of a string, so the SDK frames the verb and the index as separate operands and a `;`, `|`, or `&&` inside the value has nothing to separate. The verb stays fixed in the handler, which means the request cannot pick a different console command. The `INDEX` full match runs before the call, so anything outside the index alphabet returns 400 with `invalid index` and no console traffic.

## Test idea

Send `POST /index/rescan?index=docs%3B%20purge` and assert the fixed app returns 400 with body `{"error":"invalid index"}` and the appliance log has no new entry. Send `index=docs-2026` and assert 202 and one `rescan index docs-2026` entry in the appliance log.
