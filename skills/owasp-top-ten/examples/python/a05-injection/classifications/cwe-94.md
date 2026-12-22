# A05:2025 Injection: CWE-94 Improper Control of Generation of Code ('Code Injection')

Reference: [CWE-94](../../../../references/a05-injection/classifications/cwe-94.md)

## Vulnerable

```python
import subprocess
import sys
import tempfile
from pathlib import Path

from flask import Flask, request

app = Flask(__name__)

HOOK = '''
def run():
    return "hook: {name}"

print(run())
'''


@app.post("/hooks")
def run_hook():
    name = request.form.get("name", "")
    path = Path(tempfile.gettempdir()) / "hook.py"
    path.write_text(HOOK.format(name=name), encoding="utf-8")

    result = subprocess.run(
        [sys.executable, str(path)],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )

    return result.stdout, 200, {"Content-Type": "text/plain; charset=UTF-8"}
```

The request value is formatted into the source of the generated hook module, so a quote closes the string literal and the rest of the value is written to disk as Python code and executed.

## Fixed

```python
import subprocess
import sys
import tempfile
from pathlib import Path

from flask import Flask, request

app = Flask(__name__)

# Fixed source. The request value is not formatted into it.
HOOK = """
import sys

print("hook:", sys.argv[1])
"""

HOOK_PATH = Path(tempfile.gettempdir()) / "hook.py"


@app.post("/hooks")
def run_hook():
    name = request.form.get("name", "")
    if not HOOK_PATH.exists():
        HOOK_PATH.write_text(HOOK, encoding="utf-8")

    result = subprocess.run(
        [sys.executable, str(HOOK_PATH), name],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )

    return result.stdout, 200, {"Content-Type": "text/plain; charset=UTF-8"}
```

## Why it is fixed

The hook module is now a fixed string that is written once, so no request value can close a quote or add a statement to the file that the interpreter executes. The label is passed in `sys.argv[1]` and printed as data, which keeps the value that used to become code. `HOOK.format` is gone, so there is no formatting step that turns request data into module source.

## Test idea

Post `name=" + __import__("os").popen("id").read() + "` and assert the fixed response is the single line `hook: " + __import__("os").popen("id").read() + "`, while the vulnerable app prints the uid of the worker because the value was compiled and run. Post `name=ada` and assert the fixed response is `hook: ada`.
