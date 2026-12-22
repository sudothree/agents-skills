# A05:2025 Injection: CWE-88 Improper Neutralization of Argument Delimiters in a Command ('Argument Injection')

Reference: [CWE-88](../../../../references/a05-injection/classifications/cwe-88.md)

## Vulnerable

```python
import subprocess

import structlog
from flask import Flask, request

app = Flask(__name__)
log = structlog.get_logger()


@app.post("/imports")
def run_import():
    name = request.args.get("archive", "")

    try:
        subprocess.run(
            ["tar", "-xzf", name],
            cwd="/srv/import",
            check=True,
            capture_output=True,
            timeout=60,
        )
    except subprocess.CalledProcessError:
        log.exception("import failed")
        return {"error": "import failed"}, 500

    return "", 204
```

The argument list avoids the shell, but `tar` still parses the value as an operand and option at once, so a name that starts with `--` is read as an option and `--checkpoint-action=exec=sh` runs a command.

## Fixed

```python
import re
import subprocess

import structlog
from flask import Flask, request

app = Flask(__name__)
log = structlog.get_logger()

ARCHIVE_NAME = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


@app.post("/imports")
def run_import():
    name = request.args.get("archive", "")
    if not ARCHIVE_NAME.match(name):
        return {"error": "invalid archive name"}, 400

    try:
        subprocess.run(
            ["tar", "-xzf", "--", name],
            cwd="/srv/import",
            check=True,
            capture_output=True,
            timeout=60,
        )
    except subprocess.CalledProcessError:
        log.exception("import failed")
        return {"error": "import failed"}, 500

    return "", 204
```

## Why it is fixed

The full match requires the name to begin with a letter or digit and to stay within the filename alphabet, so any value that starts with `-` or `--` returns 400 with `invalid archive name` and `tar` never starts. The `--` token ends option parsing before the filename, so the operand cannot be read as an option even if the pattern is relaxed later. `cwd` on the call replaces `-C`, so the argument list holds no option after the separator and exactly one filename.

## Test idea

Request `POST /imports?archive=--checkpoint-action=exec=sh` and assert the fixed app returns 400 with `{"error":"invalid archive name"}` and `/srv/import` gains no file, while the vulnerable app runs `sh` and writes the checkpoint file. Request `archive=orders-2026.tar.gz` and assert 204 and one filename operand.
