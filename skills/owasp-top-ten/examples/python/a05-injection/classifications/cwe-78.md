# A05:2025 Injection: CWE-78 Improper Neutralization of Special Elements used in an OS Command

Reference: [CWE-78](../../../../references/a05-injection/classifications/cwe-78.md)

## Vulnerable

```python
@app.get("/report")
def report():
    q = request.args.get("q", "")

    subprocess.run(f"report --filter {q}", shell=True, check=True)

    return jsonify(status="ok")
```

## Fixed

```python
@app.get("/report")
def report():
    q = request.args.get("q", "")
    if len(q) > 200:
        return jsonify(error="invalid filter"), 400

    try:
        result = subprocess.run(
            ["report", "--filter", q],
            shell=False,
            check=True,
            timeout=5,
            capture_output=True,
            text=True,
        )
    except (subprocess.SubprocessError, OSError):
        app.logger.exception("report command failed")
        return jsonify(error="internal error"), 500

    return jsonify(output=result.stdout)
```

## Why it is fixed

The command is an argument list with `shell=False`, so no shell parses `q`. Semicolons, `$(`, backticks, and pipes reach `report` as literal characters in a single argument. `timeout=5` bounds the run time, and `check=True` turns a non-zero exit into a handled exception instead of a silent success. The length check rejects oversized input before the process starts. The failure path logs detail on the server and returns a generic message to the client.

## Test idea

Send `q = "all; touch /tmp/argv-pwned"` and assert the response is 200 with that literal filter in `output`, and `/tmp/argv-pwned` is absent. Send `q = "$(id)"` and assert the output contains literal `$(id)` and no uid. Send a 300 character filter and assert 400 with no child process created.
