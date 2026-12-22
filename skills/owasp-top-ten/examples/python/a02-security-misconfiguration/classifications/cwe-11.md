# A02:2025 Security Misconfiguration: CWE-11 ASP.NET Misconfiguration: Creating Debug Binary

Reference: [CWE-11](../../../../references/a02-security-misconfiguration/classifications/cwe-11.md)

## Vulnerable

```dockerfile
FROM python:3.12
ENV PYTHONDEVMODE=1 PYTHONFAULTHANDLER=1 PYTHONASYNCIODEBUG=1
WORKDIR /app
COPY requirements.txt requirements-dev.txt ./
RUN pip install --no-cache-dir -r requirements-dev.txt
COPY . /app
EXPOSE 8080 5678
CMD ["python", "-m", "debugpy", "--listen", "0.0.0.0:5678", "-m", "app"]
```

```python
# app/__init__.py
import faulthandler

faulthandler.enable()   # dumps every thread stack on SIGSEGV or a hang
```

The runtime artifact is a debug build. It installs the development requirements, keeps development mode and the faulthandler dumps on, and runs the process under `debugpy` with the adapter bound to every interface. Any host that reaches port 5678 can attach, read local variables and environment secrets, and evaluate code inside the process.

## Fixed

```dockerfile
FROM python:3.12-slim AS build
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

FROM python:3.12-slim
ENV PYTHONDEVMODE=0 PYTHONOPTIMIZE=2 PYTHONDONTWRITEBYTECODE=1 PYTHONFAULTHANDLER=0
COPY --from=build /install /usr/local
COPY app /app
USER 10001
EXPOSE 8080
ENTRYPOINT ["python", "-m", "app"]
```

## Why it is fixed

The runtime image is built from `requirements.txt` only, so `debugpy`, the test runner, and the development extras are absent and port 5678 has no listener. Development mode, the faulthandler dump, and bytecode caching are off, and `PYTHONOPTIMIZE=2` strips assertions so a development-only `assert` path cannot print internal state in production. The two-stage build leaves the compiler and the pip cache out of the shipped layer, and the process runs as an unprivileged user with only the application port exposed.

## Test idea

Open a socket to port 5678 on the running container and expect the connection to be refused. Run `docker exec app python -c "import debugpy"` and expect `ModuleNotFoundError`. Request a route that raises and expect 500 with `{"error": "internal error"}`, no thread dump on stderr, and no traceback text in the body.
