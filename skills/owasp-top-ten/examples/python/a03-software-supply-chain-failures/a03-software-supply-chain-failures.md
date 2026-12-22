# A03 Python Example: Software Supply Chain Failures

## Vulnerable

```dockerfile
FROM python:latest
COPY . /src
RUN pip install --no-cache-dir -r requirements.txt
CMD ["python", "-m", "app"]
```

```text
# requirements.txt
flask
requests
```

```yaml
# .github/workflows/ci.yml
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
      - uses: some-org/setup-python-cache@v2
      - run: pip install -r requirements.txt && pytest
```

## Fixed

```dockerfile
FROM python:3.12.4-slim-bookworm@sha256:<digest> AS build
WORKDIR /src
COPY requirements.txt ./
RUN pip install --no-cache-dir --require-hashes --target /deps -r requirements.txt
COPY . .

FROM python:3.12.4-slim-bookworm@sha256:<digest>
WORKDIR /app
COPY --from=build /deps /deps
COPY --from=build /src /app
RUN useradd --create-home --uid 10001 appuser
USER appuser
ENV PYTHONPATH=/deps
CMD ["python", "-m", "app"]
```

```text
# requirements.txt
flask==3.0.3 --hash=sha256:<hash>
requests==2.32.3 --hash=sha256:<hash>
```

```yaml
# .github/workflows/ci.yml
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - uses: some-org/setup-python-cache@0c45773b623bea8c8e75f6c82b208c3cf94ea4f9 # v4.0.0
      - run: pip install --require-hashes -r requirements.txt
      - run: pip install pip-audit==<pinned-version>
      - run: pip-audit -r requirements.txt
      - run: pytest
```

## Why it is fixed

Base images and CI actions are pinned to immutable digests, so a replaced tag or moved branch cannot change what runs. `pip install --require-hashes` rejects checksum drift, and the committed requirements file pins exact versions with hashes. `pip-audit` fails the build when a known vulnerable dependency is installed. The workflow token is read-only, limiting damage from a compromised action. The runtime image runs as a non-root user.

## Test idea

Corrupt a hash in `requirements.txt` or point an image to a nonexistent digest and run the pipeline. Expect the build to fail at `pip install --require-hashes` or image pull, not at deploy. Introduce a dependency with a known advisory and expect `pip-audit` to fail the job.
