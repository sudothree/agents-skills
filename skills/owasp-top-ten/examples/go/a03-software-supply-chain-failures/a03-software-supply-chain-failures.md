# A03 Go Example: Software Supply Chain Failures

## Vulnerable

```dockerfile
FROM golang:latest
COPY . /src
RUN go mod download
RUN go build -o /app ./cmd/app
```

```yaml
# .github/workflows/ci.yml
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
      - uses: some-org/setup-cache@v2
      - run: go test ./...
```

## Fixed

```dockerfile
FROM golang:1.24.4-bookworm@sha256:4d5b9b0b3a0a4f4f0e1b3a9b0c2c8e5a6f7d8c9b0a1b2c3d4e5f6a7b8c9d0e1f AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN go build -trimpath -o /app ./cmd/app

FROM gcr.io/distroless/static-debian12:nonroot@sha256:0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0
COPY --from=build /app /app
USER nonroot:nonroot
ENTRYPOINT ["/app"]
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
      - uses: some-org/setup-cache@0c45773b623bea8c8e75f6c82b208c3cf94ea4f9 # v4.0.0
      - run: go mod verify
      - run: go run golang.org/x/vuln/cmd/govulncheck@v1.1.4 ./...
      - run: go test ./...
```

## Why it is fixed

Base images and CI actions are pinned to immutable digests, so a replaced tag or moved branch cannot change what runs. `go mod verify` and a committed `go.sum` reject checksum drift. `govulncheck` fails the build when a known vulnerable dependency is reachable. The workflow token is read-only, limiting damage from a compromised action. The runtime image is minimal and runs as a non-root user.

## Test idea

Break `go.sum` or point an image to a nonexistent digest and run the pipeline. Expect the build to fail at `go mod verify` or image pull, not at deploy. Introduce a test dependency with a known advisory and expect `govulncheck` to fail the job.

## Depth case: Unverified module replacement

### Vulnerable

```text
module example.com/app

go 1.24

require example.com/payments v1.8.2

replace example.com/payments => ../payments-fork
```

The local replacement points the build at an unverified fork outside the module checksum path.

### Fixed

```text
module example.com/app

go 1.24

require example.com/payments v1.8.2
```

### Why it is fixed

The dependency comes from the module proxy at a pinned version, and the committed `go.sum` covers its checksum. Removing the local replacement keeps an unverified fork out of the build. CI runs `go mod verify` and fails when a checksum drifts.

### Test idea

Add a local `replace` directive and run the release check. Expect the check to reject the unverified replacement before build. Change a module checksum in `go.sum` and run `go mod verify`. Expect failure.
