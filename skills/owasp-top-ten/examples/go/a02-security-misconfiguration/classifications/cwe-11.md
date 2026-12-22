# A02:2025 Security Misconfiguration: CWE-11 ASP.NET Misconfiguration: Creating Debug Binary

Reference: [CWE-11](../../../../references/a02-security-misconfiguration/classifications/cwe-11.md)

## Vulnerable

```go
//go:build !release

package main

import (
	"net/http"
	"net/http/pprof"
)

func registerDebug(mux *http.ServeMux) {
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/heap", pprof.Handler("heap").ServeHTTP)
}
```

```dockerfile
FROM golang:1.24
WORKDIR /src
COPY . .
RUN apt-get update && apt-get install -y --no-install-recommends gdb
RUN go install github.com/go-delve/delve/cmd/dlv@v1.23.1
RUN go build -gcflags="all=-N -l" -o /app/server ./cmd/server
EXPOSE 8080 40000
CMD ["dlv", "--listen=:40000", "--headless", "--api-version=2", "exec", "/app/server"]
```

The image ships a debug build. `-N -l` turns off optimization and inlining and keeps full DWARF data, the compiler and `gdb` stay in the runtime layer, and `dlv` listens on port 40000. Anyone who reaches that port can attach to the process, read environment values such as the database password, and call functions.

## Fixed

```dockerfile
FROM golang:1.24 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -tags release \
      -ldflags="-s -w" -o /out/server ./cmd/server

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/server /app/server
EXPOSE 8080
ENTRYPOINT ["/app/server"]
```

## Why it is fixed

The shipped artifact is a release build. The `release` build tag drops `debug.go`, so the debug handlers and the heap profile route are not in the binary at all. `-trimpath` writes no build paths, `-ldflags="-s -w"` removes the symbol table and DWARF data, and `CGO_ENABLED=0` produces a static binary, so an attach has no symbols to resolve. The runtime stage starts from a distroless image with no compiler, shell, `gdb`, `dlv`, or source tree, runs as a non-root user, and exposes only the application port, so there is no debug listener to reach.

## Test idea

Send `GET /debug/pprof/` and `GET /debug/pprof/heap` to the release container and expect 404 with no profile body. Run `go tool nm ./server` and expect `no symbols`, and `strings ./server | grep -c '/src/'` to return 0. Run the container publishing port 40000 and expect the connection to be refused, then confirm `docker image history` lists a single runtime layer with no compiler.
