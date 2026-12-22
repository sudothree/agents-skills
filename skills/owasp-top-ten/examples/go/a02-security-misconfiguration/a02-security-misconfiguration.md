# A02 Go Example: Security Misconfiguration

## Vulnerable

```go
func NewServer() *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", func(w http.ResponseWriter, r *http.Request) {
		http.DefaultServeMux.ServeHTTP(w, r)
	})

	return &http.Server{
		Addr: ":8080",
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			func(w http.ResponseWriter, r *http.Request) {
				defer func() {
					if v := recover(); v != nil {
						http.Error(w, string(debug.Stack()), http.StatusInternalServerError)
					}
				}()
				mux.ServeHTTP(w, r)
			}(w, r)
		}),
	}
}
```

## Fixed

```go
func NewServer(cfg Config) *http.Server {
	mux := http.NewServeMux()
	if cfg.Debug {
		mux.HandleFunc("/debug/pprof/", func(w http.ResponseWriter, r *http.Request) {
			if !auth.IsAdmin(r.Context()) {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			http.DefaultServeMux.ServeHTTP(w, r)
		})
	}

	h := securityHeaders(corsPolicy(cfg.AllowedOrigins, recoverErrors(cfg.Debug, mux)))
	return &http.Server{
		Addr:              cfg.Addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
	}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'self'")
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		next.ServeHTTP(w, r)
	})
}
```

## Why it is fixed

Debug routes exist only when configuration enables them and require admin access. CORS allows only configured origins and never combines a wildcard with credentials. Security headers apply to every response through one middleware. Recovery middleware can log the stack but returns a generic body with a correlation ID when debugging is off.

## Test idea

Send requests for a failing route and a control route. Assert both carry the security headers, the failing response contains no stack trace or path, and an unknown origin receives no `Access-Control-Allow-Origin` echo.

## Depth case: Static file root and directory listing

### Vulnerable

```go
func NewMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.Dir("."))))
	return mux
}
```

Mounting the repository root exposes source files, `.git/config`, and backup files under `/static/`.

### Fixed

```go
func NewMux() *http.ServeMux {
	mux := http.NewServeMux()
	files := http.FileServer(http.Dir("public/static"))
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "" || strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		files.ServeHTTP(w, r)
	})
	mux.Handle("/static/", http.StripPrefix("/static/", handler))
	return mux
}
```

### Why it is fixed

The file server is rooted at a dedicated directory that contains only public assets. Requests for a directory path return 404 instead of a listing. A request for `.git/config` or source files resolves under `public/static` and finds no such file.

### Test idea

Request `/static/.git/config`, `/static/`, and `/static/app.js`. Expect 404 for the first two and 200 for the existing asset. Confirm response bodies never contain repository paths or a directory listing.
