# A05:2025 Injection: CWE-78 Improper Neutralization of Special Elements used in an OS Command

Reference: [CWE-78](../../../../references/a05-injection/classifications/cwe-78.md)

## Vulnerable

```go
func Report(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")

	out, err := exec.Command("sh", "-c", "report --filter "+q).CombinedOutput()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write(out)
}
```

## Fixed

```go
func Report(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if len(q) > 200 {
		http.Error(w, "invalid filter", http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "report", "--filter", q)
	out, err := cmd.Output()
	if err != nil {
		slog.ErrorContext(r.Context(), "report command failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write(out)
}
```

## Why it is fixed

The subprocess is a fixed program, `report`, with `q` passed as one argv element. Nothing parses shell syntax, so `;`, `$(`, backticks, and pipes in the filter reach `report` as literal characters. The context bounds the run time, so a slow or hostile filter cannot hold the request open. A length check rejects oversized input before the process starts, and errors are logged with detail while the client gets a generic message.

## Test idea

Send `q = "all; touch /tmp/argv-pwned"` and assert the response body contains that literal text and that `/tmp/argv-pwned` does not exist. Send `q = "$(id)"` and assert the output contains the literal `$(id)` and not the process user. Send a 300 character filter and assert 400 with no process started.
