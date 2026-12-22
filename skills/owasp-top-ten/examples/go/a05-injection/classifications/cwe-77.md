# A05:2025 Injection: CWE-77 Improper Neutralization of Special Elements used in a Command ('Command Injection')

Reference: [CWE-77](../../../../references/a05-injection/classifications/cwe-77.md)

## Vulnerable

```go
package dispatch

import (
	"context"
	"log/slog"
	"net/http"
)

// appliance is the vendor SDK for the index appliance. Command sends one
// command line to the appliance console, which splits it on ; and runs each
// part in order.
type appliance interface {
	Command(ctx context.Context, line string) error
}

func Rescan(dev appliance) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		index := r.URL.Query().Get("index")

		if err := dev.Command(r.Context(), "rescan index "+index); err != nil {
			slog.ErrorContext(r.Context(), "appliance rescan failed", "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		w.WriteHeader(http.StatusAccepted)
	}
}
```

The index name is concatenated into the appliance command line, and that console splits its input on `;`, `&&`, and `|`, so the value adds a second console command even though no shell is involved.

## Fixed

```go
package dispatch

import (
	"context"
	"log/slog"
	"net/http"
	"regexp"
)

var indexName = regexp.MustCompile(`\A[a-z0-9][a-z0-9-]{0,63}\z`)

// appliance is the vendor SDK for the index appliance. Exec takes the verb and
// each operand separately, so the console never parses a value as syntax.
type appliance interface {
	Exec(ctx context.Context, argv []string) error
}

func Rescan(dev appliance) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		index := r.URL.Query().Get("index")
		if !indexName.MatchString(index) {
			http.Error(w, "invalid index", http.StatusBadRequest)
			return
		}

		if err := dev.Exec(r.Context(), []string{"rescan", "index", index}); err != nil {
			slog.ErrorContext(r.Context(), "appliance rescan failed", "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		w.WriteHeader(http.StatusAccepted)
	}
}
```

## Why it is fixed

`Exec` receives the command as a verb plus operands, so the console has no single string to split and a `;` inside the index stays inside the index operand instead of starting a second command. The verb is fixed in the handler, so request input cannot choose what the appliance runs. The index name is checked against `\A[a-z0-9][a-z0-9-]{0,63}\z` before the call, so a value that the console would read as syntax is rejected with 400 and never reaches the device.

## Test idea

Send `index=docs; purge` and assert the fixed build returns 400 with body `invalid index` and the appliance log holds no new command. Send `index=docs-2026` and assert 202 and exactly one `rescan index docs-2026` entry in the appliance log.
