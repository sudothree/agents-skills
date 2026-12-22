# A05:2025 Injection: CWE-88 Improper Neutralization of Argument Delimiters in a Command ('Argument Injection')

Reference: [CWE-88](../../../../references/a05-injection/classifications/cwe-88.md)

## Vulnerable

```go
package imports

import (
	"log/slog"
	"net/http"
	"os/exec"
)

func Import(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("archive")

	cmd := exec.CommandContext(r.Context(), "tar", "-xzf", name)
	cmd.Dir = "/srv/import"
	if out, err := cmd.CombinedOutput(); err != nil {
		slog.ErrorContext(r.Context(), "import failed", "error", err, "output", string(out))
		http.Error(w, "import failed", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
```

No shell is involved, but `tar` receives the request value as an argument, so a value that starts with `-` is parsed as an option and `--checkpoint-action=exec=sh` makes `tar` run a command of the attacker's choosing.

## Fixed

```go
package imports

import (
	"log/slog"
	"net/http"
	"os/exec"
	"regexp"
)

var archiveName = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z`)

func Import(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("archive")
	if !archiveName.MatchString(name) {
		http.Error(w, "invalid archive name", http.StatusBadRequest)
		return
	}

	cmd := exec.CommandContext(r.Context(), "tar", "-xzf", "--", name)
	cmd.Dir = "/srv/import"
	if out, err := cmd.CombinedOutput(); err != nil {
		slog.ErrorContext(r.Context(), "import failed", "error", err, "output", string(out))
		http.Error(w, "import failed", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
```

## Why it is fixed

The name pattern starts with an alphanumeric character, so a value that begins with `-` or `--` is rejected with 400 before `tar` runs. `--` ends option parsing for the arguments that follow, which means a leading dash could not be read as an option even if a later change loosened the pattern. The working directory is set on the command rather than through `-C`, so no option has to appear after the separator, and the argument list still has exactly one filename operand.

## Test idea

Request `/?archive=--checkpoint-action=exec=sh` and assert the fixed handler returns 400 with body `invalid archive name` and no file appears in `/srv/import`, while the vulnerable handler runs `sh` and creates the checkpoint file. Request `/?archive=orders-2026.tar.gz` and assert 204 with a single `orders-2026.tar.gz` operand and no option parsing.
