# A05:2025 Injection: CWE-94 Improper Control of Generation of Code ('Code Injection')

Reference: [CWE-94](../../../../references/a05-injection/classifications/cwe-94.md)

## Vulnerable

```go
package hooks

import (
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
)

const hookSource = `package main

import "fmt"

func main() {
	fmt.Println("hook: %s")
}
`

func Run(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	path := filepath.Join(os.TempDir(), "hook.go")

	if err := os.WriteFile(path, []byte(fmt.Sprintf(hookSource, name)), 0o600); err != nil {
		slog.ErrorContext(r.Context(), "write hook failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	out, err := exec.CommandContext(r.Context(), "go", "run", path).CombinedOutput()
	if err != nil {
		slog.ErrorContext(r.Context(), "run hook failed", "error", err, "output", string(out))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=UTF-8")
	_, _ = w.Write(out)
}
```

The request value is formatted into the Go source of the generated hook, so a quote closes the string literal and the rest of the value is compiled and run as part of the program.

## Fixed

```go
package hooks

import (
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
)

// hookSource is fixed text. The request value never enters it.
const hookSource = `package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Println("hook:", os.Args[1])
}
`

var (
	hookOnce sync.Once
	hookErr  error
	hookPath = filepath.Join(os.TempDir(), "hook.go")
)

func ensureHook() error {
	hookOnce.Do(func() {
		hookErr = os.WriteFile(hookPath, []byte(hookSource), 0o600)
	})

	return hookErr
}

func Run(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	if err := ensureHook(); err != nil {
		slog.ErrorContext(r.Context(), "write hook failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// The label travels as an argument, so it is data for the hook.
	out, err := exec.CommandContext(r.Context(), "go", "run", hookPath, name).CombinedOutput()
	if err != nil {
		slog.ErrorContext(r.Context(), "run hook failed", "error", err, "output", string(out))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=UTF-8")
	_, _ = w.Write(out)
}
```

## Why it is fixed

The generated program is now fixed text that is written once, so no request value can reach a quote, a semicolon, or an import line in the source that is compiled. The label arrives in `os.Args[1]` and is printed as data, which means the same value that broke out of the string literal is now an ordinary argument. The handler no longer formats source at all, so there is no code generation step left to control.

## Test idea

Post `name="); fmt.Println("pwned-by-hook"); //` and assert the fixed response is the single line `hook: "); fmt.Println("pwned-by-hook"); //`, while the vulnerable handler prints a second `pwned-by-hook` line because the value became code. Post `name=ada` and assert the fixed response is `hook: ada`.
