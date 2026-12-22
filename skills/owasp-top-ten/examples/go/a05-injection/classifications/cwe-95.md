# A05:2025 Injection: CWE-95 Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')

Reference: [CWE-95](../../../../references/a05-injection/classifications/cwe-95.md)

## Vulnerable

```go
package pricing

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/expr-lang/expr"
)

func Quote(w http.ResponseWriter, r *http.Request) {
	formula := r.URL.Query().Get("formula")

	total, err := expr.Eval(formula, map[string]any{
		"unit_price": 2500,
		"quantity":   3,
	})
	if err != nil {
		http.Error(w, "invalid formula", http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]any{"total": total}); err != nil {
		slog.ErrorContext(r.Context(), "encode quote failed", "error", err)
	}
}
```

The request value is compiled and run by the expression evaluator, so the caller writes the program that computes the price and can return any total, including zero.

## Fixed

```go
package pricing

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
)

const unitPrice = 2500

// priceRules is a fixed set of named rules. The request selects a name, never
// an expression.
var priceRules = map[string]func(quantity float64) float64{
	"list": func(quantity float64) float64 {
		return unitPrice * quantity
	},
	"volume10": func(quantity float64) float64 {
		if quantity >= 10 {
			return unitPrice * quantity * 0.9
		}

		return unitPrice * quantity
	},
}

func Quote(w http.ResponseWriter, r *http.Request) {
	rule, ok := priceRules[r.URL.Query().Get("rule")]
	if !ok {
		http.Error(w, "invalid rule", http.StatusBadRequest)
		return
	}

	quantity, err := strconv.ParseFloat(r.URL.Query().Get("quantity"), 64)
	if err != nil || quantity <= 0 || quantity > 1000 {
		http.Error(w, "invalid quantity", http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]any{"total": rule(quantity)}); err != nil {
		slog.ErrorContext(r.Context(), "encode quote failed", "error", err)
	}
}
```

## Why it is fixed

There is no evaluator left: the request names one of two rules in a map and the matching Go function computes the total, so the caller cannot write arithmetic or call a function from the environment. An unknown name returns 400 with `invalid rule` instead of reaching a fallback. The quantity is parsed as a number and bounded, which keeps the discount threshold and the multiplication inside the range the pricing team reviewed.

## Test idea

Send `formula=0` and assert the vulnerable build returns `{"total":0}`, while the fixed build returns 400 with `invalid rule` for `rule=0`. Send `rule=volume10&quantity=12` and assert `{"total":27000}` and `rule=list&quantity=3` returns `{"total":7500}`.
