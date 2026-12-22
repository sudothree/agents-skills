# A05:2025 Injection: CWE-80 Improper Neutralization of Script-Related HTML Tags in a Web Page (Basic XSS)

Reference: [CWE-80](../../../../references/a05-injection/classifications/cwe-80.md)

## Vulnerable

```go
package comments

import (
	"fmt"
	"net/http"
	"regexp"
)

var scriptBlock = regexp.MustCompile(`(?is)<script[^>]*>.*?</script>`)

func Render(w http.ResponseWriter, r *http.Request) {
	body := scriptBlock.ReplaceAllString(r.FormValue("body"), "")

	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	fmt.Fprintf(w, "<article>%s</article>", body)
}
```

The handler deletes `<script>` blocks by hand and writes the rest of the comment into the page as HTML, so any other tag that carries script, such as `<iframe>` or `<svg>`, reaches the browser unchanged.

## Fixed

```go
package comments

import (
	"html/template"
	"log/slog"
	"net/http"
)

var commentPage = template.Must(template.New("comment").Parse(`<article>{{.Body}}</article>`))

func Render(w http.ResponseWriter, r *http.Request) {
	body := r.FormValue("body")

	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	if err := commentPage.Execute(w, struct{ Body string }{Body: body}); err != nil {
		slog.ErrorContext(r.Context(), "render comment failed", "error", err)
	}
}
```

## Why it is fixed

The template source is fixed and every value passes through `html/template`, which escapes `<`, `>`, `&`, and quotes for the HTML body context, so the browser receives `&lt;iframe` as text instead of an element. There is no tag filter left to bypass, because no tag the user writes is ever treated as markup. The escaping is applied at output, so the stored comment keeps its original form for other consumers.

## Test idea

Submit `body=<iframe src="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="></iframe>` and assert the fixed response contains `&lt;iframe` and no `<iframe` element, while the vulnerable handler returns the live element and the browser loads the embedded document.
