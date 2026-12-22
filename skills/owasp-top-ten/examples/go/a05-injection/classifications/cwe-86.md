# A05:2025 Injection: CWE-86 Improper Neutralization of Invalid Characters in Identifiers in Web Pages

Reference: [CWE-86](../../../../references/a05-injection/classifications/cwe-86.md)

## Vulnerable

```go
package share

import (
	"fmt"
	"html/template"
	"net/http"
)

func Render(w http.ResponseWriter, r *http.Request) {
	label := r.URL.Query().Get("label")

	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	fmt.Fprintf(w, `<section id=%s data-share=%s><h2>Shared note</h2></section>`,
		template.HTMLEscapeString(label), template.HTMLEscapeString(label))
}
```

The label is HTML-escaped and then written as an unquoted identifier, so a space ends the `id` value and the rest of the input becomes new attributes on the element.

## Fixed

```go
package share

import (
	"html/template"
	"net/http"
	"regexp"
	"strings"
)

var nonID = regexp.MustCompile(`[^a-z0-9]+`)

// shareID builds the element identifier on the server from a fixed prefix and
// a slug, so the identifier alphabet is never chosen by the request.
func shareID(label string) string {
	slug := strings.Trim(nonID.ReplaceAllString(strings.ToLower(label), "-"), "-")
	if slug == "" {
		return "share-note"
	}

	return "share-" + slug
}

var sharePage = template.Must(template.New("share").Parse(
	`<section id="{{.ID}}" data-share="{{.ID}}"><h2>Shared note</h2></section>`))

func Render(w http.ResponseWriter, r *http.Request) {
	id := shareID(r.URL.Query().Get("label"))

	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	if err := sharePage.Execute(w, struct{ ID string }{ID: id}); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}
```

## Why it is fixed

The identifier is generated from a fixed prefix and a slug that keeps only `a-z`, `0-9`, and `-`, so the attribute value is a valid identifier with no spaces, quotes, or `>` to end it. The template quotes the attribute, so even a future change to the slug pattern cannot split the value into further attributes. The same generated value feeds `data-share`, so client code that looks the element up by id reads the identifier the server wrote rather than a value the request supplied.

## Test idea

Request `/?label=guest%20onmouseover%3Dalert(1)` and assert the fixed page contains `id="share-guest-onmouseover-alert-1"` and no `onmouseover` attribute, while the vulnerable page contains `id=guest onmouseover=alert(1)` and the handler fires on hover.
