# A05:2025 Injection: CWE-83 Improper Neutralization of Script in Attributes in a Web Page

Reference: [CWE-83](../../../../references/a05-injection/classifications/cwe-83.md)

## Vulnerable

```go
package profile

import (
	"fmt"
	"html/template"
	"net/http"
)

func Render(w http.ResponseWriter, r *http.Request) {
	link := r.URL.Query().Get("link")

	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	fmt.Fprintf(w, `<a class="profile-link" href="%s">Profile</a>`,
		template.HTMLEscapeString(link))
}
```

The value is encoded for the HTML body and placed in the `href` attribute, so it cannot break out of the quotes, but the attribute is a URL and `javascript:` or `data:` in the scheme runs when a visitor clicks the link.

## Fixed

```go
package profile

import (
	"html/template"
	"net/http"
	"net/url"
)

var profilePage = template.Must(template.New("profile").Parse(
	`<a class="profile-link" href="{{.Link}}">Profile</a>`))

func Render(w http.ResponseWriter, r *http.Request) {
	link := r.URL.Query().Get("link")

	parsed, err := url.Parse(link)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		http.Error(w, "invalid link", http.StatusBadRequest)
		return
	}

	// html/template encodes the attribute and renders any scheme outside the
	// safe URL set as #ZgotmplZ.
	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	if err := profilePage.Execute(w, struct{ Link string }{Link: parsed.String()}); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}
```

## Why it is fixed

The link is parsed as a URL and the handler requires an `http` or `https` scheme plus a host before the value reaches the page, so `javascript:`, `data:`, and `vbscript:` links are rejected with 400 instead of rendered. `html/template` still encodes the attribute, and it also treats `href` as a URL context, so a scheme outside its safe set becomes `#ZgotmplZ` even if a later change skips the check. Encoding alone was never enough here, because a `javascript:` link needs no quote to break.

## Test idea

Request `/?link=javascript:alert(document.cookie)` and assert the fixed handler returns 400 with body `invalid link` and no anchor. Request `/?link=https://example.com/ada` and assert 200 and an anchor whose `href` is exactly `https://example.com/ada`.
