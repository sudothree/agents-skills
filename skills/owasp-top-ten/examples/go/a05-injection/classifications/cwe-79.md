# A05:2025 Injection: CWE-79 Improper Neutralization of Input During Web Page Generation

Reference: [CWE-79](../../../../references/a05-injection/classifications/cwe-79.md)

## Vulnerable

```go
func Greet(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, "<p>Hello %s</p>", name)
}
```

## Fixed

```go
var greetTmpl = template.Must(template.New("greet").Parse(`<p>Hello {{.}}</p>`))

func Greet(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := greetTmpl.Execute(w, name); err != nil {
		slog.ErrorContext(r.Context(), "greeting render failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}
```

## Why it is fixed

`html/template` parses the page once and escapes each value for its context, so `<`, `>`, `"`, and `'` from `name` become entities instead of markup. `fmt.Fprintf` writes the request value straight into the response, so the browser runs whatever the caller sends. The rendered value is a plain `string`, not `template.HTML`, so no type assertion can bypass the escaping. Render errors are logged and the client receives a generic message.

## Test idea

Send `name = </p><script>alert(1)</script>` and assert the response body contains `&lt;script&gt;` and no `<script>` element. Send `name = "><img src=x onerror=alert(1)>` and assert the response contains `&#34;` or `&#34;&gt;` and no `onerror` attribute. Send a normal name and assert it renders unchanged.
