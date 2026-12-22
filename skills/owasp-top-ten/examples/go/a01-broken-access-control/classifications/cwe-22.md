# A01:2025 Broken Access Control: CWE-22 Improper Limitation of a Pathname to a Restricted Directory

Reference: [CWE-22](../../../../references/a01-broken-access-control/classifications/cwe-22.md)

## Vulnerable

```go
func (h *Handler) DownloadInvoice(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	http.ServeFile(w, r, filepath.Join("invoices", name))
}
```

A request with `file=../../etc/passwd` resolves outside the `invoices` directory because the joined path is served without a root containment check.

## Fixed

```go
func (h *Handler) DownloadInvoice(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	if name == "" || filepath.IsAbs(name) || filepath.Base(name) != name {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	root := "invoices"
	path := filepath.Join(root, name)
	if !strings.HasPrefix(path, root+string(os.PathSeparator)) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	http.ServeFile(w, r, path)
}
```

## Why it is fixed

The request value must be a single base name, so separators and absolute paths are rejected before the join. The joined path is checked to stay under the fixed root, and `os.Lstat` rejects a symlink that points outside it. Every rejection returns the same 404, so the caller cannot probe which paths exist.

## Test idea

Request `file=../../etc/passwd`, `file=/etc/passwd`, and `file=invoice-1001.pdf`. Expect 404 for the first two and 200 only for the valid name. Add a symlink under `invoices` that points to `/etc/passwd` and expect 404 for it as well.
