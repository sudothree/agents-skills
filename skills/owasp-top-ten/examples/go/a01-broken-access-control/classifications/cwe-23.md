# A01:2025 Broken Access Control: CWE-23 Relative Path Traversal

Reference: [CWE-23](../../../../references/a01-broken-access-control/classifications/cwe-23.md)

## Vulnerable

```go
func (h *Handler) DownloadReport(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Query().Get("file"), "/")
	http.ServeFile(w, r, filepath.Join("reports", name))
}
```

Trimming the leading separator blocks `/etc/passwd`, but `file=../.ssh/id_rsa` is still a relative path with a `..` segment and resolves outside `reports`.

## Fixed

```go
func (h *Handler) DownloadReport(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	root := "reports"
	path := filepath.Join(root, name)
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	http.ServeFile(w, r, path)
}
```

## Why it is fixed

The fix rejects the traversal input itself instead of only absolute prefixes. A value containing a separator, a `.` segment, or a `..` segment never reaches the join, so a relative path cannot climb out of `reports`. The cleaned join is then compared with the root as a second check, and every rejection returns the same 404 so the caller learns nothing about the directory layout.

## Test idea

Request `?file=../.ssh/id_rsa`, `?file=../go.mod`, `?file=reports/../go.mod`, and `?file=q4-2025.pdf`. Expect 404 with no file body for the first three and 200 with the PDF for the last one.
