# A01:2025 Broken Access Control: CWE-36 Absolute Path Traversal

Reference: [CWE-36](../../../../references/a01-broken-access-control/classifications/cwe-36.md)

## Vulnerable

```go
func (h *Handler) DownloadAttachment(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Query().Get("file")
	http.ServeFile(w, r, path)
}
```

The request value is the path, so `file=/etc/passwd` or `file=C:\Windows\win.ini` is served directly and the intended attachments directory is never used.

## Fixed

```go
func (h *Handler) DownloadAttachment(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	if name == "" || filepath.IsAbs(name) || filepath.VolumeName(name) != "" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	root := filepath.Join("attachments")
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

`filepath.IsAbs` rejects a leading separator and `filepath.VolumeName` rejects a drive letter, a UNC prefix, and a device path, so the value can no longer name a location outside the root. Only after both checks is the value joined under `attachments`, and the joined result is confirmed to stay there. Every rejection returns the same 404.

## Test idea

Request `?file=/etc/passwd`, `?file=C:\Windows\win.ini`, `?file=\\server\share\secret.txt`, and `?file=scan-4411.pdf`. Expect 404 for the three absolute forms and 200 with the PDF for the valid name.
