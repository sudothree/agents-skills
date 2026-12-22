# A01:2025 Broken Access Control: CWE-59 Improper Link Resolution Before File Access ('Link Following')

Reference: [CWE-59](../../../../references/a01-broken-access-control/classifications/cwe-59.md)

## Vulnerable

```go
func (h *Handler) ReadExport(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	path := filepath.Join("exports", name)

	info, err := os.Stat(path) // follows a link to its target
	if err != nil || info.IsDir() {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	f, err := os.Open(path) // follows the link again
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	defer f.Close()

	_, _ = io.Copy(w, f)
}
```

The permission check runs on the resolved target and the later open resolves the link a second time, so a link placed in `exports` decides which file is read.

## Fixed

```go
func (h *Handler) ReadExport(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == "" || filepath.Base(name) != name {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	path := filepath.Join("exports", name)

	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	_, _ = io.Copy(w, f)
}
```

## Why it is fixed

`O_NOFOLLOW` makes the open fail when the final path component is a link, so the link is never traversed. The checks then run on the descriptor with `f.Stat`, which cannot be swapped for another file between the check and the read, and a non-regular file is refused. The body is read from that same descriptor, so there is one resolution and one use.

## Test idea

Place a symlink `exports/latest.csv` that points at `/etc/passwd`, then request `/exports/latest.csv`. Expect 404 with no body. Request the regular file `exports/export-2026-01.csv` and expect 200 with the CSV.
