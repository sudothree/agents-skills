# A01:2025 Broken Access Control: CWE-61 UNIX Symbolic Link (Symlink) Following

Reference: [CWE-61](../../../../references/a01-broken-access-control/classifications/cwe-61.md)

## Vulnerable

```go
func (w *Worker) SaveThumbnail(name string, data []byte) error {
	return os.WriteFile(filepath.Join(w.Dir, name), data, 0o644)
}
```

The worker runs as a privileged account and `os.WriteFile` follows a symlink, so a link such as `thumb-7.png -> /etc/cron.d/nightly` created by the lower-privileged uploader redirects the write to a file the worker can write and the uploader cannot.

## Fixed

```go
func (w *Worker) SaveThumbnail(name string, data []byte) error {
	if name == "" || filepath.Base(name) != name {
		return fmt.Errorf("invalid thumbnail name %q", name)
	}
	path := filepath.Join(w.Dir, name)

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		return fmt.Errorf("create thumbnail: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("thumbnail %q is not a regular file", name)
	}

	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write thumbnail: %w", err)
	}
	return f.Close()
}
```

## Why it is fixed

`O_NOFOLLOW` refuses a symlink at the final path component, and `O_EXCL` refuses any existing path, so a link planted by another account cannot be opened or reused. The checks run on the descriptor with `f.Stat` and the data is written through that same descriptor, so there is no name resolution between the check and the write. The worker no longer acts on a path that another account can pre-create, and the directory stays owned by the service account.

## Test idea

As the unprivileged account, create a symlink `thumbs/thumb-7.png` that points at `/etc/cron.d/nightly`, then run the worker job for `thumb-7.png`. Expect a returned error, one warning log naming the refused path, no change to `/etc/cron.d/nightly`, and a successful write plus a regular file for `thumb-8.png`.
