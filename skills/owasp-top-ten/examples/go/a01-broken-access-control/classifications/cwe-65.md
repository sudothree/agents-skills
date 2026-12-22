# A01:2025 Broken Access Control: CWE-65 Windows Hard Link

Reference: [CWE-65](../../../../references/a01-broken-access-control/classifications/cwe-65.md)

## Vulnerable

```go
//go:build windows

package audit

import (
	"os"
	"path/filepath"
)

func (s *Service) WriteAuditLog(name string, data []byte) error {
	return os.WriteFile(filepath.Join(`C:\ProgramData\Ledger\logs`, name), data, 0o644)
}
```

The service runs as LocalSystem and appends to a folder a standard user can write. A hard link `audit.log` that points at `C:\Windows\System32\drivers\etc\hosts` keeps the path inside the expected folder, so the name check passes and the privileged write lands on the protected target.

## Fixed

```go
//go:build windows

package audit

import (
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func (s *Service) WriteAuditLog(name string, data []byte) error {
	if name == "" || name != filepath.Base(name) {
		return fmt.Errorf("invalid log name %q", name)
	}
	path := filepath.Join(`C:\ProgramData\Ledger\logs`, name)

	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(
		ptr,
		windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	defer windows.CloseHandle(h)

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return fmt.Errorf("inspect audit log: %w", err)
	}
	if info.NumberOfLinks != 1 || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("refusing linked audit log %q", name)
	}

	var written uint32
	if err := windows.WriteFile(h, data, &written, nil); err != nil {
		return fmt.Errorf("write audit log: %w", err)
	}
	return nil
}
```

## Why it is fixed

`GetFileInformationByHandle` reports the link count of the object the handle refers to, so a hard link shows `NumberOfLinks` of 2 or more and is refused. `FILE_FLAG_OPEN_REPARSE_POINT` plus the reparse point attribute check covers a junction or a symlink in the same folder. The decision and the write both use the one handle, so the entry cannot be swapped in between. The directory ACL is also restricted to the service account and Administrators, so a standard user cannot create links there at all.

## Test idea

As a standard user run `mklink /H C:\ProgramData\Ledger\logs\audit.log C:\Windows\System32\drivers\etc\hosts`, then trigger a log write for `audit.log`. Expect an error mentioning the refused link, one warning event with the path, and no change to the hosts file. Write `audit-2026-01.log` and expect appended bytes.
