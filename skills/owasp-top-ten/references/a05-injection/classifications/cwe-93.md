# CWE-93: Improper Neutralization of CRLF Sequences ('CRLF Injection')

Source: [CWE-93](https://cwe.mitre.org/data/definitions/93.html)
Category: [A05:2025 Injection](../a05-injection.md)
ASVS: ASVS not mapped
Coverage: Coverage only

## What fails

Input that contains a carriage return and line feed reaches a line-based sink without neutralization, so the input starts a new line or record that the receiver treats as its own instruction. This covers log files, mail headers, and other line-delimited protocols. The HTTP response header case is CWE-113.

## When to classify a finding here

- Request input is written into a log line, a CSV row, a mail header, or another line-based format with no CR and LF handling.
- A value is passed to a protocol writer that splits records on newlines, and the newline check is missing or applied before decoding.

## Evidence to cite

- The write site and the characters the sink accepts, at `file:line`.

## Fix

- Strip or reject CR and LF before the value reaches a line-based sink, and use the library API that encodes the value for that protocol.
- Encode newlines when writing to logs, and keep structured logging fields separate from the formatted message.
