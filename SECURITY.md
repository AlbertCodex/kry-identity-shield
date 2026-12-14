# Security & Disclosure

## Scope & privacy notes
- KRY Identity Shield runs strictly in Ring-3 user-mode (no kernel driver, no elevation).
- Raw hardware identifiers (SMBIOS, disks, MACs, TPM EK, OS SID, DUID) are hashed locally with domain-separated salted HMAC-SHA256 before transmission.
- Post-ban tracer tests only write inside isolated temporary sandbox directories when explicitly invoked.

## Reporting issues or bypasses
- For false positives on specific hardware configs, open a GitHub Issue with redacted `--audit` output.
- For sensitive bypasses or protocol bugs, please use GitHub Security Advisories before public disclosure.
