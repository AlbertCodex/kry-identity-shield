# Security & Responsible Disclosure

## Privacy & Architecture Guarantees
- **Zero Kernel Code Execution**: KRY Identity Shield operates 100% in Ring-3 user-mode without installing any kernel driver or requiring administrator privileges.
- **Zero Raw PII**: All hardware identifiers (SMBIOS, disk, MAC, TPM EK, OS SID, DUID) are domain-separated salted HMAC-SHA256 digests before leaving the client process.
- **No Unconsented Persistence**: Post-ban tracer tests run exclusively inside isolated sandbox directories when explicitly invoked.

## Reporting a Vulnerability or Bypass
If you discover a false-positive edge case, a Ring-3 spoofing bypass, or a protocol vulnerability:
1. Open a GitHub Issue for non-sensitive bugs or hardware-quirk false positives (include redacted `--audit` output).
2. For sensitive security issues or bypasses, contact the maintainer privately via GitHub Security Advisories before public disclosure.
