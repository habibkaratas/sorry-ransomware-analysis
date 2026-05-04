# Security Policy

## Reporting an issue

This repo is a **defensive analysis** project. If you find:

- An incorrect IOC that causes false positives
- A YARA rule that mis-detects benign files
- A bug in the forensic scripts that could damage evidence
- Sensitive data accidentally included in commits or history

please open a GitHub issue, or for sensitive disclosure, contact the maintainer
privately via GitHub.

## Out of scope

- **Decryption requests** — the cipher is correctly implemented; no decryptor
  is possible without the operator's RSA-2048 private key. Submit a sample to
  <https://id-ransomware.malwarehunterteam.com> to be notified if a free
  decryptor is ever released.
- **Requests for the ransomware binary or exploit code** — not provided here.
  This repo is purely defensive.
- **Victim identification** — please do not submit issues that include real
  filenames, paths, IP addresses, hostnames or other PII from a victim system.
