# Contributing

## What's welcome

- Additional encrypted-file SHA-256 hashes (campaign-wide; **no** victim PII)
- Translations of the analysis docs
- Improvements to YARA rules — please include the SHA-256 of files used to test
- Cleaner / more portable forensic scripts (BSD/Solaris support, `bash 3.x` compat, etc.)
- New IOCs from public reporting (cite the source)
- Bug reports for the scripts (`scripts/*`)

## What is NOT accepted

- Real victim filenames, paths, hostnames, IPs, or original-content excerpts
- The ransomware binary or any exploit tooling for CVE-2026-41940
- Decryption attempts (the cipher is sound)
- Anything that pivots from defense to offense

## Process

1. Fork the repo
2. Create a topic branch
3. Open a PR against `main`
4. Reference any external sources in the PR description
5. CI must pass (YARA syntax validation runs on every PR touching `yara/`)

## Style

- Python: stdlib only, Python 3.8+ compatible
- Shell: POSIX where possible, target `bash` 4.x
- YARA: include `meta:` block with at least `description`, `author`, `date`, `family`
