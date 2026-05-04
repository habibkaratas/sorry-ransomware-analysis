# IOC Pack — "Sorry" Ransomware (CVE-2026-41940 cPanel campaign)

**Last updated:** 2026-05-04
**Status:** Static analysis of in-the-wild encrypted samples + public reporting

---

## File-level IOCs (encrypted-file detection)

| Type | Value | Notes |
|---|---|---|
| Extension | `.sorry` (appended to original filename, original extension preserved) | high confidence |
| File magic (offset 0, 16 bytes) | `99 00 00 08 00 21 CA 68 0C BD 7F 19 DB AD 74 DF` | high confidence |
| Fixed prefix length | **2057 bytes (0x809)** identical across every encrypted file from the same victim | high confidence |
| Header tail marker (offset 0x800) | `F4 0B 00 B4 27 00 00 01 00` (last 4 bytes = `0x00010000` LE = 64KB chunk size) | high confidence |
| File footer | `00 00 00 00` (last 4 bytes of every encrypted file) | medium confidence |
| Ciphertext alignment | length is **NOT** a multiple of 16 → stream cipher | confirms ChaCha20 |
| Ciphertext entropy | ~7.95 bits/byte | well-encrypted |

### Sample SHA-256 (this victim)
_Removed for victim privacy. See `iocs/hashes.txt` for the campaign-wide
structural-prefix hash useful for clustering files belonging to the same victim._

---

## Campaign-wide IOCs (from public reporting)

| Type | Value | Source |
|---|---|---|
| CVE | **CVE-2026-41940** — cPanel/WHM auth bypass via session-file CRLF injection (CVSS 9.8) | NVD |
| Affected versions | cPanel & WHM > 11.40, plus WP Squared | Rapid7 |
| Public PoC | `github.com/ynsmroztas/cPanelSniper` | GitHub |
| Encryptor platform | Linux ELF, written in **Go** | BleepingComputer |
| Symmetric cipher | **ChaCha20** | BleepingComputer |
| Asymmetric wrap | **RSA-2048** (per-victim master key encrypted with attacker public key, embedded as 2057-byte prefix in every file) | BleepingComputer |
| Ransom note filename | `README.md` (dropped in every directory the encryptor traversed) | BleepingComputer |
| Negotiation channel | **Tox** (no e-mail / no .onion / no chat panel reported) | BleepingComputer |
| Tox ID (campaign-wide constant) | `3D7889AEC00F2325E1A3FBC0ACA4E521670497F11E47FDE13EADE8FED3144B5EB56D6B198724` | BleepingComputer |
| Compromised IPs (as of report) | ~44,000 (Shadowserver) | BleepingComputer |
| Active exploitation since | ~April 28, 2026 (suspected zero-day usage from Feb 23, 2026) | Rapid7 / Picus |

---

## Initial-access IOCs (cPanel host side)

These should be searched for on the **affected cPanel/WHM Linux server**, not on
an analysis station.

### HTTP request signatures (CRLF injection in session loading)
- Look in `access_log` / `error_log` (typically `/usr/local/cpanel/logs/`,
  `/var/cpanel/logs/`, virtual hosts under `/usr/local/apache/logs/`) for:
  - Cookie or POST bodies containing `%0d%0a` / `%0D%0A` / raw `\r\n` near
    session/login endpoints
  - Requests to `/login/`, `/cpsess*/`, `/json-api/`, `/scripts/` with malformed
    cookies
  - Unusually short authenticated sessions immediately following requests with
    embedded newlines

### Filesystem artefacts to collect

| Path | What to look for |
|---|---|
| `/usr/local/cpanel/var/sessions/*/` and `/var/cpanel/sessions/` | Suspicious session files written via the bypass; mtimes near initial compromise |
| `/tmp`, `/var/tmp`, `/dev/shm` | Dropped Go ELF binary; high-entropy `.text`; `find /tmp /var/tmp /dev/shm -type f -newer <patch_date>` |
| `/home/*/public_html` | Web shells, modified `index.php`, new `.php`/`.pl` files; ransom notes (`README.md`) in every dir |
| `/etc/cron.*`, `/var/spool/cron/`, `/etc/systemd/system/` | Persistence (timer units, cron jobs spawning the encryptor) |
| `~/.ssh/authorized_keys` (root and all `/home/*`) | Attacker-added SSH keys |
| `/var/log/secure`, `/var/log/auth.log`, `/var/log/wtmp` (`last`) | Logins, SSH brute force, sudo escalations |
| `/root/.bash_history`, `/home/*/.bash_history` | Often unset post-compromise; absence is itself a signal |
| `/etc/passwd`, `/etc/shadow` mtime | New accounts created via bypass |
| `auditd` logs if enabled | exec of unknown binaries from `/tmp` |

### Network IOCs to hunt
- Outbound connections from web user (`nobody`, `apache`, cpanel users) to
  non-standard ports — possible C2 or RSA-pubkey fetch
- DNS queries for newly-registered domains during the compromise window
- Tox bootstrap node traffic (UDP, well-known Tox bootstrap IPs) from the server
  itself — extremely unusual on a web host

---

## YARA

See [`yara/sorry_ransomware.yar`](../yara/sorry_ransomware.yar). Primary rule
matches:
1. Magic at offset 0
2. Header tail marker at offset 0x800
3. File size > 2057
4. Null footer at end-of-file

False-positive rate: effectively zero — the 16-byte magic + structural offset
combo is extremely specific.

---

## Decryptability assessment

**Without the attacker's RSA-2048 private key: NOT decryptable.**

Tested for known weakness vectors on the supplied samples:

| Test | Result |
|---|---|
| Keystream/nonce reuse across files (pairwise ct XOR) | ❌ no reuse — entropy 7.4–7.9, printable ratio 33–41% (random) |
| Known-plaintext recovery + cross-file decrypt | ❌ recovered keystream from one file does not decrypt others |
| Embedded plaintext key / weak RNG marker | ❌ none found in 2057-byte prefix |
| Block-cipher padding oracle | ❌ N/A (stream cipher) |

**Recommendation:** treat encrypted files as unrecoverable for now. Preserve them
— if law enforcement seizes the operator's RSA private key (as has happened with
several past campaigns), a free decryptor may be released. Monitor:

- <https://www.nomoreransom.org/>
- <https://id-ransomware.malwarehunterteam.com/>
- CISA advisories on CVE-2026-41940

**Do NOT pay.** Tox-only negotiation provides no recourse, and the
ChaCha20+RSA-2048 implementation is correct, so the operator genuinely controls
decryption.

---

## Containment & recovery checklist (cPanel host)

1. **Patch cPanel/WHM immediately** to the version released on/after 2026-04-28
   that addresses CVE-2026-41940
2. Pull the affected host **off the network** before forensic imaging if not
   already done
3. Image disk before any cleanup (`dd` / `dc3dd`)
4. Rotate **all** credentials: WHM root, every cPanel account, every database
   password, every API token, all SSH keys
5. Audit and remove any unrecognized cPanel accounts, reseller accounts,
   FTP/email accounts
6. Restore from a clean backup taken **before** April 28, 2026 (or earliest
   known-good)
7. Do **not** restore the encrypted webroot back to a patched server until you
   have validated no webshells remain
8. After restore: review `/etc/cpanel/`, `/var/cpanel/`, custom hooks
   (`/usr/local/cpanel/hooks/`) — attackers commonly add hooks for persistence
9. Submit one encrypted sample + the README.md note to ID-Ransomware to confirm
   family and check for any released decryptor

---

## Sources
- [BleepingComputer — Critical cPanel flaw mass-exploited in "Sorry" ransomware attacks](https://www.bleepingcomputer.com/news/security/critrical-cpanel-flaw-mass-exploited-in-sorry-ransomware-attacks/)
- [NVD — CVE-2026-41940](https://nvd.nist.gov/vuln/detail/CVE-2026-41940)
- [Rapid7 — ETR: CVE-2026-41940 cPanel & WHM Authentication Bypass](https://www.rapid7.com/blog/post/etr-cve-2026-41940-cpanel-whm-authentication-bypass/)
- [watchTowr Labs — The Internet Is Falling Down](https://labs.watchtowr.com/the-internet-is-falling-down-falling-down-falling-down-cpanel-whm-authentication-bypass-cve-2026-41940/)
- [Picus Security — CVE-2026-41940 Explained: 1.5M servers affected](https://www.picussecurity.com/resource/blog/cve-2026-41940-explained-cpanel-whm-authentication-bypass-hit-1-5m-servers)
- [CISA Known Exploited Vulnerabilities Catalog — CVE-2026-41940](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-41940)
- [Public PoC — ynsmroztas/cPanelSniper](https://github.com/ynsmroztas/cPanelSniper)
