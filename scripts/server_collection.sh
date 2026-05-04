#!/bin/bash
# Forensic artefact collection for Sorry-ransomware / CVE-2026-41940 cPanel compromise.
#
# RUN ON THE COMPROMISED Linux/cPanel HOST (after taking a disk image, ideally
# read-only). This script ONLY READS — it never modifies, deletes, or kills
# processes.
#
# Output: a single tarball under /root/sorry_ir_<hostname>_<date>.tar.gz
# Move the tarball to your analysis station via scp before anything else.
#
# https://github.com/habibkaratas/sorry-ransomware-analysis

set -u
OUT="/root/sorry_ir_$(hostname)_$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"/{logs,fs,proc,net,cpanel,users,binaries}

ts() { date -u +"%Y-%m-%dT%H:%M:%SZ"; }
log() { echo "[$(ts)] $*" | tee -a "$OUT/collection.log"; }

log "Collection started — host=$(hostname) kernel=$(uname -r)"

# 1. Find ransom notes & .sorry files
log "[1/9] Searching for README.md ransom notes and .sorry files"
find / -xdev -type f -name 'README.md' 2>/dev/null | head -200 > "$OUT/fs/readme_md.txt"
find / -xdev -type f -name '*.sorry' 2>/dev/null | head -1000 > "$OUT/fs/sorry_files.txt"
first_readme="$(head -1 "$OUT/fs/readme_md.txt")"
[ -n "$first_readme" ] && cp -- "$first_readme" "$OUT/fs/sample_README.md" 2>/dev/null

# 2. Recently modified files (encryption / drop window)
log "[2/9] Recent file modifications under web roots, /tmp, /var/tmp, /dev/shm"
for d in /home /var/www /usr/local/apache/htdocs /tmp /var/tmp /dev/shm /opt; do
    [ -d "$d" ] || continue
    find "$d" -xdev -type f -mtime -14 -printf '%TY-%Tm-%TdT%TH:%TM:%TS %s %p\n' 2>/dev/null \
        >> "$OUT/fs/recent_modifications.txt"
done

# 3. cPanel session files & logs (CVE-2026-41940 evidence)
log "[3/9] cPanel session files & logs"
for d in /usr/local/cpanel/var/sessions /var/cpanel/sessions /usr/local/cpanel/logs \
         /var/cpanel/logs /usr/local/apache/logs; do
    [ -d "$d" ] || continue
    safe="$(echo "$d" | tr '/' '_')"
    tar --warning=no-file-changed -czf "$OUT/cpanel/$safe.tar.gz" "$d" 2>>"$OUT/collection.log"
done

# 4. CRLF-injection signature scan in web logs
log "[4/9] Scanning web logs for CRLF injection (%0d%0a / %0D%0A)"
for L in /usr/local/apache/logs/*log /var/log/apache2/*log /var/log/nginx/*log /home/*/access-logs/*; do
    [ -f "$L" ] || continue
    grep -aE '%0[dD]%0[aA]|cpsess[a-z0-9]{8,}' "$L" 2>/dev/null \
        >> "$OUT/logs/crlf_signatures.txt"
done

# 5. System logs
log "[5/9] System auth/audit/journal logs"
for L in /var/log/secure /var/log/auth.log /var/log/messages /var/log/syslog \
         /var/log/cron /var/log/wtmp /var/log/btmp /var/log/lastlog \
         /var/log/audit/audit.log; do
    [ -e "$L" ] && cp -a "$L" "$OUT/logs/" 2>>"$OUT/collection.log"
done
last -Fwx > "$OUT/logs/last.txt" 2>/dev/null
lastlog  > "$OUT/logs/lastlog.txt" 2>/dev/null
journalctl --no-pager --since "30 days ago" > "$OUT/logs/journalctl_30d.txt" 2>/dev/null

# 6. Persistence
log "[6/9] Persistence: cron, systemd, ssh keys, cpanel hooks"
crontab -l > "$OUT/proc/root_crontab.txt" 2>/dev/null
for U in $(cut -d: -f1 /etc/passwd); do
    crontab -u "$U" -l > "$OUT/proc/cron_$U.txt" 2>/dev/null
done
cp -a /etc/cron* /etc/anacrontab "$OUT/proc/" 2>/dev/null
cp -a /var/spool/cron "$OUT/proc/spool_cron" 2>/dev/null
ls -laR /etc/systemd/system /etc/systemd/user /usr/lib/systemd/system 2>/dev/null \
    > "$OUT/proc/systemd_listing.txt"
find /etc/systemd /usr/lib/systemd \( -name '*.timer' -o -name '*.service' \) \
    -newer /etc/issue 2>/dev/null > "$OUT/proc/systemd_recent.txt"
for k in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
    [ -f "$k" ] && { echo "=== $k ==="; cat "$k"; } >> "$OUT/users/authorized_keys.txt"
done
ls -la /usr/local/cpanel/hooks/ 2>/dev/null > "$OUT/cpanel/hooks_listing.txt"

# 7. Live process & network state
log "[7/9] Live process / network snapshot"
ps auxfwwe   > "$OUT/proc/ps_auxfwwe.txt" 2>/dev/null
ss -tunap    > "$OUT/net/ss_tunap.txt"    2>/dev/null
ss -tunlp    > "$OUT/net/ss_tunlp.txt"    2>/dev/null
netstat -tunap > "$OUT/net/netstat.txt"   2>/dev/null
ip a         > "$OUT/net/ip_a.txt"        2>/dev/null
ip route     > "$OUT/net/ip_route.txt"    2>/dev/null
iptables-save > "$OUT/net/iptables.txt"   2>/dev/null
ls -la /proc/*/exe 2>/dev/null | grep -E '/tmp|/var/tmp|/dev/shm|deleted' \
    > "$OUT/proc/suspicious_exe_links.txt"

# 8. Suspicious binaries from common drop dirs
log "[8/9] Copy ELF files from /tmp /var/tmp /dev/shm (<50MB)"
for d in /tmp /var/tmp /dev/shm; do
    [ -d "$d" ] || continue
    find "$d" -xdev -type f -size -50M 2>/dev/null | while read -r f; do
        head -c4 "$f" 2>/dev/null | grep -q $'\x7fELF' && cp -a "$f" "$OUT/binaries/" 2>/dev/null
    done
done
( cd "$OUT/binaries" && sha256sum ./* > sha256sums.txt 2>/dev/null )

# 9. cPanel + system version fingerprint
log "[9/9] Version fingerprint"
{
    echo "=== /etc/redhat-release / /etc/os-release ==="
    cat /etc/redhat-release /etc/os-release 2>/dev/null
    echo
    echo "=== /usr/local/cpanel/cpanel -V ==="
    /usr/local/cpanel/cpanel -V 2>/dev/null
    echo
    echo "=== rpm -qa | grep -i cpanel ==="
    rpm -qa 2>/dev/null | grep -i cpanel
} > "$OUT/cpanel/version_fingerprint.txt"

# Final tarball
log "Packaging into $OUT.tar.gz"
tar -czf "$OUT.tar.gz" -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>>"$OUT/collection.log"
sha256sum "$OUT.tar.gz" > "$OUT.tar.gz.sha256"

log "DONE. Transfer to analysis station:"
echo "  scp root@<host>:$OUT.tar.gz ./"
echo "  scp root@<host>:$OUT.tar.gz.sha256 ./"
