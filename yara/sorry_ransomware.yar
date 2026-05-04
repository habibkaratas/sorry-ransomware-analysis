/*
    YARA rules for the "Sorry" ransomware (.sorry extension)
    Initial-access: CVE-2026-41940 (cPanel/WHM auth bypass)
    Date  : 2026-05-04
    Author: habibkaratas
    Source: https://github.com/habibkaratas/sorry-ransomware-analysis

    Confidence: HIGH for Sorry_Ransomware_Encrypted_File — the magic + offset
    combo is structurally extremely specific. Tested against 4 in-the-wild
    samples; no known false positives.
*/

rule Sorry_Ransomware_Encrypted_File
{
    meta:
        description  = "Detects files encrypted by the 'Sorry' ransomware (CVE-2026-41940 campaign)"
        author       = "habibkaratas"
        date         = "2026-05-04"
        family       = "Sorry"
        severity     = "critical"
        reference    = "https://www.bleepingcomputer.com/news/security/critrical-cpanel-flaw-mass-exploited-in-sorry-ransomware-attacks/"
        cve          = "CVE-2026-41940"
        repo         = "https://github.com/habibkaratas/sorry-ransomware-analysis"

    strings:
        // 16-byte file magic at offset 0
        $magic_header = {
            99 00 00 08 00 21 CA 68
            0C BD 7F 19 DB AD 74 DF
        }

        // 9-byte structural marker at offset 0x800 (end of fixed RSA-wrapped key blob)
        // Trailing u32 LE 0x00010000 = 65536 = 64KB intermittent-encryption chunk size
        $hdr_tail_marker = { F4 0B 00 B4 27 00 00 01 00 }

        // 4-byte null footer at end of every encrypted file
        $null_footer = { 00 00 00 00 }

    condition:
        $magic_header at 0
        and $hdr_tail_marker at 0x800
        and filesize > 2057
        and $null_footer at (filesize - 4)
}

rule Sorry_Ransomware_Note_README
{
    meta:
        description = "Detects the README.md ransom note dropped by Sorry ransomware (Tox-based negotiation)"
        author      = "habibkaratas"
        date        = "2026-05-04"
        family      = "Sorry"
        severity    = "high"
        tox_id      = "3D7889AEC00F2325E1A3FBC0ACA4E521670497F11E47FDE13EADE8FED3144B5EB56D6B198724"
        repo        = "https://github.com/habibkaratas/sorry-ransomware-analysis"

    strings:
        // Hardcoded campaign-wide Tox ID — strongest IOC for the ransom note
        $tox = "3D7889AEC00F2325E1A3FBC0ACA4E521670497F11E47FDE13EADE8FED3144B5EB56D6B198724" ascii nocase

        // Lower-confidence keyword combo
        $kw1 = "Tox"     ascii nocase
        $kw2 = ".sorry"  ascii nocase
        $kw3 = "decrypt" ascii nocase

    condition:
        $tox or (2 of ($kw1, $kw2, $kw3) and filesize < 64KB)
}
