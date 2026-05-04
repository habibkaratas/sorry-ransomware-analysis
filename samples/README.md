# Samples

This directory intentionally does not contain encrypted samples.

Encrypted files — even though they are ciphertext — embed a per-victim
RSA-wrapped key in the first 2057 bytes. Publishing real samples could:

1. Identify the victim (the fixed prefix hash is a per-victim fingerprint)
2. Reveal which files were on a private system at the time of compromise

If you are a researcher and need samples for analysis:

- Submit your own samples to <https://bazaar.abuse.ch/> tagged `sorry`
- Submit to <https://id-ransomware.malwarehunterteam.com> for family confirmation
- Open a GitHub issue if you need to coordinate research access

Synthetic test fixtures may be added here later — they will reproduce the
structural shape (magic + offset markers + ChaCha20-shaped ciphertext) but
contain no real victim data.
