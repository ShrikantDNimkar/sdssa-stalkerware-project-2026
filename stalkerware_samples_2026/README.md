# Stalkerware Samples 2026

## WARNING: Research and educational use only

The three Android APKs analysed in this project are potentially harmful software. They were supplied by the course for the Static and Dynamic Software Security Analysis (SDSSA) project.

**Private course repository only — do not redistribute.** The sample provider's rules (`README.txt` in this folder) forbid public redistribution or uploading to online scanners. The APKs are stored here strictly for private academic evaluation and must not be published. Point the tools at this folder, for example:

```bash
python3 tools/verify/verify_findings.py --apk-dir /path/to/samples --repo .
```

**DO NOT install, execute or run these applications** on personal devices, production systems, or devices belonging to other people.

- Handle all samples with caution, in an isolated research environment.
- Do not use them to monitor, track or collect information from anyone.
- Do not upload them to public multi-scanner services.
- Comply with applicable laws, institutional policies and ethical requirements.

## Sample identities

| File | App | SHA-256 |
|---|---|---|
| `sample_01.apk` | LetMeSpy (`pl.lidwin.letmespy` 1.05) | `26deed22f8f2b611a1aeb2abb03d65fde6a31674abbcf09a9d19a85a1b91bbca` |
| `sample_02.apk` | mSpy Lite (`com.mspy.lite` 1.4.2) | `2f3a354527bc832ccbaae4ab3c1ac71559b3df284873e0a91f90278bdb765d3b` |
| `sample_03.apk` | Cerberus (`com.lsdroid.cerberus` 2.3) | `0a3f396289d0e43afa4bfe5954e99e66e3f4cb4f0454b6105c72b37a67067d08` |

Use the hashes to confirm that you have the same files before re-running any analysis.
