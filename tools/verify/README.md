# tools/verify: automated re-checks of the report

`verify_findings.py` checks the code-level claims in `report/report.md` and `docs/manual_validation.md` directly against the three course APKs and our FlowDroid output.

It is **static only**. The APKs are opened as ZIP files, and `classes*.dex` and `AndroidManifest.xml` are parsed by `apkread.py`, a small dependency-free DEX and binary-XML reader. Nothing is installed or executed.

```bash
python3 tools/verify/verify_findings.py --apk-dir /path/to/samples --repo . [--json results/verify_run.json]
```

- `--apk-dir` must contain `sample_01.apk`, `sample_02.apk` and `sample_03.apk`.
- The exit code is 0 when every check passes and 1 otherwise.
- Each line prints `PASS`/`FAIL`, the check ID, the claim, and the evidence found.

Check IDs (38 in total) match `docs/findings.json`:

| Group | IDs |
|---|---|
| Identity | `S01-SHA256`, `S02-SHA256`, `S03-SHA256`, `S01-ID`, `S02-ID`, `S03-ID` |
| LetMeSpy | `S01-SMS-IN`, `S01-OBSERVERS`, `S01-UPLOAD`, `S01-RECORD`, `S01-RECORD-UPLOAD`, `S01-HIDE-ICON`, `S01-DIAL-CODE`, `S01-NO-CONTACTS` |
| mSpy Lite | `S02-BASE-URL`, `S02-CP-LINK`, `S02-UPLOADER`, `S02-CALL-LOG`, `S02-PHONE-IDS`, `S02-FOREGROUND`, `S02-NO-ICON-HIDING`, `S02-PANIC-CHILD` |
| Cerberus | `S03-SMS-ABORT`, `S03-HIDE-ICON`, `S03-DIAL-CODE`, `S03-DEVICE-ADMIN`, `S03-ROOT`, `S03-TLS`, `S03-ENDPOINTS`, `S03-SMS-REPLY`, `S03-PUSH-COMMANDS`, `S03-SMS-COMMANDS`, `S03-AUDIO`, `S03-RECENTS` |
| FlowDroid | `FD-S01`, `FD-S02`, `FD-S03` |
| Detection rules | `DET-RULES` (the five concealment rules of report Section 5) |

## Limits

- A `PASS` means the code exists and is wired as described. It does not mean the behaviour was observed at runtime.
- The reader decodes only the instruction details the checks need: strings, method and field references, and a few constants.
