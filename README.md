# SDSSA 2026 Group Project: Static Analysis of Suspected Stalkerware Android Applications

**Course:** Static and Dynamic Software Security Analysis (SDSSA), University of Luxembourg, Winter 2026  
**Authors:** Shrikant Dineshchandra Nimkar (025639662E), Eris Mustafa (025640773C)  
**Deliverables:** [`report/report.pdf`](report/report.pdf) (6 pages) · [`presentation/SDSSA_Final_Presentation.pptx`](presentation/SDSSA_Final_Presentation.pptx) (12 slides, 10 minutes, 15 December 2026)

## 1. Overview

We statically analysed three Android APKs from the course sample pack. They turned out to be **LetMeSpy**, **mSpy Lite** and **Cerberus**. We combined four techniques:

1. our own API and manifest tooling
2. FlowDroid taint analysis
3. an LLM-assisted method review
4. manual reverse engineering with JADX and ApkTool

All three apps collect and upload SMS, call logs and location. What separates them is **concealment**:

- LetMeSpy and Cerberus can hide their launcher icon and be reopened with a secret dial code.
- Cerberus also suppresses its own command SMS and accepts any TLS certificate.
- The mSpy Lite build we examined runs openly, with a foreground notification.

### Safety and scope

- APK binaries and sample archives are **not** stored in this public repository: the sample provider forbids redistribution (`stalkerware_samples_2026/README.txt`), and `.gitignore` blocks `*.apk`. Obtain the samples from the course, keep them outside Git tracking, and do not install or execute them.
- Do not upload the samples to public multi-scanner services.
- The sample provider requires the archive to be encrypted at rest and not redistributed. `.gitignore` does not encrypt anything.
- The analysis is static only. No app was executed, and no vendor server was contacted. Setting up the tools did use network access, so the environment was not fully offline.

## 2. Repository structure

```text
.
├── analysis/flowdroid/stalkerware-sources-sinks.txt   FlowDroid sources and sinks (7 sources, 6 sinks)
├── docs/
│   ├── manual_validation.md                           manual reverse-engineering notes
│   ├── project_knowledge.md                           consolidated, evidence-linked project knowledge
│   └── findings.json                                  machine-readable claims, evidence and check IDs
├── presentation/SDSSA_Final_Presentation.pptx         final slide deck
├── report/
│   ├── report.md                                      report source (Markdown)
│   ├── report.pdf                                     submitted report
│   └── build/                                         Pandoc template and filter used to build the PDF
├── results/
│   ├── custom_static/androguard/  Androguard inspector output (one JSON per sample)
│   ├── flowdroid/        FlowDroid logs and XML (app1, app3 completed; app2_* attempts failed)
│   ├── sample_0X/        output of tools/apkstatic.py: API census, IoCs, manifest, single-method taint
│   ├── metadata/         ApkTool manifest decoding log
│   ├── llm_prompts/      generated prompts, including the Smali code of each method
│   ├── llm_answers/      earlier answers labelled Mistral Large (provenance not verifiable)
│   ├── llm_findings.*    summary of those earlier answers
│   └── llm_audit_v3/     GPT-6 review of three key methods, plus ERRATA.md
├── scripts/              Androguard inspector and LLM prompt generators
├── slides/slides.md      text outline of the deck with speaker notes
├── stalkerware_samples_2026/  sample-provider safety rules (README.txt) and handling notice (README.md); no APKs
└── tools/
    ├── verify/           verify_findings.py: re-checks every code-level claim against the APKs (38 checks)
    └── …                 first-generation tooling (apkstatic.py, dexlib.py, llm_triage.py, report renderers)
```

`tools/` holds our first-generation analysis code. `scripts/` and `analysis/flowdroid/` are the later work. They are different generations of tooling, not one pipeline.

## 3. Methods

| Tool | Purpose | Main limitation |
|---|---|---|
| `tools/apkstatic.py` | DEX and manifest parsing, API census, string/IoC extraction, taint within single methods | Cannot follow data across methods: it found 0 flows in LetMeSpy |
| `scripts/apk_inspector.py` (Androguard 4.1.4) | Metadata, permissions, components, API categories (`results/custom_static/androguard/`) | API matches are leads, not evidence |
| `tools/verify/verify_findings.py` | Re-checks every code-level claim in the report against the APKs (no execution) | Checks presence of code, not runtime behaviour |
| FlowDroid 2.15.1 | Taint analysis across methods with our own source/sink file | Limited by memory and by the sink model (no `SmsManager`, OkHttp or Retrofit sinks) |
| JADX 1.5.7, ApkTool 3.0.3 | Manual validation of every lead | Decompiler output can be wrong |
| GPT-6 (ChatGPT) | Review of `Action.runRecord`, `n.a(Cursor)`, `CerberusService.replyConnect` | Worked from our notes, not complete source; treated as a consistency check only |

We keep four levels of evidence apart:

1. **declared** (manifest)
2. **implemented** (a code path)
3. **modelled flow** (a FlowDroid path)
4. **observed** (runtime)

This project reaches level 3 at most.

## 4. Results in brief

| | LetMeSpy (`pl.lidwin.letmespy` 1.05) | mSpy Lite (`com.mspy.lite` 1.4.2) | Cerberus (`com.lsdroid.cerberus` 2.3) |
|---|---|---|---|
| Collected | SMS (in/out), call log, location; 60 s microphone recording on GCM push | Phone IDs, apps, calls, SMS, location, contacts | SMS/call logs, location, audio, photos, video (on command) |
| Upload | HTTPS POST to `letmespy.com/api/` | Retrofit to `pipe.thd.cc/play/` → `child/send` | HTTPS POST to `cerberusapp.com/comm/*.php`, plus SMS replies |
| Commands | GCM: `record`, `volume` | Firebase: pairing, wake-up, unlink, stop panic (panic is started by the child) | SMS (`CERBERUS <password> <cmd>`, 19 commands) and C2DM (24 commands), incl. lock and wipe |
| Concealment | `hideIcon()`, dial `123456#` to reopen, recording saved as `failure_dump.dbx` | None found; foreground notification, runtime permission prompts | `hide()`, dial `23723787` to reopen, command SMS suppressed (Android < 4.4), device admin |
| Transport | Default | Default | `FakeTrustManager` accepts any certificate |
| FlowDroid | 1 result, 14 sources (12 database reads of SMS/calls/location, 2 login fields) | Inconclusive: out of memory at 4.3 GB and 7.5 GB; only 2 sink call sites matched | 1 result, 14 sources (6 location incl. `replyConnect()`, 5 SMS/call-log reads, 3 setup contact) |

`cp.mspyonline.com` appears in mSpy Lite only as a link to the web control panel from the parent interface. It is not the upload endpoint.

The report's appendices map these capabilities to MITRE ATT&CK for Mobile (Appendix A) and list network and on-device indicators (Appendix B).

## 5. Reproduction

**Androguard inspector** (one APK per call):

```bash
python3 -m venv .venv && source .venv/bin/activate
python -m pip install androguard==4.1.4
python scripts/apk_inspector.py /path/to/sample_01.apk -o results/custom_static/androguard/sample_01.json
```

**Verify the report's claims** (no dependencies beyond Python 3; nothing is executed):

```bash
python3 tools/verify/verify_findings.py --apk-dir /path/to/samples --repo .
```

All 38 checks passed on 7 December 2026. Check IDs match `docs/findings.json`.

**FlowDroid 2.15.1** (JAR not committed): use `analysis/flowdroid/stalkerware-sources-sinks.txt`. Logs from every completed and failed run are in `results/flowdroid/`. The sample 02 runs that stopped on memory limits or exceptions must not be reported as zero-leak results.

**LLM prompt generation:** `scripts/llm_triage_fixed.py` and `scripts/llm_triage_v21.py` generate prompts (`--taint-dir`, `--smali-base`, `--out-dir`, `--max-per-sample`, `--max-code-chars`). They do not call a model.

**Report PDF:** see [`report/build/README.md`](report/build/README.md). In short, Pandoc with XeLaTeX:

```bash
cd report
pandoc report.md --from markdown+autolink_bare_uris --lua-filter build/report-filter.lua \
  --template build/report-template.tex --pdf-engine=xelatex -o report.pdf
```

**Environment:** Ubuntu 24.04.3 Dev Container, Python 3.12.3, Java Temurin 25.0.1, Android SDK mounted at `/opt/android-sdk`, JADX 1.5.7, ApkTool 3.0.3.

## 6. Limitations

- FlowDroid results depend on the source/sink model, the call graph and memory. One sample did not complete.
- `Cursor.getString` is a broad source, so each hit needs manual context.
- Databases, networking libraries and file uploads break or bypass taint tracking.
- Some behaviour depends on the device (Android version, root), which static analysis cannot settle.
- A failed or interrupted analysis that reports 0 leaks is not evidence that no flow exists.
- Surveillance-capable features do not by themselves prove that a particular installation is non-consensual.

## 7. References

See the reference list in [`report/report.md`](report/report.md).
