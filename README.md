# SDSSA 2026 Group Project — Static Analysis of Suspected Stalkerware Android Applications

**Course:** Static and Dynamic Software Security Analysis (SDSSA), University of Luxembourg, 2026
**Authors:** Shrikant Dineshchandra Nimkar (025639662E), Eris Mustafa (025640773C)
**Project brief:** `SDSSA_Project2026.pdf`

## 1. Project overview

This project investigates three Android APK samples supplied for the 2026 SDSSA group project. The objective is to identify surveillance-capable functionality, examine potential sensitive-data flows, and manually validate selected findings using static analysis.

The investigation includes:

1. APK metadata, permissions, components and API inspection.
2. Automated source-to-sink analysis using FlowDroid.
3. LLM-assisted code-review prompt generation and validation records.
4. Manual inspection using JADX and ApkTool.

### Safety and scope

- APK binaries are not included in this repository.
- Do not install or execute the supplied samples.
- Do not upload samples to public multi-scanner services.
- Follow the sample provider's requirement to keep the original archive encrypted at rest and not redistribute it. The repository's `.gitignore` does not encrypt local files.
- The investigation is static. No runtime execution, dynamic instrumentation or live server communication was performed.
- Tool downloads and environment setup used network access; therefore, the analysis environment should not be described as completely offline.

## 2. Repository structure

```text
.
├── analysis/
│   └── flowdroid/
│       └── stalkerware-sources-sinks.txt
├── docs/
│   └── manual_validation.md
├── report/
│   └── report.md
├── results/
│   ├── custom_static/
│   ├── flowdroid/
│   ├── jadx/
│   ├── llm_audit_v2/
│   ├── llm_audit_v3/
│   ├── metadata/
│   ├── llm_findings.json
│   └── llm_findings.md
├── scripts/
│   ├── apk_inspector.py
│   ├── llm_triage_fixed.py
│   └── llm_triage_v21.py
├── slides/
│   └── slides.md
├── stalkerware_samples_2026/
│   └── README.txt
└── tools/
    ├── apkstatic.py
    ├── dexlib.py
    ├── llm_triage.py
    ├── make_report_pdf.py
    ├── run_analysis.sh
    └── sources_sinks.txt
```

The `tools/` directory contains the earlier custom analysis implementation. The newer analysis work is represented by `scripts/`, `analysis/flowdroid/` and the corresponding result directories.

These are different generations of tooling and should not be treated as one interchangeable pipeline.

## 3. Analysis tools and methodology

| Tool / approach | Purpose | Important limitation |
|---|---|---|
| `scripts/apk_inspector.py` with Androguard | APK metadata, SHA-256, permissions, components, DEX method references and API-category inspection | Pattern-based API census; not a taint-analysis engine |
| FlowDroid 2.15.1 | Android source-to-sink taint analysis using a custom source/sink configuration | Results depend on modelling, call-graph construction, memory and successful analysis completion |
| JADX 1.5.7 | Java-oriented decompilation and manual method inspection | Decompiled methods can contain errors or incomplete output |
| ApkTool 3.0.3 | Manifest, resources and Smali-level inspection | Decompiled output is not proof of runtime execution |
| LLM-assisted review records | Structured prompts and validation/rejection records for selected methods | Prompt generation is not equivalent to model execution or completed model answers |

### Custom APK inspector

The current inspector is `scripts/apk_inspector.py`. It uses Androguard to inspect APK metadata and DEX method references.

Its API categories include messaging, telephony, call logs, contacts, location, audio, camera, content providers, network communication, file access, application inventory, background execution and device-administration controls.

This script is an API and metadata inspection utility. It does not implement interprocedural source-to-sink taint analysis. API matches are indicators for further investigation, not proof of malicious behaviour.

### FlowDroid

FlowDroid 2.15.1 was run separately with the configuration:

`analysis/flowdroid/stalkerware-sources-sinks.txt`

The configuration includes sources for SMS message fields, location coordinates, content-provider queries and cursor values. Network output methods and HTTP execution methods are configured as sinks.

Broad sources such as `Cursor.getString(int)` can match many kinds of database-derived data. A detected source-to-sink connection therefore requires contextual inspection.

### Manual validation

JADX and ApkTool were used to inspect application methods, manifest declarations, components, collection mechanisms, local persistence, background services, command handling and network request construction.

Manual validation establishes what the recovered code implements. It does not establish that the code executed on a device or that a remote server received data.

### LLM-assisted review

The `results/llm_audit_v3/` directory contains three method-level GPT-6 assessments, assessment metadata and a review summary. The assessments document ChatGPT-assisted static code review of selected methods from all three samples.

The review was based on previously inspected JADX/Smali findings and method-level details. It was not a fresh, independent model execution over the complete source code, nor an external API execution. These records document the scope and provenance of the assistance; they should not be interpreted as independently reproducible LLM experiments.

Historical artefacts in `results/llm_audit_v2/`, `results/llm_prompts/` and related directories are retained for traceability. Prompt files are not equivalent to completed model answers. The repository does not independently establish a reproducible Mistral Large execution, so no such execution is claimed.


## 4. Analysis results

### Sample 01 — `pl.lidwin.letmespy`

Manual inspection identified implementation paths for SMS collection, call-log collection, location collection, background operation, remote command handling and microphone recording.

The GCM command-handling path dispatches a recording command to the recording implementation. The recording code writes an audio file and includes a subsequent upload path to the configured service endpoint.

FlowDroid completed and reported one aggregated result containing 14 source entries connected to an HTTP execution sink. Reconstructed paths include database-derived call and location data. Manual inspection provides the context for interpreting the generic cursor sources.

These findings establish surveillance-capable implementation paths, not proof of actual recording or successful transmission.

### Sample 02 — `com.mspy.lite`

Manual inspection identified collection and synchronization handlers for:

- Phone information
- Installed applications
- Call logs
- SMS
- Location
- Contacts

The child-data sender uses Retrofit with the base URL `https://pipe.thd.cc/play/` and the `child/send` endpoint. The code also contains normal and panic-mode location handling.

FlowDroid did not produce a valid completed leak-analysis result for this sample. Several attempts encountered memory exhaustion or data-flow-analysis exceptions. The result is **inconclusive**, not evidence that the application has no sensitive-data flows.

### Sample 03 — `com.lsdroid.cerberus`

Manual inspection identified anti-theft and remote-administration functionality alongside privacy-sensitive capabilities. These include SMS and call-log access, location tracking, audio recording, camera capture, remote commands and launcher-component control.

The code also includes a custom TLS trust manager that accepts server certificates without normal certificate validation in the inspected HTTP methods. This weakens server authentication even though HTTPS is used.

FlowDroid completed and reported one aggregated result with 14 source entries and an HTTP execution sink. The reconstructed path includes configuration-related cursor data. The result should not be interpreted as proof that every listed source reaches that sink.

This sample has dual-use anti-theft characteristics. Its privacy-invasive capabilities warrant scrutiny, but static analysis alone cannot determine whether a particular deployment was consensual.

## 5. Reproduction

### Python environment

The newer APK inspector requires Androguard 4.1.4. From the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install androguard==4.1.4
```

Verify the dependency:

```bash
python -m pip show androguard
```

### Inspect an APK

The inspector accepts one APK per invocation. Use the course-provided APK files locally; they are not included in this repository.

```bash
python scripts/apk_inspector.py /path/to/sample_01.apk -o results/custom_static/androguard/sample_01.json
python scripts/apk_inspector.py /path/to/sample_02.apk -o results/custom_static/androguard/sample_02.json
python scripts/apk_inspector.py /path/to/sample_03.apk -o results/custom_static/androguard/sample_03.json
```

The inspector uses Androguard to extract APK metadata, manifest information and DEX method/API-reference statistics. Its API categories are heuristic classifications of references; they do not establish execution or data transmission. It is not a source-to-sink taint analyser. FlowDroid and manual JADX/Smali inspection provide complementary analysis.


### FlowDroid

FlowDroid 2.15.1 is a separate Java-based tool. Its JAR is not committed to this repository.

The source/sink configuration is:

`analysis/flowdroid/stalkerware-sources-sinks.txt`

The recorded commands, options, logs and XML outputs for completed or attempted experiments are retained under:

`results/flowdroid/`

Sample 02 attempts that terminated with memory or data-flow exceptions must not be reported as successful leak analyses.

### LLM prompt generation

The prompt generators expose these options:

```bash
python scripts/llm_triage_fixed.py --help
python scripts/llm_triage_v21.py --help
```

Both support:

- `--taint-dir`
- `--smali-base`
- `--out-dir`
- `--max-per-sample`
- `--max-code-chars`

They require the corresponding taint JSON and Smali input directories. The scripts generate prompts; they do not themselves execute an external LLM.

### Manual inspection

JADX and ApkTool were used for manual validation. Their versions in the recorded analysis environment were:

- JADX 1.5.7
- ApkTool 3.0.3

The original analysis environment used Ubuntu 24.04.3 in a VS Code Dev Container, Java Temurin 25.0.1 and Python 3.12.3. The Android SDK was mounted from the host at `/opt/android-sdk`.

The FlowDroid JAR and downloaded analysis binaries are not committed. Obtain the matching versions before attempting reproduction.

## 6. Interpreting results and limitations

The investigation distinguishes four evidence levels:

1. **Declared capability:** manifest permissions and components.
2. **Implementation evidence:** code that reads, records, stores or prepares data for transmission.
3. **Automated flow evidence:** a completed static-analysis path from a configured source to a configured sink.
4. **Runtime evidence:** observed execution or network transmission.

This project primarily establishes the first three levels. It does not claim runtime evidence.

Important limitations include obfuscation, decompiler errors, incomplete source/sink models, generic database sources, framework and library abstractions, call-graph imprecision and FlowDroid resource constraints.

A zero-result output from a failed or interrupted analysis must not be interpreted as proof that no sensitive flow exists.

The presence of surveillance-capable features does not, by itself, establish non-consensual use or prove that an application is stalkerware in every deployment.

## 7. Project deliverables

- **Report source:** `report/report.md`
- **Presentation source:** `slides/slides.md`
- **Analysis scripts:** `scripts/` and the retained earlier implementation in `tools/`
- **Results and logs:** `results/`
- **Manual validation notes:** `docs/manual_validation.md`

Generated PDF and PowerPoint deliverables may be maintained separately in the course submission package.

## 8. References

- Original SDSSA 2026 project brief: `SDSSA_Project2026.pdf` (course-provided document).
- FlowDroid: official project and documentation.
- Androguard: official documentation.
- JADX: official project documentation.
- ApkTool: official project documentation.
- Android Developers: Android permissions and platform documentation.
