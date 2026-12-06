# SDSSA 2026 Group Project — Static Analysis of Suspected Stalkerware Android Apps

**Course:** Static and Dynamic Software Security Analysis (SDSSA), University of Luxembourg, 2026
**Authors:** Shrikant Dineshchandra Nimkar (025639662E), Eris Mustafa (025640773C)
**Project brief:** `SDSSA_Project2026.pdf` (Prof. Jacques Klein & Elouan Rigaut)

> **Safety note:** the three APK samples (`sample_01.apk`, `sample_02.apk`,
> `sample_03.apk`, distributed in `stalkerware_samples_2026_PASSWD_infected.zip`,
> password `infected`) are **intentionally NOT committed to this repository**.
> The sample README forbids redistribution and upload to public multi-scanner
> services. All analysis was performed locally in an offline sandbox; the apps
> were never installed or executed.

## Repository layout

```
tools/            analysis tooling (dependency-free Python)
  dexlib.py         DEX + binary-AXML parser, smali-style disassembler
  apkstatic.py      pipeline: manifest / strings / IoCs / API census / taint / disasm
  sources_sinks.txt FlowDroid-style source & sink configuration (documented)
  llm_triage.py     LLM-assisted triage of findings (prompts + answers kept for audit)
  run_analysis.sh   runs the whole pipeline on the three samples
  make_report_pdf.py renders report.md to report.pdf (embedded LiberationSerif TTF, stdlib only)
results/          machine-readable results per sample (manifest, IoCs, taint, smali, LLM)
report/           project report: report.md (Markdown source) + report.pdf
slides/           10-minute presentation: slides.md + slides.pptx
docs/             methodology notes, tool configurations, limitations
```

## Tools used (Section 2 of the brief)

| Tool | LLM? | Role |
|---|---|---|
| `tools/apkstatic.py` (custom DEX/AXML parser + source/sink taint tracker, sources & sinks configured in `tools/sources_sinks.txt`, modelled on FlowDroid's default source/sink categories) | no | automated static analysis: manifest/permissions, IoC extraction, API census, taint flows, full smali-style disassembly |
| `tools/llm_triage.py` + Mistral Large (via Le Chat) | yes | LLM-assisted triage/classification of the flagged methods and hardcoded indicators; every prompt and every model answer is stored under `results/` for auditability |

Manual inspection and validation (Section 3) was done on the smali-style
disassembly produced by `apkstatic.py disasm` (the analysis sandbox had no JVM,
so JADX/ApkTool could not be installed; the custom disassembler produces the
same DEX-level view ApkTool's smali output provides). Key findings were
verified by reading the disassembled methods directly — see
`docs/manual_validation.md`.

## Reproduce

Linux / macOS / Git Bash:

```bash
# place the three APKs in samples/ (not committed), then:
bash tools/run_analysis.sh samples results
python3 tools/llm_triage.py prepare results results/llm_prompts
# answer each prompt with the LLM, save answers to results/llm_answers/
python3 tools/llm_triage.py merge results/llm_answers results/llm_findings.md results/llm_findings.json
# render the report PDF (needs the LiberationSerif TTFs, see note below):
python3 tools/make_report_pdf.py report/report.md report/report.pdf
```

Windows PowerShell (`python3` is `python` on Windows; `run_analysis.sh` needs Git Bash or WSL):

```powershell
# place the three APKs in samples\ (not committed), then:
bash tools\run_analysis.sh samples results
python tools\llm_triage.py prepare results results\llm_prompts
# answer each prompt with the LLM, save answers to results\llm_answers\
python tools\llm_triage.py merge results\llm_answers results\llm_findings.md results\llm_findings.json
# render the report PDF; first point SDSSA_FONT_DIR at a folder with the LiberationSerif TTFs:
$env:SDSSA_FONT_DIR = "C:\path\to\fonts"
python tools\make_report_pdf.py report\report.md report\report.pdf
```

Note: `make_report_pdf.py` embeds the LiberationSerif TTFs into the PDF. On any system, set the `SDSSA_FONT_DIR` environment variable to a folder containing `LiberationSerif-*.ttf` (or keep them in `tools/fonts/`).

## Deliverables

- Report (max. 6 content pages): `report/report.pdf` (source: `report/report.md`)
- Presentation (10 min): `slides/slides.pptx` (source: `slides/slides.md`)
- Source code & results: this repository

Binary deliverables (PDF/PPTX) live in the course submission folder on the
authors' machines; add them to this repo manually if a fully binary copy is
desired.
