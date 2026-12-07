# LLM-Assisted Static Code Review — Audit v3

> **Correction (7 December 2026):** the FlowDroid context quoted in §3 for Samples 01 and 03 is corrected in [`ERRATA.md`](ERRATA.md). FlowDroid *does* confirm the `replyConnect()` location flow. The model's findings themselves are unchanged.

**Date:** 2026-12-07  
**Model:** GPT-6  
**Interface:** ChatGPT  
**Assessment type:** LLM-assisted static code review  
**Samples:** 3

## 1. Scope and provenance

This assessment records three method-level reviews based on JADX/Smali implementation findings previously inspected during the SDSSA project.

The assessments were produced in a ChatGPT conversation using GPT-6. They were not generated through an external API, and they were not fresh independent executions over all complete source files.

The historical repository contains Mistral-labelled LLM outputs. Their original model/provider execution could not be independently verified. In addition, the historical Sample 02 prompt requesting `n.a(Cursor)` supplied the constructor `n.<init>(Handler)` instead. Its conclusion was therefore not accepted as reliable evidence for that method.

## 2. Assessment results

| Sample | Method reviewed | Main finding | Interpretation |
|---|---|---|---|
| 01 | `Action.runRecord(String)` | GCM command dispatch can invoke microphone recording; the recording is saved and passed to multipart upload functionality. | Remote surveillance-capable functionality |
| 02 | `n.a(Cursor)` | Call-log records are extracted and persisted through `CallItemDao`; transmission is handled separately by `DataSenderService`. | Sensitive call-history monitoring |
| 03 | `CerberusService.replyConnect()` | Last-known passive location and device-related information are included in an HTTP POST request. | Remote location-reporting functionality in a dual-use anti-theft application |

## 3. Comparison with static analysis and manual inspection

### Sample 01

Manual inspection established the GCM-to-`Action.runRecord` command chain and the subsequent recording upload implementation.

FlowDroid reported one aggregate leak result with 14 source entries and an HTTP execution sink. Its reconstructed paths primarily concern database-derived information. This result should not be presented as independent confirmation of the microphone-recording upload chain.

### Sample 02

Manual inspection established separate call-log and SMS collection implementations. The reviewed call-log method performs extraction and local persistence; network synchronisation is implemented separately.

FlowDroid was inconclusive because analysis attempts encountered memory exhaustion or data-flow exceptions. No valid zero-leak conclusion can be drawn.

The historical LLM prompt mismatch is documented in `sample_02_sensor_n_a_cursor.json`.

### Sample 03

Manual inspection established the passive location lookup, request construction, and HTTP POST implementation in `replyConnect()`.

FlowDroid reported one aggregate result with 14 source entries and an HTTP execution sink. Its reconstructed path concerned configuration backup data; it does not independently confirm the location-reporting path.

The application has dual-use anti-theft and remote-management functionality. The reviewed behaviour alone does not establish malicious intent or absence of consent.

## 4. Limitations

- All assessments are based on static implementation evidence.
- No APK was installed or executed.
- No live server communication was performed.
- Successful data transmission or server receipt was not established.
- LLM conclusions are interpretations, not independent proof of runtime behaviour.
- The assessments do not establish deployment context, user consent, or operator intent.
- The GPT-6 assessments should not be attributed to Mistral or another external provider.

## 5. Audit files

- `metadata.json` — model, date, provenance, and limitations.
- `sample_01_action_runRecord.json` — Sample 01 microphone-recording assessment.
- `sample_02_sensor_n_a_cursor.json` — Sample 02 call-log assessment and historical prompt correction.
- `sample_03_replyConnect.json` — Sample 03 location-reporting assessment.
- `assessment_summary.md` — consolidated results and validation context.
