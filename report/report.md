# Static Analysis of Suspected Stalkerware Android Applications

**Shrikant Dineshchandra Nimkar (025639662E)** and **Eris Mustafa (025640773C)**

Course: Static and Dynamic Software Security Analysis (SDSSA), University of Luxembourg, Winter 2026
Project report, 7 December 2026

---

## 1. Introduction and Stalkerware Background

Stalkerware is software that enables a person to monitor another person's device without their knowledge or meaningful consent [1], [2]. It can expose text messages, call logs, contacts, location, microphone recordings, camera data and other personal information. The collected information may be stored locally and transmitted to a remote service.

Stalkerware differs from legitimate parental-control and device-management applications primarily in transparency, purpose and consent. Such legitimate applications generally disclose their monitoring capabilities and intended use, whereas stalkerware is associated with concealed or non-consensual surveillance [1], [9]. However, their technical capabilities can overlap, making classification based solely on permissions or API usage unreliable.

**Privacy implications.** Access to private communications, location and media can expose sensitive personal information and create risks of coercion, harassment and intimate-partner abuse [1], [3], [4]. Under the GDPR, processing personal data requires an applicable legal basis and compliance with transparency and other data-protection obligations [10]. Whether a particular monitoring deployment is lawful depends on its circumstances.

**Detection challenges.** Monitoring applications may request permissions also used by legitimate applications, including `READ_SMS` and `ACCESS_FINE_LOCATION` [8]. Obfuscation, background services, remote commands, launcher-component changes and network-library abstractions can complicate static inspection. Research has also documented stalkerware evasion techniques [4]. Consequently, detection requires examining how capabilities are implemented and connected, rather than treating permissions as proof of malicious behaviour.

## 2. Materials and Methods

### Samples and safety handling

Three password-protected APK samples were supplied for the course project. The samples were analysed without installing or executing them and were not uploaded to public multi-scanner services. APK binaries are excluded from the project repository and are not redistributed.

The SHA-256 hashes identify the analysed files:

| Sample | Size (bytes) | SHA-256 (first 16 hex) | Package |
|---|---:|---|---|
| sample_01.apk | 1,075,893 | `26deed22f8f2b611` | `pl.lidwin.letmespy` |
| sample_02.apk | 5,163,861 | `2f3a354527bc832c` | `com.mspy.lite` |
| sample_03.apk | 784,549 | `0a3f396289d0e43a` | `com.lsdroid.cerberus` |

### Static analysis tools

The analysis used complementary approaches rather than one combined pipeline.

**1. Androguard-based APK inspector.** The custom script `scripts/apk_inspector.py`, using Androguard 4.1.4, extracts APK metadata, SHA-256, permissions, components, DEX method references and API-category matches. Categories include SMS, telephony, call logs, contacts, location, audio, camera, content-provider access, networking, file operations, application inventory and background execution. This is a metadata and API-inspection utility, not a taint-analysis engine. API matches require manual interpretation.

**2. FlowDroid 2.15.1.** FlowDroid was executed separately with the custom configuration `analysis/flowdroid/stalkerware-sources-sinks.txt`. The configuration models SMS message fields, location coordinates, content-provider queries and cursor values as sources, and network output and HTTP execution methods as sinks. In particular, `Cursor.getString(int)` is a broad source: it can represent many database values and does not independently identify their original provider. FlowDroid's reconstructed paths therefore require contextual validation [5].

**3. Manual reverse engineering.** JADX 1.5.7 and ApkTool 3.0.3 were used to inspect manifests, components, decompiled Java and Smali methods. Selected collection, persistence, command-handling and network-request implementations were examined to validate automated findings.

**4. LLM-assisted review.** GPT-6 through ChatGPT was used for method-level security review of three representative implementations: `Action.runRecord(String)` in Sample 01, `n.a(Cursor)` in Sample 02 and `CerberusService.replyConnect()` in Sample 03. The assessments examined data collection, local persistence, transmission mechanisms and security implications. They were based on JADX/Smali findings previously inspected during the project, rather than fresh independent model executions over complete source files. The assessment records, model provenance, findings and limitations are retained under `results/llm_audit_v3/`. Historical Mistral-labelled outputs under `results/llm_audit_v2/` were retained for traceability, but their original model execution could not be independently verified.

### Environment and procedure

The recorded analysis environment used Ubuntu 24.04.3 in a VS Code Dev Container, Python 3.12.3, Java Temurin 25.0.1 and the mounted Android SDK. JADX, ApkTool and FlowDroid were installed separately.

For each sample, metadata and API usage were inspected, FlowDroid was attempted with the documented source/sink configuration, and selected findings were checked against recovered application code. Logs and XML outputs are retained under `results/`. The experiments were static; no runtime behaviour or live server communication was observed.

## 3. Results: Static Analysis of the Three Samples

### Sample 01 — LetMeSpy (`pl.lidwin.letmespy`)

The manifest declares permissions including `READ_SMS`, `READ_CALL_LOG`, `READ_CONTACTS`, `RECORD_AUDIO` and location access. Manual inspection confirmed implementation paths for incoming SMS collection through `SmsIn.onReceive`, outgoing SMS observation through `SmsOut`, call-log queries through `CallOutIn`, and location collection through the location components. Records are stored in the application's local SQLite database.

The background `LMSService` registers content observers and schedules collection and transmission tasks. The `Sender` class prepares message, call-log and location data for HTTP POST requests to the configured `letmespy.com` API.

A separate command path receives GCM messages through `PushReceiver`, dispatches them through `Action.runAction`, and invokes `Action.runRecord` for a recording command. The recording implementation uses `MediaRecorder`, writes an audio file and includes a subsequent multipart file-upload path.

FlowDroid completed and reported **one aggregated result with 14 source entries** connected to an HTTP execution sink. Reconstructed paths include database-derived call and location data. The generic cursor source requires manual inspection to establish the underlying data context. The FlowDroid result and source code demonstrate implementation-level paths, not successful runtime transmission.

### Sample 02 — mSpy Lite (`com.mspy.lite`)

The application contains child-side collection and synchronization handlers for six categories:

- Phone information, including device and SIM-related information
- Installed applications
- Call logs
- SMS
- Location
- Contacts

The `DataSenderService` coordinates data handlers and batches records for transmission. The inspected Retrofit client uses the base URL `https://pipe.thd.cc/play/` and sends child data through the `child/send` endpoint. The application also implements normal and panic-mode location handling, with different update intervals and separate panic-location processing.

FlowDroid did **not** produce a valid completed leak-analysis result for this sample. Several attempts encountered memory exhaustion or data-flow-analysis exceptions, including failures during component-wise processing. These results are inconclusive; zero reported leaks from these failed analyses cannot be interpreted as evidence that no sensitive flows exist.

Manual inspection therefore provides the principal implementation evidence for this sample's collection and synchronization functionality.

### Sample 03 — Cerberus (`com.lsdroid.cerberus`)

Cerberus combines anti-theft and remote-administration functionality with privacy-sensitive capabilities. The inspected code includes SMS and call-log access, location tracking, audio recording, camera capture, remote commands and launcher-component control.

Remote commands can be received through C2DM or authorised SMS command messages. `CerberusService` dispatches operations including location reporting, media capture, device locking and remote wipe. The code includes recording and media-upload implementations. `SmsReceiver.abortBroadcast()` attempts to abort SMS broadcast propagation; this alone does not establish that all incoming messages are hidden from the device user.

The inspected HTTP methods use a custom TLS trust manager whose certificate-validation methods accept server certificates without normal validation. HTTPS is used, but server authentication is weakened in these methods.

FlowDroid completed and reported **one aggregated result with 14 source entries** and an HTTP execution sink. The reconstructed path includes configuration-related cursor data. The result does not establish that every listed source reaches that sink.

Cerberus has a dual-use anti-theft character. Its privacy-invasive capabilities warrant scrutiny, but the code alone cannot establish whether a particular deployment was consensual.

### Comparison

| Capability / finding | Sample 01 | Sample 02 | Sample 03 |
|---|---|---|---|
| SMS collection | Confirmed in code | Confirmed in code | Confirmed in code |
| Call-log collection | Confirmed in code | Confirmed in code | Confirmed in code |
| Location functionality | Confirmed in code | Confirmed in code | Confirmed in code |
| Audio recording implementation | Confirmed in code | Not established by inspected evidence | Confirmed in code |
| Camera capture implementation | Not established by inspected evidence | Not established by inspected evidence | Confirmed in code |
| Remote command functionality | GCM command path | Push and panic workflows | C2DM and SMS command paths |
| FlowDroid outcome | One aggregated result | Inconclusive | One aggregated result |

All three samples contain surveillance-capable functionality. The nature and extent of their implementation differ, and static analysis cannot determine consent or actual deployment circumstances.

## 4. Manual Validation by Reverse Engineering

Manual validation used JADX and ApkTool rather than relying solely on automated output.

For Sample 01, inspection of `SmsIn`, `SmsOut`, `CallOutIn`, `WriterSQL`, `LMSService`, `Sender`, `PushReceiver` and `Action` established the relationships between collection, local persistence, remote commands and network-request construction. This also provided context for FlowDroid's generic database-source entries.

For Sample 02, inspection of `DataSenderService`, the individual data handlers, Retrofit configuration and the location components established the six collection categories and the child-data endpoint. The normal and panic location workflows were examined separately. FlowDroid's failed attempts were retained as evidence of analysis limitations, not treated as successful results.

For Sample 03, inspection of `SmsReceiver`, `CerberusService`, `Utils`, `TrackService`, `VideoService`, `SnapPicService`, `FakeTrustManager` and `FakeSocketFactory` established the relevant command, collection, media and transport-security implementations. The `abortBroadcast()` call was interpreted as an attempt to abort broadcast propagation rather than proof of guaranteed message concealment.

The comparison between automated and manual inspection shows why source/sink modelling and recovered method context matter. Generic cursor sources, library abstractions and cross-method behaviour can make automated results incomplete or difficult to interpret. Manual inspection provides context but does not prove execution.

## 5. Discussion and Limitations

**Was static analysis appropriate?** Yes. The project instructions required analysis without executing the supplied APKs. Static inspection allowed permissions, components, collection logic, persistence, command handling and network-request construction to be examined without running the applications.

**Would dynamic analysis provide additional evidence?** An authorised, isolated environment with controlled networking could potentially reveal runtime permission use, actual requests, server-certificate behaviour and execution paths that static analysis cannot confirm. However, dynamic analysis was not performed in this project and is not presented as an experimental result.

**Limitations.**

1. FlowDroid results depend on source/sink configuration, call-graph construction, framework modelling and available memory. Sample 02 did not yield a completed leak analysis.
2. Generic sources such as `Cursor.getString(int)` can match unrelated database values and require manual context.
3. Decompilation and obfuscation can make method relationships difficult to recover.
4. The Androguard inspector performs API and metadata inspection, not interprocedural taint analysis.
5. The GPT-6 review covered three previously inspected method-level findings; it was not a fresh independent analysis of complete source files. Historical Mistral-labelled outputs could not be independently verified. LLM interpretations were checked against available manual-inspection evidence and must not be treated as independent proof of runtime behaviour.
6. No APK was executed, no runtime recordings were observed and no server receipt or live network transmission was verified.
7. The conclusions are limited to three supplied samples and cannot establish the behaviour of every version or deployment of the corresponding applications.

A permission declaration indicates a requested capability; an implementation path indicates what the recovered code can do; a completed static flow indicates a modelled source-to-sink connection. None alone proves that data was collected or transmitted during actual use.

## 6. Conclusion

The project examined three Android APKs using metadata and API inspection, FlowDroid, JADX, ApkTool and manual code review. Sample 01 contains SMS, call-log and location collection, background transmission logic and a GCM-triggered microphone-recording implementation. Sample 02 contains six categories of child-device collection and a Retrofit-based synchronization workflow, but its FlowDroid analysis remained inconclusive. Sample 03 combines anti-theft and remote-administration functionality with privacy-sensitive collection and media capabilities, as well as weakened TLS certificate validation in inspected HTTP methods.

The findings demonstrate that static analysis is useful for identifying surveillance-capable implementation paths without executing potentially harmful applications. They do not prove runtime execution, successful data transmission or non-consensual deployment. The distinction between capability, implementation, automated flow evidence and observed runtime behaviour is essential when interpreting suspected stalkerware.

**AI Acknowledgement:** ChatGPT assistance was used during technical code review, interpretation of analysis outputs, preparation and review of analysis prompts, report structuring and drafting, and language refinement. The authors are responsible for reviewing the source evidence, validating the findings and approving the final submitted work. This acknowledgement should be checked against the University's applicable AI-use and disclosure requirements.

---

## References

[1] Coalition Against Stalkerware, "Information for tech companies," https://stopstalkerware.org/information-for-tech-companies/.

[2] Electronic Frontier Foundation, "Stalkerware," Surveillance Self-Defense glossary, https://ssd.eff.org/glossary/stalkerware.

[3] E. Liu, S. Rao, S. Havron, G. Ho, S. Savage, and G. M. Voelker, "No Privacy Among Spies: Assessing the Functionality and Insecurity of Consumer Android Spyware Apps," *Proceedings on Privacy Enhancing Technologies*, vol. 2023, no. 1, pp. 207–224, 2023, doi:10.56553/popets-2023-0013.

[4] A. Vijay, L. A. Saavedra del Toro, and A. Hutchings, "Catch Me If You Scan: A Longitudinal Analysis of Stalkerware Evasion Tactics," *Proceedings of the 20th IEEE APWG Symposium on Electronic Crime Research (eCrime)*, 2025.

[5] S. Arzt, S. Rasthofer, C. Fritz, et al., "FlowDroid: Precise context, flow, field, object-sensitive and lifecycle-aware taint analysis for Android apps," *Proceedings of PLDI 2014*, pp. 655–665, doi:10.1145/2594291.2594299.

[6] MITRE ATT&CK for Mobile, "T1628: Hide Artifacts," https://attack.mitre.org/techniques/T1628/.

[7] OWASP, "Mobile Application Security Verification Standard (MASVS)," https://mas.owasp.org/MASVS/.

[8] Android Developers, "Request app permissions," https://developer.android.com/training/permissions/requesting.

[9] Malwarebytes, "Parental monitoring apps: how do they differ from stalkerware," July 2019, https://www.malwarebytes.com/blog/news/2019/07/parental-monitoring-apps-how-do-they-differ-from-stalkerware.

[10] Regulation (EU) 2016/679 of the European Parliament and of the Council (General Data Protection Regulation), *Official Journal of the European Union*, L 119, 4 May 2016, pp. 1–88.

[11] Skylot, "jadx: Dex to Java decompiler," https://github.com/skylot/jadx.

[12] Android Open Source Project, "DEX file format," https://source.android.com/docs/core/runtime/dex-format.

[13] ApkTool, https://apktool.org.
