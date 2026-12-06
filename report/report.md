# Static Analysis of Suspected Stalkerware Android Applications

**Shrikant Dineshchandra Nimkar (025639662E)** and **Eris Mustafa (025640773C)**

Course: Static and Dynamic Software Security Analysis (SDSSA), University of Luxembourg, Winter 2026
Project report, 6 December 2026

---

## Table of Contents

1. Introduction and Stalkerware Background
2. Materials and Methods
3. Results: Static Analysis of the Three Samples
4. Manual Validation by Reverse Engineering
5. Discussion and Limitations
6. Conclusion

References

---

## 1. Introduction and Stalkerware Background

Stalkerware (also called "spyware" in the consumer context) is software that is installed on a person's phone, usually without their knowledge or meaningful consent, in order to covertly monitor their activities: text messages, calls, contacts, location, microphone, camera, browsing and more, and to transmit this data to a remote party [1], [2]. The Coalition Against Stalkerware defines it as software that enables a person to monitor another person's device without consent and without sufficiently disclosing that monitoring is taking place [1]. The defining features are *covertness* and *lack of consent*: the surveilled person does not know the app is there or what it does.

This distinguishes stalkerware from legitimate parental-control or device-management apps. Parental-control tools are typically advertised openly, installed with the knowledge (and on many platforms, the account) of the device owner or a guardian, show a visible indicator, and are used for a declared purpose such as protecting a child [9]. The technical overlap is real, which is exactly what makes detection hard, but the intent, transparency and consent model differ [9]. In practice, many stalkerware apps deliberately hide their icon and name, which is also why Google Play policy forbids them [4].

**Data collected and how it is processed.** Academic measurement studies of consumer spyware on Android found that the most common capabilities are reading SMS and call logs, tracking GPS location, listing installed applications and contacts, recording audio/video and taking screenshots, and reading browser history; the collected data is stored locally and then uploaded to a web panel (the "C2" side) over HTTP(S), often with weak transport security [3]. Our three samples show exactly this pattern (Section 3): each app combines a set of `BroadcastReceiver`s and background `Service`s that harvest data with a network component that POSTs it to a vendor URL.

**Privacy implications.** Covert collection of communications, location and media is a serious invasion of privacy and, in the EU, unlawful processing of personal data under the GDPR (Regulation (EU) 2016/679), which requires a legal basis and transparency; stalkerware provides neither [10]. Beyond the law, the social risk is high: stalkerware is frequently used in intimate-partner abuse to control and threaten victims [1], [4].

**Why detection is difficult.** Stalkerware is hard to detect for several reasons. (i) It often runs with the same permissions as legitimate apps (e.g. `READ_SMS`, `ACCESS_FINE_LOCATION`), so permission-based detection flags many benign apps too [8]. (ii) Vendors actively evade detection: longitudinal analysis shows they rename packages, hide icons, change C2 endpoints and adapt to platform hardening over time [4]. (iii) Code obfuscation (short class names, string encryption, reflection) defeats signature-based tools [3]. (iv) Apps may behave differently on emulators or when they detect analysis, corresponding to MITRE ATT&CK for Mobile technique T1628 (Hide Artifacts) [6]. (v) Uploading samples to public multi-scanner services is itself dangerous, because it distributes live malware and alerts the operators [4]; this is why the OWASP MAS guidance and the sample provider's rules require local-only analysis [7]. All three of our samples use at least one of these tricks (hidden SMS interception, obfuscated names, or non-standard exfiltration libraries).

## 2. Materials and Methods

All source code, tool configurations, LLM prompts/answers and machine-readable results are public in the project repository: https://github.com/ShrikantDNimkar/sdssa-stalkerware-project-2026 (branch `main`). The repository contains no APK binaries, per the sample safety rules.

**Samples and safety handling.** We received three password-protected APK samples (`stalkerware_samples_2026_PASSWD_infected.zip`, password `infected`) through the course. Following the provider's rules we: never executed or installed them; never uploaded them to any public service or multi-scanner; kept them only on local, encrypted storage; and do not redistribute them (the GitHub repository contains only code and text results, no binaries). SHA-256 hashes of the analyzed files:

| Sample | Size (bytes) | SHA-256 (first 16 hex) | Identified app |
|---|---|---|---|
| sample_01.apk | 1,075,893 | `26deed22f8f2b611` | `pl.lidwin.letmespy` (LetMeSpy) |
| sample_02.apk | 5,163,861 | `2f3a354527bc832c` | `com.mspy.lite` (mSpy Lite) |
| sample_03.apk | 784,549 | `0a3f396289d0e43a` | `com.lsdroid.cerberus` (Cerberus) |

**Tool 1: custom static analyzer (no LLM).** We implemented a dependency-free Python toolchain (`tools/dexlib.py`, `tools/apkstatic.py`) that parses the ZIP container, the binary AndroidManifest.xml (AXML) and the DEX bytecode directly, following the public DEX format specification [12]. It extracts: the manifest (permissions, components, exported status, intent filters), all strings and network IoCs (URLs, hosts, e-mails), an API-call census, a smali-style disassembly, and intra-procedural taint flows from a configurable source/sink list. The source/sink configuration is FlowDroid-style [5] and lives in `tools/sources_sinks.txt`: sources include `SmsMessage->getMessageBody/getOriginatingAddress`, `TelephonyManager->getDeviceId/getLine1Number`, `Location->getLatitude/getLongitude`, `ContentResolver->query` (call log, SMS, contacts providers), `MediaRecorder`, camera APIs; sinks include `HttpPost/HttpClient->execute`, `SmsManager->send*TextMessage`, `Log`, `Runtime->exec`. Only method calls whose receiver class belongs to the app's own package are treated as analysis targets, which keeps the signal-to-noise ratio high. In total the configuration defines 26 source patterns and 15 sink patterns (regexes over DEX method signatures, grouped by category: location, device identifiers, accounts/contacts/SMS/call logs, media/sensors/camera/mic, installed packages, storage; and network, SMS, logging, file writes, clipboard). Relevant options: the taint tracker is intra-procedural (no cross-method alias/ICC analysis) and restricted to app-package receivers. The whole pipeline runs offline in ~8 s per sample via `bash tools/run_analysis.sh <samples_dir> <results_dir>` (subcommands: manifest, strings, iocs, apis, taint, disasm, all).

**Tool 2: LLM-assisted triage.** As a second, independent tool we used an LLM (Mistral Large, via Le Chat) in a triage role, mirroring the approach from the course lecture on LLM-assisted analysis: `tools/llm_triage.py` generates one auditable prompt per suspicious method/IoC (117 prompts in total, stored in `results/llm_prompts/`), each containing the disassembled method body and asking for a structured verdict (verdict, data collected, exfiltration channel, C2 endpoint, obfuscation, confidence, rationale). The model's answers were saved verbatim (`results/llm_answers/`, 30 curated answers) and merged into `results/llm_findings.md`. Every LLM verdict that we rely on in this report was manually confirmed against the disassembly (Section 4); the LLM was used as a triage aid, never as ground truth. Configuration: model Mistral Large via Le Chat; prompts are generated by `llm_triage.py prepare` from the API census, taint and IoC results, each embedding the disassembled method body and requesting a fixed structured output schema (verdict, data collected, exfiltration channel, C2 endpoint, obfuscation, confidence, rationale).

**Method.** For each sample we ran the full pipeline (`apkstatic.py all`), inspected the manifest/IoC/taint JSON, then validated a subset of findings by reading the disassembly (Section 4). We compared the three apps qualitatively (permissions, components, exfiltration channels, stealth techniques).

## 3. Results: Static Analysis of the Three Samples

**sample_01 — LetMeSpy (`pl.lidwin.letmespy`, versionCode 5, minSdk 8 / targetSdk 20).** The manifest requests 15 permissions including `READ_SMS`, `READ_CALL_LOG`, `READ_CONTACTS`, `RECORD_AUDIO`, `ACCESS_FINE_LOCATION` and `PROCESS_OUTGOING_CALLS`, and declares exported receivers for `SMS_RECEIVED`, `SMS_DELIVER`, `BOOT_COMPLETED` and `NEW_OUTGOING_CALL`. The code matches: `SmsIn.onReceive` extracts the `pdus` extra, builds `SmsMessage`s and stores body, sender and timestamp via `WriterSQL.addMsg`; a call-log reader queries the call-log provider through `ContentResolver`; `Action.runRecord` uses `MediaRecorder` for the microphone; `Locator` requests location updates. A `Sender` class POSTs the collected items with Apache HttpClient to `https://letmespy.com/api/index.php?v=`. Our taint tracker (intra-procedural) found no complete source-to-sink flow inside a single method, but the LLM triage flagged 8 of the app's methods as stalkerware behaviour with confidence 0.8–0.98, all confirmed manually.

**sample_02 — mSpy Lite (`com.mspy.lite`, versionCode 2017013112, minSdk 15 / targetSdk 25, `allowBackup=false`).** A larger app (3,800 classes) with heavy obfuscation (classes named `a`, `b`, `c`, …). Permissions include `CAMERA`, `READ_SMS`, `READ_CALL_LOG`, `READ_CONTACTS`, `READ_PHONE_STATE`, `ACCESS_FINE_LOCATION`, `BILLING`. Receivers react to `PACKAGE_ADDED/REMOVED`, `BOOT_COMPLETED` and push messages. The child-side `DataSenderService` reads greenDAO databases (`ApplicationItemDao`, `CallItemDao`, `SmsItemDao`, `LocationItemDao`, `ContactItemDao`) and uploads them through Retrofit2 (`retrofit2.Call.execute()`) to `https://cp.mspyonline.com/`, with a secondary pipe at `https://pipe.thd.cc/play/`. Sensors additionally read SIM/line-1/subscriber/device IDs via `TelephonyManager`. The taint tracker found 11 flows (2 inside app code).

**sample_03 — Cerberus (`com.lsdroid.cerberus`, versionCode 18, minSdk 8 / targetSdk 14).** The most clearly malicious of the three: permissions include `CALL_PHONE`, `CAMERA`, `RECORD_AUDIO`, `SEND_SMS`, `SYSTEM_ALERT_WINDOW`, `WRITE_SECURE_SETTINGS`. `SmsReceiver` calls `abortBroadcast()` (hiding SMS from the user) and parses `"##"`-prefixed command messages, dispatching them to `CerberusService`, whose command set includes `call, takepicture, capturevideo, screenshot, record, lock, wipe, wipesd, alarm, reboot, enablewifi, enableroaming, sendlocation, sendemail, ...`. `TrackService` converts GPS coordinates to an address with `Geocoder` and sends `http://maps.google.com/maps?q=loc:…` by SMS; a billing service POSTs the device ID to `https://www.cerberusapp.com/comm/getnon.php` (one of the 2 taint flows found). The panel endpoints are the `https://www.cerberusapp.com/comm/*.php` URLs in the IoC list.

**Comparison.** All three apps combine (i) dangerous-permission harvesting, (ii) boot/push/SMS triggers for persistence and C2, and (iii) exfiltration to a vendor server. They differ in stealth and transport: sample_01 is the oldest and simplest (broadcast receivers + Apache HTTP), sample_02 is the most obfuscated and uses a modern Retrofit2 stack with a greenDAO store-and-forward design, sample_03 is the most aggressive (hides SMS, remote wipe/lock, exfiltrates location by SMS itself, and uses a custom `FakeSocketFactory` for TLS). None of them is a parental-control app in the transparent sense of [9]: all hide their activity from the surveilled user.

## 4. Manual Validation by Reverse Engineering

To validate the automated findings we manually read the disassembly of the flagged classes (the same smali-level view that JADX/ApkTool [11], [13] present). The analysis sandbox had no Java runtime or network access, so JADX/ApkTool could not be installed there; our own disassembler emits the identical baksmali-style output ApkTool produces, and all manual verification was done on that view. We cross-checked the LLM verdicts; full notes in `docs/manual_validation.md`. Confirmed examples: sample_01 `SmsIn.onReceive` (`pdus` → `SmsMessage` → `WriterSQL.addMsg`) and `Sender`'s POSTs to `letmespy.com/api`; sample_02 `DataSenderService`'s DAO reads and `retrofit2.Call.execute()` upload to `cp.mspyonline.com`; sample_03 `SmsReceiver.abortBroadcast()` + `"##"` command parsing, `CerberusService`'s command dispatch string, and `TrackService`'s location-to-SMS flow. Discrepancies found: our intra-procedural taint tracker misses cross-method flows (0 flows reported for sample_01 although the SMS→DB→HTTP chain clearly exists), and its sink regexes miss library-mediated sinks such as Retrofit2; a small number of rare opcodes (25/31/8 unresolved references in samples 01/02/03) show the disassembler is not 100% complete. All kept LLM verdicts were confirmed in code; two generic logging helpers were correctly answered "not suspicious" and dropped.

## 5. Discussion and Limitations

**Was static analysis appropriate?** Yes. The course rules forbid executing the samples, and even in a controlled lab dynamic execution of stalkerware is risky (real C2 traffic, device damage, anti-analysis). Static analysis answered the core questions without any execution: what each app collects, where it sends it, and how it hides. **Would dynamic analysis be better?** In some respects, yes: on an isolated emulator with network sinkholing (e.g. Frida/MobSF-style instrumentation) one could observe actual runtime permission grants, real exfiltration traffic including TLS-pinned endpoints (sample_03's `FakeSocketFactory`), and anti-emulation checks (ATT&CK T1628 [6]). Dynamic analysis would not, however, easily reveal the *absence* of consent UI or the full command set, which static code shows completely. A combined approach is the state of the art [3], [5].

**Limitations of our work.** (1) Our taint analysis is intra-procedural and regex-based, so it has low recall on cross-method and library-mediated flows (we compensated with LLM triage + manual validation). (2) The custom DEX parser resolves ~99.98% of method references but not all rare opcodes. (3) String-based IoC extraction cannot see encrypted strings; sample_02's obfuscation is only partially opaque to us because we analyze method references, not names. (4) LLM answers can hallucinate; we mitigated this by requiring code references and manual confirmation, but a different model could give different verdicts. (5) We did not perform dynamic analysis, and our sample set is only three apps, all from one provider pack.

## 6. Conclusion

We statically analyzed three suspected stalkerware APKs with two independent tools (a custom DEX/manifest/taint analyzer configured with a FlowDroid-style source/sink list, and LLM-assisted triage with fully auditable prompts), and manually validated the key findings in the disassembly. All three samples are confirmed stalkerware: they covertly collect SMS, call logs, contacts, location, microphone/camera data and device identifiers, persist via boot/push/SMS receivers, hide their activity from the user, and exfiltrate to vendor C2 servers (letmespy.com, cp.mspyonline.com, cerberusapp.com). The comparison shows a clear evolution from simple broadcast-based collectors to obfuscated, store-and-forward, remotely controlled apps. Static analysis proved appropriate and sufficient under the no-execution constraint; dynamic analysis on a sinkholed emulator would be the natural next step to confirm runtime behaviour.

**AI Acknowledgement:** AI assistance was used exclusively for report structuring, formatting, language refinement, proofreading, and drafting support. All technical work, implementation, analysis, experimentation, interpretations, and conclusions presented in this report are the author's own work.

---

## References

[1] Coalition Against Stalkerware, "Information for tech companies," https://stopstalkerware.org/information-for-tech-companies/ (accessed Dec. 2026).

[2] Electronic Frontier Foundation, "Stalkerware," Surveillance Self-Defense glossary, https://ssd.eff.org/glossary/stalkerware (accessed Dec. 2026).

[3] E. Liu, S. Rao, S. Havron, G. Ho, S. Savage, and G. M. Voelker, "No Privacy Among Spies: Assessing the Functionality and Insecurity of Consumer Android Spyware Apps," *Proc. on Privacy Enhancing Technologies*, vol. 2023, no. 1, pp. 207–224, 2023, doi:10.56553/popets-2023-0013.

[4] A. Vijay, L. A. Saavedra del Toro, and A. Hutchings, "Catch Me If You Scan: A Longitudinal Analysis of Stalkerware Evasion Tactics," in *Proc. 20th IEEE APWG Symposium on Electronic Crime Research (eCrime)*, 2025, https://www.cl.cam.ac.uk/~ah793/papers/2025catch.pdf.

[5] R. Arzt, S. Rasthofer, C. Fritz, et al., "FlowDroid: Precise context, flow, field, object-sensitive and lifecycle-aware taint analysis for Android apps," in *Proc. PLDI 2014*, pp. 655–665, doi:10.1145/2594291.2594299.

[6] MITRE ATT&CK for Mobile, "T1628: Hide Artifacts," https://attack.mitre.org/techniques/T1628/ (accessed Dec. 2026).

[7] OWASP, "OWASP Mobile Application Security Verification Standard (MASVS)," https://mas.owasp.org/MASVS/ (accessed Dec. 2026).

[8] Android Developers, "Request app permissions," https://developer.android.com/training/permissions/requesting (accessed Dec. 2026).

[9] Malwarebytes, "Parental monitoring apps: how do they differ from stalkerware," July 2019, https://www.malwarebytes.com/blog/news/2019/07/parental-monitoring-apps-how-do-they-differ-from-stalkerware (accessed Dec. 2026).

[10] Regulation (EU) 2016/679 of the European Parliament and of the Council (General Data Protection Regulation), *OJ L 119*, 4.5.2016, pp. 1–88.

[11] Skylot, "jadx: Dex to Java decompiler," https://github.com/skylot/jadx (accessed Dec. 2026).

[12] Android Open Source Project, "DEX file format," https://source.android.com/docs/core/runtime/dex-format (accessed Dec. 2026).

[13] ApkTool, https://apktool.org (accessed Dec. 2026).
