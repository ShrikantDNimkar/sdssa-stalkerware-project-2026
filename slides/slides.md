# Slides — Stalkerware on Android: static analysis of three suspected samples

10-minute presentation (15/12/2026, 13:00–15:30). Authors: Shrikant Dineshchandra
Nimkar (025639662E), Eris Mustafa (025640773C). Native deck: `slides/slides.pptx`
(10 slides). Speaker notes are embedded in the PPTX notes; outline below.

1. **Title** — Stalkerware on Android: static analysis of three samples.
   Course, authors, date.
2. **What is stalkerware** — covert, non-consensual monitoring of a phone;
   definition (Coalition Against Stalkerware); collects SMS, calls, contacts, GPS,
   mic, camera, installed apps and uploads to a web panel; differs from parental
   control (visibility + consent); GDPR / intimate-partner abuse angle.
3. **Why detection is hard** — same permissions as benign apps; vendor evasion
   (renaming, hidden icons, changing C2); obfuscation + anti-analysis
   (MITRE ATT&CK Mobile T1628); public multi-scanners are unsafe, so analysis
   must be local.
4. **Samples and safety rules** — sample_01 `pl.lidwin.letmespy` (1.08 MB,
   sha256 26deed22…), sample_02 `com.mspy.lite` (5.16 MB, 2f3a3545…),
   sample_03 `com.lsdroid.cerberus` (0.78 MB, 0a3f3962…); never executed,
   never uploaded anywhere, not redistributed (repo has code + text results only).
5. **Method** — two independent static tools, one auditable pipeline: (1) custom
   DEX/AXML parser + FlowDroid-style source/sink taint tracker
   (`tools/apkstatic.py`, `tools/sources_sinks.txt`); (2) LLM triage with one
   auditable prompt per suspicious method, answers stored verbatim
   (`tools/llm_triage.py`); (3) manual validation of the disassembly.
6. **Results at a glance** — comparison table: data collected, exfiltration
   channel, stealth/C2 for all three apps.
7. **sample_01 LetMeSpy** — `SmsIn.onReceive` reads `pdus` → `WriterSQL.addMsg`;
   call-log reader; `MediaRecorder` mic; receivers on SMS/boot/outgoing-call;
   POSTs to `https://letmespy.com/api/index.php?v=`.
8. **sample_02 mSpy Lite** — obfuscated classes; greenDAO DAOs (apps, calls, SMS,
   location, contacts) uploaded via Retrofit2 to `https://cp.mspyonline.com/`;
   TelephonyManager device/SIM IDs; package/boot/push receivers.
9. **sample_03 Cerberus** — `SmsReceiver.abortBroadcast()` hides SMS and parses
   `##` commands; `CerberusService` dispatches call/wipe/lock/picture/screenshot/
   reboot…; `TrackService` sends GPS as a maps link by SMS; panel
   `https://www.cerberusapp.com/comm/*.php`.
10. **Validation & conclusion** — every finding re-read in the disassembly and
    confirmed; LLM used only as triage; limitations (intra-procedural taint,
    Retrofit sink missed by regex, ~30 rare-opcode refs); static analysis was the
    right call under the no-execution rule; next step: dynamic analysis on a
    sinkholed emulator. Repo: github.com/ShrikantDNimkar/sdssa-stalkerware-project-2026
