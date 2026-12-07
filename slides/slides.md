# Slides: Stalkerware on Android, static analysis of three suspected samples

10-minute presentation, 15 December 2026. Authors: Shrikant Dineshchandra Nimkar (025639662E), Eris Mustafa (025640773C).  
Native deck: `presentation/SDSSA_Final_Presentation.pptx` (12 slides, 16:9). The full speaker notes are in the PPTX notes. Timings below add up to about 9 min 50 s.

| # | Slide | Key message | Visual | Time |
|---|---|---|---|---|
| 1 | **Stalkerware on Android** | Three suspected samples, static analysis only | Phone sending SMS, calls, location and microphone data to a vendor server | 0:20 |
| 2 | **Same capabilities, different consent** | Parental-control and stalkerware apps share features; concealment is the tell | Definition card, three detection challenges, ✓/✗ comparison | 1:00 |
| 3 | **Three samples, identified but never executed** | LetMeSpy 1.05, mSpy Lite 1.4.2, Cerberus 2.3; handling rules | Three sample cards (package, version, target SDK, size, hash prefix) | 0:40 |
| 4 | **Four techniques, one evidence ladder** | Tooling → FlowDroid → LLM review → manual RE; we reach "modelled flow" at most | Numbered technique cards, evidence ladder with a "this project" bracket | 1:00 |
| 5 | **All three collect the data; concealment sets them apart** | Core collection is shared; hiding, and Cerberus's TLS flaw, differ | Colour-coded capability matrix (9 rows × 3 apps) with legend | 1:00 |
| 6 | **LetMeSpy: collect, store, upload, and hide** | SMS, calls, location → SQLite → `Sender` → letmespy.com; 60 s recording on push; `hideIcon`, dial `123456#`, `failure_dump.dbx` | Flow diagram marking what FlowDroid saw and what was found by hand; concealment panel | 1:00 |
| 7 | **mSpy Lite: broad collection, run in the open** | Six sensors → greenDAO → Retrofit → `pipe.thd.cc/play/child/send`; panic mode started by the child; FlowDroid out of memory | Flow diagram, FlowDroid failure box, "runs openly" panel | 0:50 |
| 8 | **Cerberus: anti-theft remote control that hides well** | SMS and C2DM commands → `CerberusService` → actions → HTTPS POST and SMS replies; TLS check disabled | Command-flow diagram, TLS card, concealment panel | 1:10 |
| 9 | **FlowDroid confirmed two upload paths and missed one** | 14 sources per result (location, SMS/call logs, other); mSpy Lite failed; model gaps | Native stacked bar chart and stat callouts (7.5 GB, 2 sinks, 0 single-method flows) | 1:00 |
| 10 | **What following the code by hand taught us** | Databases break taint chains; library sinks are invisible; behaviour depends on the device; LLM answers need checking | 2 × 2 lesson cards with icons | 0:50 |
| 11 | **Static was the right call; dynamic would complete it** | What static gave, what dynamic adds, what limits it; next step | Three-column comparison and a next-step banner | 0:40 |
| 12 | **What an app is built to do, and what it hides** | Three takeaways; questions; repository link | Dark closing slide | 0:20 |

## Corrections compared with the earlier deck

- The upload endpoint for mSpy Lite is `https://pipe.thd.cc/play/` + `child/send`. `cp.mspyonline.com` is only a control-panel link.
- Cerberus does **not** hide every SMS: it releases non-command messages with `clearAbortBroadcast()`, and the abort has no effect from Android 4.4 onwards.
- No camera surveillance in mSpy Lite (the camera is used for QR pairing), no browser-history access in Cerberus, and no contacts query in LetMeSpy (permission only).
- Panic mode in mSpy Lite is started by the child, not by a remote command.
- FlowDroid's Cerberus result includes the `replyConnect()` location flow and the SMS-log and call-log uploads, not only configuration data.
