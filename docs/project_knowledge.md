# Project knowledge base: SDSSA 2026 stalkerware analysis

This file is the single source of truth for the project's facts, for people and for AI assistants working on this repository. Every code-level statement here has a check ID. Re-run `tools/verify/verify_findings.py` before changing any of them. The machine-readable version is `docs/findings.json`.

Last verified: 7 December 2026 (38/38 checks passed).

---

## 1. Project snapshot

| Item | Value |
|---|---|
| Course | Static and Dynamic Software Security Analysis (SDSSA), University of Luxembourg, Winter 2026 |
| Authors | Shrikant Dineshchandra Nimkar (025639662E), Eris Mustafa (025640773C) |
| Report | `report/report.pdf`: 6 pages of body and references, plus 2 appendix pages. Source: `report/report.md`. Build: `report/build/` |
| Presentation | `presentation/SDSSA_Final_Presentation.pptx`: 12 slides, about 9 min 50 s with speaker notes, 15 December 2026. Outline: `slides/slides.md` |
| Thesis | All three apps collect and upload SMS, call logs and location. **Concealment, not capability, separates stalkerware from overt monitoring.** |
| Method | Static only: own tooling, FlowDroid, LLM-assisted review (GPT-6), manual reverse engineering (JADX 1.5.7, ApkTool 3.0.3) |

## 2. Ground rules

1. **No APKs in the repository.** The provider (`stalkerware_samples_2026/README.txt`) requires the archive to be encrypted at rest and not redistributed. `.gitignore` blocks `*.apk`. Keep the samples outside the repo.
2. **Static only.** Never install or run a sample, and never contact vendor servers.
3. **Evidence levels.** Every claim is at one of these levels, and none is ever stated above its level:
   - **declared**: manifest
   - **implemented**: code path
   - **modelled flow**: completed FlowDroid source-to-sink path
   - **observed**: runtime; this project never reached it
4. **"Not found" ≠ absent.** It means not found in the inspected code.
5. **Do not edit recorded LLM outputs** (`results/llm_audit_v3/*.json`, `results/llm_answers/`). Corrections go in `results/llm_audit_v3/ERRATA.md`.
6. **A failed FlowDroid run is not "0 leaks".** Sample 02's FlowDroid analysis is inconclusive.

## 3. Samples

| Sample | App | Package | Version | Target SDK | Size (bytes) | SHA-256 |
|---|---|---|---|---|---|---|
| sample_01 | LetMeSpy | `pl.lidwin.letmespy` | 1.05 | 20 | 1,075,893 | `26deed22f8f2b611a1aeb2abb03d65fde6a31674abbcf09a9d19a85a1b91bbca` |
| sample_02 | mSpy Lite | `com.mspy.lite` | 1.4.2 | 25 | 5,163,861 | `2f3a354527bc832ccbaae4ab3c1ac71559b3df284873e0a91f90278bdb765d3b` |
| sample_03 | Cerberus (LSDroid anti-theft) | `com.lsdroid.cerberus` | 2.3 | 14 | 784,549 | `0a3f396289d0e43afa4bfe5954e99e66e3f4cb4f0454b6105c72b37a67067d08` |

## 4. Findings per sample

### 4.1 Sample 01: LetMeSpy

- **SMS in** (`S01-SMS-IN`): `SmsIn` listens for `SMS_RECEIVED` at priority 999. It reads the body, sender and timestamp and writes them with `WriterSQL.addMsg`. It never calls `abortBroadcast`, so the user still sees the message.
- **SMS out and calls** (`S01-OBSERVERS`): `LMSService.onCreate` registers content observers on `content://sms` and `CallLog.Calls` (`SmsOut`, `CallOutIn`).
- **Location:** `Locator` (LocationManager) and `LocatorPlay` (Play Services).
- **Upload** (`S01-UPLOAD`): `Sender` reads `WriterSQL.getMsgs`, `getCalls` and `getLoc`, then posts form fields through `MyIO.PostString` (Apache `DefaultHttpClient`) to `https://letmespy.com/api/`.
- **Remote recording** (`S01-RECORD`, `S01-RECORD-UPLOAD`):
  - A GCM push reaches `PushReceiver`, then `Action.runAction`. There are two commands: `volume` and `record`.
  - `runRecord` records the microphone for 60 s (`0xEA60` ms) into `failure_dump.dbx`.
  - `Sender.sendFile` starts `Sender$sendFileTask`, which calls `MyIO.PostFile`: a `multipart/form-data` upload (field `uploadedfile`) to `https://letmespy.com/api/index.php?v=…`.
- **Concealment** (`S01-HIDE-ICON`, `S01-DIAL-CODE`):
  - `DashboardActivity.hideIcon()` calls `setComponentEnabledSetting`.
  - `CallReceiver` (`NEW_OUTGOING_CALL`) opens the app when the user dials `123456#`, then cancels the call with `setResultData(null)`.
  - The recording file name imitates a crash dump.
- **Contacts** (`S01-NO-CONTACTS`): `READ_CONTACTS` is declared, but no `ContactsContract` query exists.
- **FlowDroid** (`FD-S01`): 1 result, 14 sources reaching `DefaultHttpClient.execute` in `MyIO.PostString`.
  - 12 are `Cursor.getString` reads in `WriterSQL.getMsgs` (4), `getCalls` (5) and `getLoc` (3).
  - 2 are the login and registration text fields (FlowDroid's built-in UI sources).
  - The run finished in about 3 s.
  - The database breaks the chain from `SmsIn` to the database read; that link was found by hand.
- **Own single-method tracker:** 0 flows, because every path crosses at least 5 methods.

### 4.2 Sample 02: mSpy Lite

- **Structure:** one app with a parent mode and a child mode, paired by QR code (`BarcodeCaptureActivity`). The camera is used only for pairing.
- **Collection:** child-side sensors cover APPS, CONTACTS, CALLS, SMS, LOCATIONS and PHONE_INFO.
  - `child.sensor.n.a(Cursor)` checks `READ_CALL_LOG` and stores the number, type, duration and date in `CallItemDao` (`S02-CALL-LOG`).
  - `child.sensor.q` reads IMEI, IMSI, SIM serial and phone number (`S02-PHONE-IDS`).
- **Upload** (`S02-BASE-URL`, `S02-UPLOADER`):
  - Records go to a greenDAO database. `DataSenderService`, a GCM network-manager task, uploads them with Retrofit.
  - The base URL is `https://pipe.thd.cc/play/`, returned by `common.c.a.I()`. Its callers are `child.b.b`, `common.a.b`, `parent.a.c` and `ChangeUrlDialog`.
  - Endpoints include `child/send`, `child/startPanic`, `child/requestPair` and `parent/stopPanic`.
- **`cp.mspyonline.com`** (`S02-CP-LINK`) appears only in parent-side UI, as a link to the web control panel. **It is not the upload endpoint.**
- **Push** (Firebase): on the child side, `ChildFlowController` handles `PAIR_CONFIRMED`, `WAKEUP`, `UNLINK` and `PANIC_STOP`.
- **Panic mode** (`S02-PANIC-CHILD`) is **started by the child**, from a home-screen shortcut (`INSTALL_SHORTCUT`, `common.d.c`) or the panic button on `UninstallScreenActivity`. It is not a remote command.
- **Transparency** (`S02-FOREGROUND`, `S02-NO-ICON-HIDING`):
  - `ChildForegroundService.startForeground` shows a persistent notification.
  - `GrantPermissionsActivity` asks the user for runtime permissions.
  - There is no `setComponentEnabledSetting` call.
- **Obfuscation:** class names such as `a`, `b` and `n`.
- **FlowDroid** (`FD-S02`): inconclusive.
  - The memory watcher stopped the solver at 4.3 GB and 7.5 GB of heap after 11 to 14 million forward edges.
  - A CHA run and a single-source run also ran out of memory. The component-wise run threw exceptions in 42 of 43 components.
  - The only run that completed had callbacks disabled, so its 0 leaks is meaningless.
  - Only **2 sink call sites** were found (45 sources). The sink model has no OkHttp or Retrofit sinks.

### 4.3 Sample 03: Cerberus (LSDroid anti-theft)

- **Commands:**
  - **SMS** (`S03-SMS-COMMANDS`, 19 commands): `CERBERUS <password> <command>`, with the password compared against an MD5 or SHA-1 hash. The commands are `find siminfo lock unlock alarm message speak call takepicture capturevideo screenshot wipe wipesd startemergency stopemergency enabledata enablewifi enableroaming reboot`.
  - **C2DM push** (`S03-PUSH-COMMANDS`, 24 commands): `ALARM CALL CALLLOG CAPTUREVIDEO CONNECT DEVICEINFO HIDE HISTORY LOCK MESSAGE REBOOT RECORDAUDIO SCREENSHOT SMS SMSLOG STARTEMERGENCY START_TRACKING STOPEMERGENCY STOP_TRACKING TAKEPICTURE UNHIDE UNLOCK WIPE WIPESD`.
- **Device admin** (`S03-DEVICE-ADMIN`): `AdminReceiver` with `BIND_DEVICE_ADMIN`, plus calls to `lockNow`, `resetPassword` and `wipeData`.
- **Root** (`S03-ROOT`): `screenshot` and `reboot` run through `/system/bin/su`.
- **Media** (`S03-AUDIO`): microphone recording (`Utils$1`), and photos and video (`SnapPicService`, `VideoService`).
- **Uploads** (`S03-ENDPOINTS`, `S03-SMS-REPLY`):
  - HTTPS POST to `https://www.cerberusapp.com/comm/` + `sendlocation`, `sendmessage`, `sendpicture`, `sendvideo2`, `sendaudiofile`, `sendemail`, `backupconf` (`.php`).
  - SMS replies through `SmsManager.sendMultipartTextMessage`. For example, `TrackService.onDestroy` sends a `maps.google.com/maps?q=loc:` link.
- **Concealment** (`S03-HIDE-ICON`, `S03-DIAL-CODE`, `S03-SMS-ABORT`, `S03-RECENTS`):
  - `CerberusService.hide()` disables the launcher component.
  - `StartReceiver` (`NEW_OUTGOING_CALL`, priority 2147483647) opens the app when the user dials the configured code (default `23723787`, "CERBERUS" on a keypad) and cancels the call.
  - `SmsReceiver` (priority 2147483647) calls `abortBroadcast()` first, then `clearAbortBroadcast()` for any SMS that is not a valid command. **Only command SMS are hidden, and only before Android 4.4**: from 4.4 on, aborting `SMS_RECEIVED` is ignored.
  - Capture activities set `excludeFromRecents`.
  - Device admin must be revoked before the app can be uninstalled.
- **TLS** (`S03-TLS`): `FakeTrustManager.checkServerTrusted()` is empty, and `FakeSocketFactory` is used in `Utils.doHttpGet`, `doHttpPost` and `postFile`. Every backend connection accepts any certificate, which allows man-in-the-middle interception of login and victim data.
- **FlowDroid** (`FD-S03`): 1 result, 14 sources reaching `DefaultHttpClient.execute` in `Utils.doHttpPost`. The run finished in about 6 s.

  | Sources | Where | Sent to |
  |---|---|---|
  | 2 | `CerberusService.replyConnect()` location | `sendlocation.php` |
  | 2 | `TrackService$5.run()` periodic location | `sendlocation.php` |
  | 2 | `TrackService.onDestroy()` final location | `sendemail.php` |
  | 5 | SMS-log and call-log reads in `Utils.viewSmsLog` (incl. `getContactByAddr`) and `viewCallLog` | `sendmessage.php` |
  | 3 | setup contact in `FirstSimChecker.onActivityResult` | `backupconf.php` |

  FlowDroid therefore **independently confirms** the `replyConnect()` location flow. It misses the SMS replies (no `SmsManager` sink) and media uploads (files are not sources). Our own single-method tracker did catch `TrackService.onDestroy` latitude flowing to `SmsManager`.
- **Dual use:** sold to protect one's own phone, but covert monitoring when installed on someone else's.

## 5. Comparison and concealment rules

| | LetMeSpy | mSpy Lite | Cerberus |
|---|---|---|---|
| SMS, calls, location | Collected, uploaded | Collected, uploaded | On command |
| Microphone | 60 s on push | Not found | On push |
| Camera | Not found | QR pairing only | Photos, video |
| Concealment | Icon hiding, dial code, disguised file | None; foreground notification | Icon hiding, dial code, hidden command SMS, device admin |
| TLS | Default | Default | Disabled |
| FlowDroid | 1 result / 14 sources | Inconclusive | 1 result / 14 sources |

**Static triage rules** (report Section 5, check `DET-RULES`):

- **(a)** `setComponentEnabledSetting` in app code
- **(b)** a `NEW_OUTGOING_CALL` receiver calling `setResultData`
- **(c)** an `SMS_RECEIVED` receiver calling `abortBroadcast`
- **(d)** an empty `checkServerTrusted`
- **(e)** a `BIND_DEVICE_ADMIN` receiver

Results: LetMeSpy = a, b. mSpy Lite = none. Cerberus = a, b, c, d, e. This matches the manual verdict, but three samples cannot measure accuracy, and (e) also fires for legitimate anti-theft and enterprise apps.

## 6. MITRE ATT&CK for Mobile mapping (report Appendix A)

T1636.004 SMS Messages · T1636.002 Call Log · T1636.003 Contact List · T1430 Location Tracking · T1429 Audio Capture · T1512 Video Capture · T1513 Screen Capture · T1422 System Network Configuration Discovery · T1418 Software Discovery · T1624.001 Broadcast Receivers · T1437.001 Web Protocols · T1644 Out of Band Data · T1582 SMS Control · T1628.001 Suppress Application Icon · T1655.001 Match Legitimate Name or Location · T1626.001 Device Administrator Permissions · T1629.002 Device Lockout · T1630.002 File Deletion.

The per-sample mapping is in `docs/findings.json`. Note that **ATT&CK software S0480 "Cerberus" is an unrelated banking trojan.**

## 7. Tools and provenance

| Tool | Output | Status |
|---|---|---|
| `tools/apkstatic.py` (first generation) | `results/sample_0X/*.json` | Single-method taint: S01 0 flows; S02 19 flows in 11 methods (mostly support-library logging); S03 4 flows in 2 methods |
| `scripts/apk_inspector.py` (Androguard 4.1.4) | `results/custom_static/androguard/` | Metadata and API categories; leads only |
| FlowDroid 2.15.1 | `results/flowdroid/` | Config `analysis/flowdroid/stalkerware-sources-sinks.txt` (7 sources, 6 sinks); flow-sensitive aliasing, access path 5 |
| GPT-6 (ChatGPT) | `results/llm_audit_v3/` | Reviewed `Action.runRecord`, `n.a(Cursor)` and `CerberusService.replyConnect` **from our notes, not code**, so it is a consistency check only. See `ERRATA.md`. |
| Mistral-labelled answers | `results/llm_answers/`, `results/llm_findings.*` | 30 historical answers; provenance unverifiable |
| Prompts with code | `results/llm_prompts/` | Can be used to re-run an LLM review over real code |
| Verifier | `tools/verify/` | 38 static checks against the APKs and FlowDroid output |

## 8. Corrections log (do not reintroduce these errors)

| Wrong (earlier docs or slides) | Correct |
|---|---|
| mSpy uploads to `cp.mspyonline.com` | Upload goes to `https://pipe.thd.cc/play/` + `child/send`; cp.mspyonline.com is a control-panel link |
| Cerberus `abortBroadcast` hides every SMS | Only valid command SMS, and only before Android 4.4 |
| mSpy "panic" is a remote command | The child starts it |
| mSpy collects camera data | The camera is used only for QR pairing |
| Cerberus collects browser history | No browser-history code (`HISTORY` is a command-log setting) |
| LetMeSpy collects contacts | Permission only |
| FlowDroid on Cerberus found only configuration data | 14 sources: 6 location (incl. `replyConnect`), 5 SMS/call log, 3 setup contact |
| FlowDroid on LetMeSpy: calls and location | Also stored SMS (4 sources) |
| Cerberus has 25 push commands | 24 |
| Report cites `results/llm_audit_v2/`, `results/jadx/`, `tools/sources_sinks.txt` | These do not exist; use the paths in section 7 |
| FlowDroid paper pp. 655–665 | PLDI 2014, pp. 259–269, doi:10.1145/2594291.2594299 |
| Liu et al. [3] without D. McCoy | Seven authors, ending "G. M. Voelker and D. McCoy" |
| Vijay et al. [4]: "L. A. Saavedra del Toro" | "L. A. Saavedra"; eCrime 2025, pp. 1–16, doi:10.1109/eCrime66972.2025.11327931 |

## 9. Presentation Q&A preparation

- **Why not run the apps?** The brief forbids it, and static analysis reaches command-only paths (recording, wipe) that a short dynamic session would miss, without contacting real stalkerware servers.
- **Is mSpy Lite stalkerware?** This build runs openly (notification, permission prompts, no icon hiding). Whether an installation is stalkerware depends on consent, not code.
- **Why did FlowDroid fail on mSpy?** Memory (4.3 GB and 7.5 GB were not enough), plus a sink model without Retrofit or OkHttp. Even a complete run would likely have missed `child/send`.
- **How do you know the LLM was right?** We do not rely on it. It saw our notes. Every claim is checked in code and by `tools/verify`.
- **What would dynamic analysis add?** Real request contents, a forged-certificate test against Cerberus, and what the user sees. Its limits are anti-emulator checks, the dead C2DM backend and the ethics of contacting live servers.
- **How could scanners detect this?** The five concealment rules in section 5. MITRE also recommends vetting for icon-suppression APIs and `BIND_DEVICE_ADMIN`.

## 10. Glossary

- **C2DM / GCM / FCM:** Google's successive push-messaging services. C2DM is shut down, so Cerberus's push channel is dead infrastructure today.
- **abortBroadcast:** stops an ordered broadcast reaching lower-priority receivers. Since Android 4.4 it is ignored for `SMS_RECEIVED`.
- **Device admin:** an Android API that lets an app lock or wipe the device. The app cannot be uninstalled until admin is revoked.
- **Taint analysis:** tracks data from sources (for example an SMS body) to sinks (for example an HTTP POST).
- **Source/sink model:** the list of APIs FlowDroid treats as sources and sinks. A sink missing from it means a flow FlowDroid cannot see.

## 11. Open items

- [ ] Remove the APKs committed in `976c2ed` from the repository and its history (needs the owner's decision; see `AI_UPDATE_INSTRUCTIONS.md`).
- [ ] Confirm the validation-tool wording (JADX/ApkTool, with early cross-checks in our own disassembler).
- [ ] Optional: re-run the GPT-6 review on the prompts in `results/llm_prompts/` (which contain code) and save the raw replies.
- [ ] Check the page limit: are appendices counted? If they are, drop Appendices A to C.
- [ ] Rehearse the talk with the speaker notes and agree who presents which slides.
