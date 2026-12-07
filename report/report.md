---
title: "Static Analysis of Suspected Stalkerware Android Applications"
author:
  - Shrikant Dineshchandra Nimkar (025639662E)
  - Eris Mustafa (025640773C)
course: "Static and Dynamic Software Security Analysis (SDSSA) · University of Luxembourg · Winter 2026"
date: "7 December 2026"
repo: "github.com/ShrikantDNimkar/sdssa-stalkerware-project-2026"
abstract: |
  We statically analysed three Android apps from the course sample pack, which we identified as LetMeSpy, mSpy Lite and Cerberus. We used our own tooling, FlowDroid, LLM-assisted review and manual reverse engineering. All three collect SMS, call logs and location and upload them to a vendor server. What separates them is concealment. LetMeSpy and Cerberus can hide their icon and be reopened with a secret dial code. Cerberus also hides its command SMS and accepts any TLS certificate. The mSpy Lite build we examined runs openly. FlowDroid confirmed the upload paths in two of the apps but ran out of memory on the third. Manual analysis was needed to connect collection, storage and upload.
---

# 1. Introduction and Background

Stalkerware is software that lets one person monitor another person's phone without that person's knowledge or meaningful consent [1], [2]. Our three samples are typical: all read text messages, call logs and location, two can switch on the microphone, and all stage records locally (in a database or disguised file) before sending them over HTTP/HTTPS or SMS to a vendor's server. Much of the documented harm happens in abusive relationships, where covert monitoring becomes a means of control [1], [3].

The difference between stalkerware and a legitimate parental-control or anti-theft app lies less in the code than in how the app is deployed. What matters is whether the person being monitored knows about it, agreed to it and can see and remove it [1], [9]. Technically the two categories overlap almost completely, so a list of permissions or APIs cannot tell them apart. A more useful signal is *concealment*: hiding the launcher icon, suppressing messages, disguising files or resisting removal. These features only make sense if the phone's user is not supposed to notice the app [4], [6].

**Privacy implications.** Under the GDPR, processing personal data needs a legal basis and has to be transparent to the person concerned [10]. Secretly monitoring another adult's private communications is hard to reconcile with either requirement, although lawfulness always depends on the circumstances. The data also ends up on a vendor's server, and Liu et al. found that many consumer spyware apps handle it insecurely [3].

**Detection challenges.** Stalkerware uses the same permissions as ordinary apps, such as `READ_SMS` or `ACCESS_FINE_LOCATION` [8]. It is often obfuscated and spreads its work across services, local databases and networking libraries, so no single method tells the whole story, and vendors evade scanners by renaming packages and re-signing builds [4]. We therefore looked at how the capabilities are connected rather than only at which APIs appear.

# 2. Materials and Methods

## 2.1 Samples and handling

The course supplied three APKs with neutral names. We never installed or executed them, never uploaded them to online scanners, and kept them strictly inside our private project repository without redistribution. Identifying the apps was part of the exercise. Table 1 shows what we found; full SHA-256 hashes are in Appendix B. We refer to the samples as S01–S03.

| Sample | Identified app (package, version) | Target SDK | Size (bytes) |
|:-------|:----------------------------------------------------|:-----------|----------:|
| sample_01 | LetMeSpy (`pl.lidwin.letmespy`, 1.05) | 20 | 1,075,893 |
| sample_02 | mSpy Lite (`com.mspy.lite`, 1.4.2) | 25 | 5,163,861 |
| sample_03 | Cerberus (`com.lsdroid.cerberus`, 2.3) | 14 | 784,549 |

Table: The three samples as identified from their manifests.

## 2.2 Tools

No single tool gave us the whole picture, so we combined four, each covering a weakness of another:

1. **Own tooling.** `tools/apkstatic.py` parses the DEX format [12] and the binary manifest, counts API calls, extracts strings such as URLs and runs a simple taint pass within single methods (output in `results/sample_0X/`). A later Androguard 4.1.4 inspector (`scripts/apk_inspector.py`, output in `results/custom_static/androguard/`) lists metadata, permissions and components. Both tools only produce leads: a call to `getMessageBody()` shows that the call exists, not that its result leaves the phone.
2. **FlowDroid 2.15.1** [5] tracks taint across methods and Android lifecycle callbacks using IFDS [16], [17]. Our source/sink file (`analysis/flowdroid/stalkerware-sources-sinks.txt`) defines seven sources (SMS body, sender and timestamp, latitude, longitude, `ContentResolver.query` and `Cursor.getString`) and six sinks (`URLConnection` and `OutputStream` writes and Apache `HttpClient.execute`). Baseline runs used SPARK [16], flow-sensitive aliasing, access-path length 5 and callbacks enabled; on S02 we also tested CHA [16], 4.3/7.5 GB heaps and `--nocallbacks`. Because `Cursor.getString` matches any DB read, each hit needs context.
3. **Manual reverse engineering** with JADX 1.5.7 [11] and ApkTool 3.0.3 [13]. We followed each automated lead from the point where data is collected, through local storage, to the network call.
4. **LLM-assisted static triage.** Our scripts (`scripts/llm_triage_v21.py`, `tools/llm_triage.py`) extract candidate methods and indicators into JSON prompts (`results/llm_prompts/`). An early 30-item Mistral Large batch (`results/llm_answers/`) was set aside after manual checks caught a slicing bug (`n.a(Cursor)` actually held `n.<init>(Handler)`). We then ran a focused GPT-6 check (`results/llm_audit_v3/`) on `Action.runRecord` (S01), `n.a(Cursor)` (S02) and `CerberusService.replyConnect` (S03) from our JADX/Smali notes as a consistency check, not standalone proof.

Everything ran in an Ubuntu 24.04.3 Dev Container with Python 3.12.3 and Java Temurin 25.0.1.

We keep four levels of evidence apart. A **declared** capability is a permission or component in the manifest. An **implemented** capability is a code path that collects, stores or sends data. A **modelled flow** is a completed FlowDroid path from source to sink. An **observed** behaviour is something seen at runtime. This project reaches the third level at most. To make our claims checkable, `tools/verify/verify_findings.py` parses the APKs (without executing them) and re-checks every code-level statement in Sections 3 and 4. All 38 checks pass.

# 3. Results

## 3.1 Sample 01: LetMeSpy

LetMeSpy is a straightforward collector. `SmsIn` listens for incoming SMS at priority 999. It extracts the body, sender and timestamp and writes them to a local SQLite database through `WriterSQL.addMsg`. It does not abort the broadcast, so messages still reach the user. `LMSService` registers content observers on `content://sms` and the call log to catch outgoing messages (`SmsOut`) and call-log changes (`CallOutIn`), and `Locator`/`LocatorPlay` record location. `Sender` later reads the stored records and posts them as form fields to `https://letmespy.com/api/` using Apache `DefaultHttpClient`.

A Google Cloud Messaging (GCM) push reaches `PushReceiver`, and `Action.runAction` accepts two commands. `volume` adjusts the audio volume. `record` starts `MediaRecorder` on the microphone for 60 seconds, saves the audio as `failure_dump.dbx`, a name that looks like a crash dump, and uploads it with `Sender.sendFile`. The app can also hide itself. `DashboardActivity.hideIcon()` disables the launcher component, and `CallReceiver` reopens the app when the user dials `123456#`, cancelling the call. `READ_CONTACTS` is declared, but we found no code that queries contacts.

FlowDroid finished in about 3 seconds and reported one result: 14 sources reaching `DefaultHttpClient.execute` inside `MyIO.PostString`. Twelve of these are `Cursor.getString` reads in `WriterSQL.getMsgs`, `getCalls` and `getLoc`, so stored SMS, calls and locations reach the server through `Sender.sendMsg`, `sendCall` and `sendLoc`. The remaining two are the text fields of the login and registration screens. They come from FlowDroid's built-in UI sources, not from our file, and correspond to ordinary account login. Our single-method tracker found no flows at all, because every path crosses at least five methods.

## 3.2 Sample 02: mSpy Lite

mSpy Lite is a single app with a parent mode and a child mode, which are paired by scanning a QR code. This is the only use of the `CAMERA` permission we found. On the child side, six "sensors" collect phone information (IMEI, IMSI, SIM serial and phone number), installed apps, call logs, SMS, location and contacts. For call logs, `n.a(Cursor)` reads the number, type, duration and date into `CallItemDao`. Records are stored in a local greenDAO database. `DataSenderService`, which is scheduled through the GCM network manager, batches them and uploads them with Retrofit to the base URL `https://pipe.thd.cc/play/` and the endpoint `child/send`. The domain `cp.mspyonline.com` also appears, but only as a link to the web control panel from the parent's interface.

Remote control is limited. Firebase pushes handle pairing confirmation, wake-up, unlinking and stopping panic mode. *Panic mode* itself is started by the child, either from a home-screen shortcut or from a button on the uninstall screen. It then reports location to the parent separately from the normal collection cycle, with different update intervals.

The build is also comparatively transparent. `ChildForegroundService` runs as a foreground service, so Android displays a persistent notification. The sensors check runtime permissions, which apply because the target SDK is 25, and a dedicated activity asks the user to grant them. We found no icon hiding. The code is obfuscated, with class names such as `a`, `b` and `n`.

FlowDroid produced no usable result on S02. At 4.3 GB and 7.5 GB of heap, the solver stopped after 11–14 million forward edges most likely because of the bundled libraries (Play Services, Firebase, greenDAO, Retrofit/OkHttp, Adjust). CHA [16] over-approximated virtual targets further and also ran out of memory, as did a single-source run; a component-wise run failed in 42 of 43 components, and `--nocallbacks` removed the entry points. Even a full run would likely miss `child/send`: only two sink sites matched (no OkHttp/Retrofit sinks), Retrofit builds API proxies at runtime, and greenDAO breaks taint chains. Manual inspection is therefore our main evidence for S02.

## 3.3 Sample 03: Cerberus

Cerberus is an anti-theft app that can also monitor whoever is holding the phone. It accepts commands in two ways. The first is a C2DM push from the web panel, for example `RECORDAUDIO`, `SMSLOG`, `CALLLOG`, `HIDE`, `START_TRACKING` or `WIPE`. The second is an SMS that starts with `CERBERUS`, followed by the account password (checked against a stored MD5 or SHA-1 hash) and a command. The SMS command list includes `find`, `siminfo`, `lock`, `alarm`, `call`, `takepicture`, `capturevideo`, `screenshot`, `wipe` and `reboot`. Locking and wiping use the device-administration API (`lockNow`, `resetPassword`, `wipeData`). Screenshots and reboots require root. Results go back in two ways: HTTP POSTs to `https://www.cerberusapp.com/comm/*.php` (`sendlocation`, `sendmessage`, `sendpicture`, `sendvideo2`, `sendaudiofile` and others), and SMS replies through `SmsManager.sendMultipartTextMessage`, such as a Google Maps link sent from `TrackService`.

Concealment is extensive. `CerberusService.hide()` disables the launcher component. `StartReceiver` reopens the app when the user dials a code (default `23723787`, "CERBERUS" on a keypad) and cancels the call. Capture activities are excluded from the recent-apps list, and device administration has to be revoked before the app can be uninstalled. `SmsReceiver` runs at priority 2147483647 and calls `abortBroadcast()` on every incoming SMS. It then calls `clearAbortBroadcast()` for anything that is not a valid Cerberus command, so only command messages are hidden from the user. Even that works only on old Android versions: from Android 4.4 onwards, aborting `SMS_RECEIVED` no longer stops the default SMS app from receiving the message [14].

**Transport security.** `FakeTrustManager.checkServerTrusted()` is empty, and `FakeSocketFactory` is used by all three HTTP helpers (`Utils.doHttpGet`, `doHttpPost`, `postFile`). Every connection to the backend therefore accepts any certificate. An attacker on the network could intercept the login and all uploaded victim data despite HTTPS [7], the kind of insecure data handling Liu et al. found across consumer spyware [3].

FlowDroid finished in about 6 seconds and reported one result: 14 sources reaching `DefaultHttpClient.execute` in `Utils.doHttpPost`. Six are location reads: in `replyConnect()` and in `TrackService`'s periodic update (both sent to `sendlocation.php`), and `TrackService`'s final location (sent to `sendemail.php`). Five are SMS-log and call-log reads in `Utils.viewSmsLog` (including its contact-name lookup) and `viewCallLog`, sent to `sendmessage.php`. Three come from a contact number chosen during setup (sent to `backupconf.php`). FlowDroid therefore independently confirms the location flow that we and the LLM review found in `replyConnect()`. It could not see the SMS replies, because our sink file has no `SmsManager` sinks, nor the media uploads, because files are not modelled as sources.

Cerberus is sold for protecting one's own phone. Installed on someone else's phone, the same features (hidden icon, silent commands, audio, camera, call and SMS logs) amount to covert monitoring. The code cannot tell which of the two situations applies.

## 3.4 Comparison

| | Sample 01 LetMeSpy | Sample 02 mSpy Lite | Sample 03 Cerberus |
|:---------------|:-----------------------------|:-----------------------------|:-----------------------------|
| SMS | In and out, uploaded | Collected, uploaded | SMS log on command |
| Call log | Collected, uploaded | Collected, uploaded | On command |
| Location | Collected, uploaded | Collected; panic mode | On command and tracking |
| Contacts | Permission only | Collected | Name lookup for logs |
| Microphone | 60 s recording on push | Not found | Recording on push |
| Camera | Not found | QR pairing only | Photos, video |
| Commands | GCM: `record`, `volume` | Firebase: wake-up, unlink | C2DM (24) and SMS (19) commands |
| Upload | HTTPS POST | HTTPS (Retrofit) | HTTPS POST, SMS replies |
| **Concealment** | Icon hiding, dial code, disguised file | None found; foreground notification | Icon hiding, dial code, hidden command SMS, device admin |
| TLS validation | Default | Default | Disabled |
| FlowDroid | 1 result, 14 sources | Inconclusive (memory) | 1 result, 14 sources |

Table: Capabilities confirmed in code. "Not found" means not found in the inspected code, not proven absent.

All three apps collect the core stalkerware data. Concealment separates them: LetMeSpy and Cerberus are built to go unnoticed, while the mSpy Lite build behaves like an overt parental-control app. Appendix A maps the capabilities to MITRE ATT&CK for Mobile, and Appendix B lists indicators.

# 4. Manual Validation by Reverse Engineering

For each automated lead we opened the method in JADX, used ApkTool's Smali output where the decompiled Java was unclear, and followed callers and callees until we reached both the collection point and the network call. This corrected two of our own first impressions: we had read Cerberus's `abortBroadcast()` as hiding every SMS, and taken `cp.mspyonline.com` for mSpy's upload server (Table 3).

| Finding | Automated signal | What manual inspection showed | Outcome |
|:-------------------|:--------------------|:-----------------------------------------|:-------------------|
| S01 SMS, call, location upload | FlowDroid: DB read → `PostString` | `SmsIn` → `WriterSQL.addMsg` → DB → `Sender` → HTTP | Confirmed; DB step found by hand |
| S01 audio recording | None (files not modelled) | `PushReceiver` → `runAction` → `runRecord` → `sendFile` | Manual only |
| S02 data upload | FlowDroid failed | `DataSenderService` → Retrofit `Call.execute`, base URL in `common.c.a` | Manual only |
| S02 panic mode | Push action names | Started from the child's shortcut or uninstall screen | Child-initiated |
| S03 location upload | FlowDroid: `replyConnect` → `doHttpPost` | Passive last-known location → `sendlocation.php` | Confirmed by both |
| S03 SMS hiding | API census: `abortBroadcast` | Abort, then `clearAbortBroadcast` for non-commands | Command SMS only, Android < 4.4 |

Table: Automated leads and what manual inspection added.

Four lessons came out of this. First, **databases break taint chains**: FlowDroid cannot link `SmsMessage.getMessageBody()` to a later `Cursor.getString()` on the same row, so for LetMeSpy it saw only the second half of the flow. Second, **library-mediated sinks are invisible** unless modelled, as the Retrofit upload in Sample 02 shows. Third, **some behaviour depends on the runtime environment**, such as the Android version for SMS hiding or root for screenshots. Fourth, **LLM output has to be checked against the code**: the GPT-6 answers matched our findings, but one historical Sample 02 prompt that claimed to contain `n.a(Cursor)` actually contained `n.<init>(Handler)`, so we discarded its conclusion.

# 5. Discussion and Limitations

**Was static analysis appropriate?** Yes, and we would choose it again. Execution was not allowed, and static analysis covers code paths that only a remote command triggers, such as LetMeSpy's recording or Cerberus's wipe, which a dynamic session could easily miss. Its weak points were just as clear. FlowDroid did not scale to mSpy Lite. Our source/sink model misses SMS sending, modern HTTP libraries and file uploads. Generic sources need context, and obfuscation slowed reading. Nothing we did shows that data actually left a device.

**Would dynamic analysis be better?** It would complement static analysis rather than replace it. In an isolated emulator with DNS sinkholing and a TLS-intercepting proxy, we could record real request contents, test whether Cerberus accepts a forged certificate, and see what the user actually notices: notifications, the icon, and SMS visibility on old and new Android versions. Static results tell us what to trigger, for example a crafted `CERBERUS` SMS sent through the emulator console. The limits are anti-emulator checks, dead backends (Google has shut down C2DM), push channels we cannot forge, and the ethics of contacting real stalkerware servers.

**Implications for detection.** The concealment features are themselves visible to static analysis, which suggests cheap triage rules for scanners and app-vetting services: (a) a call to `setComponentEnabledSetting` in the app's own code, used to hide the launcher icon; (b) a `NEW_OUTGOING_CALL` receiver that cancels calls with `setResultData`; (c) an `SMS_RECEIVED` receiver that calls `abortBroadcast`; (d) an `X509TrustManager` with an empty `checkServerTrusted`; (e) a `BIND_DEVICE_ADMIN` receiver. MITRE suggests vetting for icon-suppression APIs and `BIND_DEVICE_ADMIN` [6], [15]. On our samples, (a) and (b) fire for LetMeSpy, all five for Cerberus and none for mSpy Lite, matching our manual verdict. Three samples cannot measure accuracy, and (e) also fires for legitimate anti-theft and enterprise apps, so these rules flag apps for review rather than deliver verdicts.

**Limitations.** FlowDroid results depend on the source/sink model, call graph and memory, and its two results are aggregates whose paths we checked by hand. Decompilers can be wrong, the LLM saw our notes rather than complete code, and our conclusions apply to these three builds only, which are old (C2DM, Apache HttpClient, target SDK 14–25); current versions may behave differently.

# 6. Conclusion

All three samples collect and upload SMS, call logs and location; LetMeSpy and Cerberus add remote microphone recording, and Cerberus adds the camera, remote lock and wipe. Concealment, not data collection, sets them apart. FlowDroid confirmed two of the three upload paths, and manual reverse engineering connected collection, storage and upload. Static analysis shows what an app is built to do; whether an installation is stalkerware depends on consent, which only its context can answer.

**AI acknowledgement.** Generative AI was used for the LLM static triage in Section 2.2 (GPT-6 reviews in `results/llm_audit_v3/`; early prompts in `results/llm_answers/`) and for drafting, editing and formatting support. All technical analysis, manual inspection, automated APK checks (`tools/verify/verify_findings.py`) and conclusions were verified against the code by the authors.

# References

[1] Coalition Against Stalkerware, "Information for tech companies." https://stopstalkerware.org/information-for-tech-companies/

[2] Electronic Frontier Foundation, "Stalkerware," *Surveillance Self-Defense* glossary. https://ssd.eff.org/glossary/stalkerware

[3] E. Liu, S. Rao, S. Havron, G. Ho, S. Savage, G. M. Voelker and D. McCoy, "No Privacy Among Spies: Assessing the Functionality and Insecurity of Consumer Android Spyware Apps," *PoPETs*, vol. 2023, no. 1, pp. 207–224, 2023. doi:10.56553/popets-2023-0013

[4] A. Vijay, L. A. Saavedra and A. Hutchings, "Catch Me If You Scan: A Longitudinal Analysis of Stalkerware Evasion Tactics," in *Proc. APWG Symposium on Electronic Crime Research (eCrime)*, 2025, pp. 1–16. doi:10.1109/eCrime66972.2025.11327931

[5] S. Arzt, S. Rasthofer, C. Fritz et al., "FlowDroid: Precise Context, Flow, Field, Object-sensitive and Lifecycle-aware Taint Analysis for Android Apps," in *Proc. PLDI*, 2014, pp. 259–269. doi:10.1145/2594291.2594299

[6] MITRE ATT&CK for Mobile, "T1628: Hide Artifacts." https://attack.mitre.org/techniques/T1628/

[7] OWASP, "Mobile Application Security Verification Standard (MASVS)," MASVS-NETWORK. https://mas.owasp.org/MASVS/

[8] Android Developers, "Request app permissions." https://developer.android.com/training/permissions/requesting

[9] Malwarebytes Labs, "Parental monitoring apps: how do they differ from stalkerware?," July 2019. https://www.malwarebytes.com/blog/news/2019/07/parental-monitoring-apps-how-do-they-differ-from-stalkerware

[10] Regulation (EU) 2016/679 (General Data Protection Regulation), *OJ L 119*, 4 May 2016, pp. 1–88.

[11] Skylot, "jadx: Dex to Java decompiler." https://github.com/skylot/jadx

[12] Android Open Source Project, "Dalvik executable format." https://source.android.com/docs/core/runtime/dex-format

[13] ApkTool. https://apktool.org

[14] S. Main and D. Braun, "Getting Your SMS Apps Ready for KitKat," Android Developers Blog, Oct. 2013. https://android-developers.googleblog.com/2013/10/getting-your-sms-apps-ready-for-kitkat.html

[15] MITRE ATT&CK for Mobile, "T1626.001: Abuse Elevation Control Mechanism: Device Administrator Permissions." https://attack.mitre.org/techniques/T1626/001/

[16] J. Klein and E. Rigaut, "Static and Dynamic Software Security Analysis — Course Lectures (Call Graphs and IFDS Taint Analysis)," University of Luxembourg, 2026.

[17] Android Developers, "Application Fundamentals." https://developer.android.com/guide/components/fundamentals

# Appendix A. Mapping to MITRE ATT&CK for Mobile

Table 4 maps the capabilities we confirmed in code to ATT&CK for Mobile techniques [6], [15]. The mapping is at the "implemented" level of evidence: it says what the code can do, not what was observed. ATT&CK's software entry S0480 "Cerberus" describes an unrelated Android banking trojan, not the LSDroid anti-theft app analysed here.

| Technique | ID | LetMeSpy | mSpy Lite | Cerberus |
|:-----------------------------------------------|:-------------|:--------------|:--------------|:------------------|
| Protected User Data: SMS Messages | T1636.004 | Yes | Yes | On command |
| Protected User Data: Call Log | T1636.002 | Yes | Yes | On command |
| Protected User Data: Contact List | T1636.003 | – | Yes | Name lookup |
| Location Tracking | T1430 | Yes | Yes | Yes |
| Audio Capture | T1429 | On push | – | On push |
| Video Capture | T1512 | – | – | Photos, video |
| Screen Capture | T1513 | – | – | Root only |
| System Network Configuration Discovery | T1422 | – | IMEI, IMSI, number | IMEI, IMSI, SIM, number |
| Software Discovery | T1418 | – | Installed apps | – |
| Event Triggered Execution: Broadcast Receivers | T1624.001 | Boot | Boot | Boot |
| Application Layer Protocol: Web Protocols | T1437.001 | HTTPS, GCM | HTTPS, Firebase | HTTPS, C2DM |
| Out of Band Data | T1644 | – | – | SMS commands |
| SMS Control | T1582 | – | – | Hides command SMS, sends replies |
| Hide Artifacts: Suppress Application Icon | T1628.001 | Yes | – | Yes |
| Masquerading: Match Legitimate Name or Location | T1655.001 | Crash-dump file name | – | – |
| Abuse Elevation Control Mechanism: Device Administrator Permissions | T1626.001 | – | – | Yes |
| Impair Defenses: Device Lockout | T1629.002 | – | – | `lockNow` |
| Indicator Removal on Host: File Deletion | T1630.002 | – | – | Factory reset (`wipe`) |

Table: Capabilities confirmed in code, mapped to ATT&CK for Mobile techniques.

# Appendix B. Indicators

| Sample | SHA-256 |
|:----------|:------------------------------------------------------------------|
| sample_01 | `26deed22f8f2b611a1aeb2abb03d65fde6a31674abbcf09a9d19a85a1b91bbca` |
| sample_02 | `2f3a354527bc832ccbaae4ab3c1ac71559b3df284873e0a91f90278bdb765d3b` |
| sample_03 | `0a3f396289d0e43afa4bfe5954e99e66e3f4cb4f0454b6105c72b37a67067d08` |

Table: SHA-256 hashes of the three samples.

| Sample | Network | On the device |
|:----------|:-----------------------------------------|:-----------------------------------------|
| S01 LetMeSpy | `https://letmespy.com/api/` (form POST); `…/api/index.php?v=` (multipart upload of recordings) | Dial code `123456#`; recording file `failure_dump.dbx`; GCM commands `record`, `volume` |
| S02 mSpy Lite | `https://pipe.thd.cc/play/` (Retrofit: `child/send`, `child/startPanic`, `child/requestPair`); `https://cp.mspyonline.com/` (control-panel link only) | Persistent foreground notification; "Panic" home-screen shortcut |
| S03 Cerberus | `https://www.cerberusapp.com/comm/` + `sendlocation`, `sendmessage`, `sendpicture`, `sendvideo2`, `sendaudiofile`, `sendemail`, `backupconf` (`.php`); SMS replies to the commanding number | Dial code `23723787`; SMS prefix `CERBERUS`; device-admin receiver; `FakeTrustManager` |

Table: Network and on-device indicators. Package names are in Table 1.

# Appendix C. Automated Re-checks

`tools/verify/verify_findings.py` re-checks the report against the course APKs and our FlowDroid output. It uses a small DEX and binary-manifest parser (`tools/verify/apkread.py`) and never installs or runs a sample:

```
python3 tools/verify/verify_findings.py --apk-dir <folder with sample_0X.apk> --repo .
```

On 7 December 2026 all 38 checks passed. They cover the three hashes and package identities, and the following findings:

- **S01:** SMS capture without abort, content observers, the HTTP upload, the 60 s recording and its multipart upload, icon hiding, the `123456#` dial code, and the absence of contact queries.
- **S02:** the Retrofit base URL, the control-panel link, the uploader, the call-log sensor, the phone identifiers, the foreground service, the absence of icon hiding, and panic mode being started by the child.
- **S03:** abort-then-release SMS handling, icon hiding, the `23723787` dial code, device-admin calls, root-only commands, the empty trust manager, endpoints, SMS replies, the 24 push and 19 SMS commands, audio recording, and recents exclusion.
- **FlowDroid:** the source breakdowns for S01 and S03, and the out-of-memory runs for S02.
- **Detection rules:** the five concealment rules of Section 5.
