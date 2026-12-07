# Manual Validation Notes (Reverse-Engineering Cross-Check)

Section 3 of the project brief asks us to inspect a subset of the static-analysis findings by hand and validate them. For each automated lead, we opened the method in **JADX 1.5.7**. Where the decompiled Java was unclear, we used **ApkTool 3.0.3** Smali (manifest decoding log: `results/metadata/apktool-manifests.log`). We then followed callers and callees until we reached both the point where data is collected and the network call. Early cross-checks also used the Smali-style output of our own disassembler (`tools/apkstatic.py disasm`, written to `results/<sample>/smali/`, which is not committed). No APK was installed or executed.

Every statement below is re-checked automatically by `tools/verify/verify_findings.py` (38 checks; IDs in `docs/findings.json`).

## Validated findings

### sample_01: LetMeSpy (`pl.lidwin.letmespy` 1.05)

- **SMS capture.** `SmsIn.onReceive` (priority 999) reads the `pdus` extra and calls `SmsMessage.createFromPdu`. It passes `getMessageBody()`, `getOriginatingAddress()` and `getTimestampMillis()` to `WriterSQL.addMsg`. It does **not** call `abortBroadcast`, so the user still sees the message.
- **Outgoing SMS and calls.** `LMSService.onCreate` registers content observers on `content://sms` and on `CallLog.Calls`, which feed `SmsOut` and `CallOutIn`.
- **Upload.** `Sender` reads stored records through `WriterSQL.getMsgs`, `getCalls` and `getLoc`. It posts them through `MyIO.PostString` to `https://letmespy.com/api/`, using Apache `DefaultHttpClient` with `BasicNameValuePair` form fields.
- **Remote recording.** `PushReceiver` (GCM) calls `Action.runAction`, which knows two commands: `volume`, which adjusts the volume, and `record`. `runRecord` starts `MediaRecorder` on the microphone for 60 s (constant `0xEA60` ms) and writes to `failure_dump.dbx`. `Sender.sendFile` posts an `a=file` record and starts `Sender$sendFileTask`, which uploads the recording with `MyIO.PostFile` as `multipart/form-data` (field `uploadedfile`) to `https://letmespy.com/api/index.php?v=…`.
- **Concealment.**
  - `DashboardActivity.hideIcon()` and `showIcon()` call `setComponentEnabledSetting` on the launcher component.
  - `CallReceiver` watches `NEW_OUTGOING_CALL`. When the dialled number is `123456#`, it starts the app and calls `setResultData(null)`, which cancels the call.
- `READ_CONTACTS` is declared, but no `ContactsContract` query was found in the app's code.

### sample_02: mSpy Lite (`com.mspy.lite` 1.4.2)

- **Collection.** The child-side sensors cover APPS, CONTACTS, CALLS, SMS, LOCATIONS and PHONE_INFO (`SensorType` also lists GEO_FENCING, PANIC and OTHER).
  - `child/sensor/n` observes `CallLog.Calls` and stores number, type, duration and date via `CallItemDao`. It first checks the `READ_CALL_LOG` runtime permission.
  - `child/sensor/q` reads `getDeviceId`, `getSubscriberId`, `getSimSerialNumber` and `getLine1Number`.
- **Upload.** `DataSenderService` (a GCM network-manager task) uploads the stored records with `retrofit2.Call.execute()` and logs `"Data Sent! Size: …"`. The Retrofit base URL is returned by `common/c/a.I()` as `https://pipe.thd.cc/play/` and is used by `child/b/b`, `common/a/b` and `parent/a/c`. The endpoint `child/send` is a Retrofit annotation.
- **Correction to earlier notes.** `https://cp.mspyonline.com/` is **not** the upload endpoint. It appears only in parent-side UI code as a link to the web control panel: `SensorsViewActivity`, `ManageSubscriptionActivity`, `AccountUnlinkedInfoFragment`, `LogsDetailsInCpDialog` and `NotificationsController`.
- **Panic mode is started by the child.** `PanicStartActivity` is launched from a home-screen shortcut (`INSTALL_SHORTCUT`, created in `common/d/c`) or from the panic button on `UninstallScreenActivity`. On the child side, `ChildFlowController` handles the push actions `PAIR_CONFIRMED`, `WAKEUP`, `UNLINK` and `PANIC_STOP`. `PANIC_START` is handled on the parent side (`DataFlowController`).
- **Transparency.**
  - `ChildForegroundService` calls `startForeground`, so Android shows a persistent notification.
  - `GrantPermissionsActivity` requests runtime permissions.
  - No `setComponentEnabledSetting` (icon hiding) was found.
  - `Camera.open` occurs only in the QR-code scanner libraries used for pairing.

### sample_03: Cerberus (`com.lsdroid.cerberus` 2.3)

- **SMS commands.**
  - `SmsReceiver` (priority 2147483647) calls `abortBroadcast()` as its first instruction. It then calls `clearAbortBroadcast()` when the message has no extras, no sender or body, or does not start with `CERBERUS`.
  - A valid command (`CERBERUS <password> <command>`, with the password compared against an MD5 or SHA-1 hash in `conf.xml`) is forwarded to `CerberusService`.
  - So only command messages stay hidden, and only on Android versions before 4.4.
- **Command set.**
  - SMS (19 commands, one string in `CerberusService.<init>`): `find siminfo lock unlock alarm message speak call takepicture capturevideo screenshot wipe wipesd startemergency stopemergency enabledata enablewifi enableroaming reboot`.
  - C2DM push (`C2DMReceiver.handleMessage`, 24 commands): `ALARM CALL CALLLOG CAPTUREVIDEO CONNECT DEVICEINFO HIDE HISTORY LOCK MESSAGE REBOOT RECORDAUDIO SCREENSHOT SMS SMSLOG STARTEMERGENCY START_TRACKING STOPEMERGENCY STOP_TRACKING TAKEPICTURE UNHIDE UNLOCK WIPE WIPESD`.
  - `lock`, `unlock` and `wipe` use `DevicePolicyManager` (`lockNow`, `resetPassword`, `wipeData`). `screenshot` and `reboot` go through `/system/bin/su`, so they need root.
- **Upload channels.**
  - `Utils.doHttpPost`, `doHttpGet` and `postFile` send data to `https://www.cerberusapp.com/comm/*.php` (`sendlocation`, `sendmessage`, `sendpicture`, `sendvideo2`, `sendaudiofile`, `sendemail`, `backupconf`, …).
  - Replies are also sent as SMS through `SmsManager.sendMultipartTextMessage`. For example, `TrackService.onDestroy` builds a `maps.google.com/maps?q=loc:` link.
- **Concealment.**
  - `CerberusService.hide()` disables the launcher component.
  - `StartReceiver` (`NEW_OUTGOING_CALL`) opens the app when the user dials the configured code (default `23723787`) and cancels the call.
  - Capture activities set `excludeFromRecents`.
  - `AdminReceiver` registers device administration.
- **Transport security.** `FakeTrustManager.checkClientTrusted` and `checkServerTrusted` are empty. `FakeSocketFactory` is registered for `https` in all three HTTP helpers.

## Cross-check with the automated tools

| Finding | Automated signal | Manual result |
|---|---|---|
| S01 SMS/call/location upload | FlowDroid: 12 `Cursor.getString` reads in `WriterSQL` reach `DefaultHttpClient.execute` | Confirmed. The collection-to-database half (`SmsIn` → `addMsg`) was found manually, because the database breaks the taint chain. |
| S01 recording | None (files are not modelled as sources) | Manual only |
| S02 upload | FlowDroid failed; our sinks do not include Retrofit or OkHttp | Manual only |
| S03 location upload | FlowDroid: `replyConnect()` and `TrackService` location → `doHttpPost` | Confirmed by both |
| S03 SMS-log and call-log upload | FlowDroid: `viewSmsLog`/`viewCallLog` → `sendmessage.php` | Confirmed by both |
| S03 location by SMS | Our single-method tracker (`sample_03.taint.json`): `TrackService.onDestroy`, `getLatitude` → `SmsManager` | Confirmed. FlowDroid missed it (no `SmsManager` sink). |
| S03 SMS hiding | API census: `abortBroadcast` | Refined: abort, then `clearAbortBroadcast` for non-commands |

## Discrepancies and limitations

1. **Our single-method tracker misses flows across methods.** It found 0 flows in sample_01, 19 flows in 11 methods of sample_02 (mostly logging in support libraries), and 4 flows in 2 methods of sample_03. FlowDroid found the cross-method paths in samples 01 and 03.
2. **Sink coverage differs between tools.** FlowDroid's file has no `SmsManager` sink, but our tracker's has. Neither covers Retrofit or OkHttp. Library-aware sink models would improve recall.
3. **FlowDroid on sample_02.** The memory watcher stopped the solver at 4.3 GB and 7.5 GB of heap. A CHA run and a single-source run also ran out of memory, and the component-wise run threw exceptions in 42 of 43 components. The only completed run had callbacks disabled. Result: inconclusive.
4. **LLM output.** The GPT-6 reviews matched the manual findings. One historical prompt for `n.a(Cursor)` actually contained `n.<init>(Handler)`, so its answer was discarded. See `results/llm_audit_v3/ERRATA.md` for a correction to the FlowDroid context recorded in that audit.
5. **Obfuscation** in sample_02 (classes `a`, `b`, `n`) slowed manual reading but did not affect API-level analysis.
6. **Unresolved references.** Our disassembler left 25, 31 and 8 method references unresolved (samples 01, 02 and 03), all involving rare opcodes. None of them affects the findings above.

## Was static analysis appropriate? Would dynamic analysis be better?

Static analysis was the right choice. The brief forbids executing the samples, and static analysis also reaches code that only a remote command triggers, such as LetMeSpy's recording or Cerberus's wipe.

Dynamic analysis in an isolated emulator with DNS sinkholing and a TLS-intercepting proxy would complement it:

- It would show real request contents.
- It would test whether Cerberus accepts a forged certificate.
- It would show what the user actually sees.

Its limits are anti-emulator checks, dead backends (Google has shut down C2DM), push channels we cannot forge, and the ethics of contacting real stalkerware servers.
