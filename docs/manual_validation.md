# Manual Validation Notes (Reverse Engineering Cross-Check)

Purpose: Section 3 of the project brief asks us to manually inspect and validate a
subset of the static-analysis findings by reverse engineering the APKs. We used the
smali-style disassembly produced by our own DEX disassembler (`tools/apkstatic.py
disasm`, output under `results/<sample>/smali/`) as the equivalent of a
JADX/ApkTool decompilation view, and cross-checked it against the LLM triage verdicts
(`results/llm_findings.md`). No APK was ever executed or installed.

## Validated findings

### sample_01 — pl.lidwin.letmespy ("LetMeSpy")
- `results/sample_01/smali/pl/lidwin/letmespy/SmsIn.smali`, `onReceive()`:
  reads the `"pdus"` extra from the SMS_RECEIVED broadcast, calls
  `SmsMessage.createFromPdu`, extracts `getMessageBody()`,
  `getOriginatingAddress()`, `getTimestampMillis()` and passes all three to
  `Lpl/lidwin/letmespy/library/WriterSQL;->addMsg(...)`. Confirms silent SMS capture
  into a local database. Matches LLM verdict on the same method.
- `library/Sender.smali` (+ `Sender$sendLogTask`, `sendFileTask`, ...): Apache
  HttpClient `BasicNameValuePair` POSTs to `https://letmespy.com/api/index.php?v=`
  (from `results/sample_01/sample_01.iocs.json`). Exfiltration channel confirmed.
- Manifest (`sample_01.manifest.json`): exported receivers `SmsIn`
  (SMS_RECEIVED / SMS_DELIVER), `CallReceiver` (NEW_OUTGOING_CALL), `StartReceiver`
  (BOOT_COMPLETED) plus `RECORD_AUDIO`, `READ_SMS`, `READ_CALL_LOG`,
  `ACCESS_FINE_LOCATION` permissions — consistent with the code behaviour.

### sample_02 — com.mspy.lite ("mSpy Lite")
- `results/sample_02/smali/com/mspy/lite/child/service/DataSenderService.smali`:
  obtains greenDAO DAOs (`ApplicationItemDao`, `CallItemDao`, `SmsItemDao`,
  `LocationItemDao`, `ContactItemDao`) from the database helper, packs them and
  uploads via `retrofit2.Call.execute()`; logs `"Data Sent! Size: ..."`. C2 base URL
  `https://cp.mspyonline.com/` and telemetry pipe `https://pipe.thd.cc/play/` found in
  `com/mspy/lite/common/c/a.smali` and the parent UI classes.
- Manifest: `DataSenderService` exported, `allowBackup=false`, `BILLING`
  permission, receivers for `PACKAGE_ADDED/REMOVED`, `BOOT_COMPLETED`,
  `MY_PACKAGE_REPLACED` and push actions — matches the "collect installed apps and
  device data, sync periodically" behaviour.

### sample_03 — com.lsdroid.cerberus ("Cerberus")
- `results/sample_03/smali/com/lsdroid/cerberus/SmsReceiver.smali`: calls
  `abortBroadcast()` on every SMS (hides intercepted/command messages from the user),
  splits messages containing `"##"` (and `"**"`), checks keyword `"CERBERUS"`, reads
  `conf.xml` shared prefs (`hash`, `number1..3`, `findnopass`) and forwards the
  command to `CerberusService`. Confirms SMS-based C2.
- `CerberusService.smali`: a single command string lists
  `"find siminfo lock unlock alarm message speak call takepicture capturevideo
  screenshot wipe wipesd startemergency stopemergency enabledata enablewifi
  enableroaming reboot"`, and `onStartCommand` dispatches each token (e.g. `"WIPE "`,
  `"LOCK "`, `"CALL "` + `android.intent.action.CALL`, `"TAKEPICTURE "`,
  `"SCREENSHOT "`, `"REBOOT "`) — remote control confirmed.
- `TrackService.smali`: `Location.getLatitude()/getLongitude()`,
  `Geocoder.getFromLocation(...)`, builds `" ( http://maps.google.com/maps?q=loc:"`
  and sends it with `SmsManager.getDefault()` — location exfiltration by SMS
  confirmed (this is one of the 2 taint flows our tracker found).
- IoCs (`sample_03.iocs.json`): `https://www.cerberusapp.com/comm/*.php`
  (login, ping, s.php, sendlocation, sendpicture, sendmessage, ...) — HTTP C2 panel
  endpoints.

## Discrepancies and limitations observed during validation
1. **Intra-procedural taint misses cross-method flows.** Our taint tracker
   (`sample_0X.taint.json`) found 0 flows in sample_01 and only 11 in sample_02,
   yet manual reading clearly shows cross-method flows (e.g. in sample_01,
   `SmsIn.onReceive` writes to `WriterSQL`, which is later read by
   `LMSService` and POSTed by `Sender`). FlowDroid-style tools solve this with
   alias/ICC analysis; our lightweight tracker deliberately does not.
2. **Sink regexes miss library-mediated sinks.** sample_02 exfiltrates through
   Retrofit2 (`retrofit2.Call.execute()`), which our `sources_sinks.txt` HttpPost
   patterns do not cover; the LLM triage + manual reading caught it. Adding
   library-aware sink models would improve recall.
3. **Small number of unresolved references.** 25 / 31 / 8 method refs
   (samples 01/02/03) could not be resolved, all involving rare opcodes
   (switch payloads, `invoke-*/range` edge cases). They do not affect any finding
   above but show the disassembler is not 100% complete.
4. **LLM verdicts were treated as leads, not ground truth.** All 30 curated LLM
   answers required a code reference; every verdict we kept was confirmed in the
   smali excerpts above. Two prompts about generic logging helpers were answered
   "not suspicious" and were dropped.
5. **Obfuscation in sample_02** (class names `a`, `b`, `c`, ...) did not prevent
   analysis because we work at the DEX method-reference level, but it does defeat
   naive string-based grep approaches.

## Was static analysis appropriate? Would dynamic analysis be better?
- Static analysis was the right choice here: the brief forbids executing the samples,
  and even in a controlled lab, running stalkerware is risky (it may try to exfiltrate
  to real C2 servers, damage the device, or detect the analysis environment).
- Dynamic analysis (e.g. on an emulator with network sinkholing, using Frida/MobSF)
  would complement our results: it would confirm which permissions are actually
  requested at runtime, capture the real HTTP(S) traffic (including any TLS-pinned
  or certificate-pinned endpoints such as sample_03's `FakeSocketFactory`), and
  reveal whether the apps behave differently under analysis. Given the 6-page limit
  and the no-execution constraint of the course, we did not perform it, but we
  discuss expected differences in Section 5 of the report.
