# Errata for LLM audit v3

The JSON records in this folder are kept exactly as recorded. This note corrects the **FlowDroid context** they quote, which came from our own earlier reading of the FlowDroid XML, not from the model. Checked against `results/flowdroid/app1.xml` and `app3.xml` on 7 December 2026.

## Sample 03: `sample_03_replyConnect.json`, `assessment_summary.md` §3

**Recorded:** "The reconstructed path concerned configuration backup data; it should not be presented as independent confirmation of the replyConnect location flow."

**Correct:** The single FlowDroid result (sink: `DefaultHttpClient.execute` in `Utils.doHttpPost`) has 14 source statements:

| Sources | Method | Destination |
|---|---|---|
| 2 (`getLatitude`, `getLongitude`) | `CerberusService.replyConnect()` | `comm/sendlocation.php` |
| 2 | `TrackService$5.run()` | `comm/sendlocation.php` |
| 2 | `TrackService.onDestroy()` → `Utils.sendEmail` | `comm/sendemail.php` |
| 2 + 1 | `Utils.viewSmsLog` (incl. `getContactByAddr`) → `sendSmsLog` | `comm/sendmessage.php` |
| 2 | `Utils.viewCallLog` → `sendCallLog` | `comm/sendmessage.php` |
| 3 | `FirstSimChecker.onActivityResult` → `saveConfig` → `Utils.backupConf` | `comm/backupconf.php` |

FlowDroid therefore **does** independently confirm the `replyConnect()` location flow, and also the SMS-log and call-log uploads. Only 3 of the 14 sources are configuration backup data.

## Sample 01: `assessment_summary.md` §3

**Recorded:** "Its reconstructed paths primarily concern database-derived information."

**Clarification:** 12 of the 14 sources are `Cursor.getString` reads in `WriterSQL.getMsgs` (4), `getCalls` (5) and `getLoc` (3), so stored **SMS**, call and location records reach `MyIO.PostString` → `https://letmespy.com/api/`. The remaining 2 are the login and registration form fields, which come from FlowDroid's built-in UI sources. The statement that the result does not cover the microphone-recording upload remains correct.
