# LLM-assisted triage results

Model: Mistral Large (via Le Chat). Prompts are stored alongside for audit.

## sample_01__global_iocs

- sample: sample_01
- method: `hardcoded indicators (URLs, keys) found in DEX strings`
- verdict: **stalkerware_behavior** (confidence 0.95)
- collected_data: sms, call_log, location, microphone, files, device_id
- exfil_channel: HTTPS POST to https://letmespy.com/api/index.php (Apache HttpClient, BasicNameValuePair)
- c2_endpoint: https://letmespy.com/api/
- obfuscation: False
- rationale: The DEX hardcodes the vendor API base https://letmespy.com/api/ and index.php?v=, which the Sender class posts collected records to. The package pl.lidwin.letmespy, the SMS_RECEIVED/NEW_OUTGOING_CALL receivers and the broad permission set (READ_SMS, READ_CALL_LOG, RECORD_AUDIO, location) match commercial stalkerware, not a parental-control product.

## sample_01__pl_lidwin_letmespy_CallOutIn__logCallLog

- sample: sample_01
- method: `Lpl/lidwin/letmespy/CallOutIn;->logCallLog()`
- verdict: **stalkerware_behavior** (confidence 0.95)
- collected_data: call_log
- exfil_channel: ContentResolver.query over the call-log provider, results stored and later sent to letmespy.com/api
- c2_endpoint: https://letmespy.com/api/
- obfuscation: False
- rationale: The method queries the system call-log ContentProvider with a Cursor and reads columns (number, date, duration, type) via Cursor.getString/getInt. Bulk call-history harvesting requires READ_CALL_LOG, which the manifest requests.

## sample_01__pl_lidwin_letmespy_CallReceiver__onReceive

- sample: sample_01
- method: `Lpl/lidwin/letmespy/CallReceiver;->onReceive(Context,Intent)`
- verdict: **stalkerware_behavior** (confidence 0.9)
- collected_data: call_log, device_id
- exfil_channel: call event extras read from the NEW_OUTGOING_CALL intent and forwarded to the Sender
- c2_endpoint: https://letmespy.com/api/
- obfuscation: False
- rationale: The receiver is registered for android.intent.action.NEW_OUTGOING_CALL with PROCESS_OUTGOING_CALLS permission; it reads Intent extras (number, duration) and records outgoing calls. This monitors calls without the user's knowledge.

## sample_01__pl_lidwin_letmespy_PushReceiver__onReceive

- sample: sample_01
- method: `Lpl/lidwin/letmespy/PushReceiver;->onReceive(Context,Intent)`
- verdict: **stalkerware_behavior** (confidence 0.85)
- collected_data: none
- exfil_channel: C2DM/GCM push messages (com.google.android.c2dm.intent.RECEIVE) used as a remote command channel
- c2_endpoint: push (C2DM) -> triggers collection/sending actions
- obfuscation: False
- rationale: The manifest registers this receiver for c2dm.intent.RECEIVE with a custom permission; push is used to wake the app and trigger collection cycles remotely, a common stalkerware C2 pattern.

## sample_01__pl_lidwin_letmespy_SmsIn__onReceive

- sample: sample_01
- method: `Lpl/lidwin/letmespy/SmsIn;->onReceive(Context,Intent)`
- verdict: **stalkerware_behavior** (confidence 0.97)
- collected_data: sms
- exfil_channel: SMS body+sender+timestamp written to local SQLite (WriterSQL.addMsg), later POSTed to letmespy.com/api
- c2_endpoint: https://letmespy.com/api/index.php?v=
- obfuscation: False
- rationale: The receiver fires on android.provider.Telephony.SMS_RECEIVED, extracts the 'pdus' extra, rebuilds SmsMessage objects and stores getMessageBody()/getOriginatingAddress()/timestamp via WriterSQL.addMsg. Incoming SMS surveillance is a textbook stalkerware capability.

## sample_01__pl_lidwin_letmespy_SmsOut__querySMS

- sample: sample_01
- method: `Lpl/lidwin/letmespy/SmsOut;->querySMS()`
- verdict: **stalkerware_behavior** (confidence 0.95)
- collected_data: sms
- exfil_channel: SMS content provider queried via ContentResolver/Cursor, stored locally, later exfiltrated to letmespy.com/api
- c2_endpoint: https://letmespy.com/api/
- obfuscation: False
- rationale: The taint tracker shows ContentResolver.query -> Cursor.getInt/getString in the same method that persists messages via WriterSQL. Reading the SMS database wholesale is stalkerware behaviour, not normal app function.

## sample_01__pl_lidwin_letmespy_library_Action__runRecord

- sample: sample_01
- method: `Lpl/lidwin/letmespy/library/Action;->runRecord(String)`
- verdict: **stalkerware_behavior** (confidence 0.95)
- collected_data: microphone
- exfil_channel: MediaRecorder audio written to a file on external storage, later uploaded with Sender.sendFile to letmespy.com/api
- c2_endpoint: https://letmespy.com/api/index.php?v=
- obfuscation: False
- rationale: The method configures MediaRecorder (setAudioSource, start) and writes the recording to external storage. Ambient audio recording requires RECORD_AUDIO, which is declared in the manifest; combined with the upload endpoint this is covert surveillance.

## sample_01__pl_lidwin_letmespy_library_LocatorPlay__onLocationChanged

- sample: sample_01
- method: `Lpl/lidwin/letmespy/library/LocatorPlay;->onLocationChanged(Location)`
- verdict: **stalkerware_behavior** (confidence 0.85)
- collected_data: location
- exfil_channel: Location stored via WriterSQL, then uploaded to letmespy.com/api by Sender.sendLoc
- c2_endpoint: https://letmespy.com/api/
- obfuscation: False
- rationale: Second location listener variant; same pattern of reading getLatitude/getLongitude and persisting. Duplicated listeners suggest aggressive tracking.

## sample_01__pl_lidwin_letmespy_library_LocatorPlay__writeFirstLocation

- sample: sample_01
- method: `Lpl/lidwin/letmespy/library/LocatorPlay;->writeFirstLocation()`
- verdict: **stalkerware_behavior** (confidence 0.8)
- collected_data: location
- exfil_channel: First-fix location written to the local DB for later upload to letmespy.com/api
- c2_endpoint: https://letmespy.com/api/
- obfuscation: False
- rationale: Persists an initial GPS fix; consistent with the app reporting the device position as soon as it is available.

## sample_01__pl_lidwin_letmespy_library_Locator__getLocation

- sample: sample_01
- method: `Lpl/lidwin/letmespy/library/Locator;->getLocation()`
- verdict: **stalkerware_behavior** (confidence 0.9)
- collected_data: location
- exfil_channel: LocationManager.requestLocationUpdates with a pending intent; updates exfiltrated to letmespy.com/api
- c2_endpoint: https://letmespy.com/api/
- obfuscation: False
- rationale: The method calls LocationManager.requestLocationUpdates, establishing persistent location collection. ACCESS_FINE_LOCATION is declared in the manifest for exactly this.

## sample_01__pl_lidwin_letmespy_library_Locator__onLocationChanged

- sample: sample_01
- method: `Lpl/lidwin/letmespy/library/Locator;->onLocationChanged(Location)`
- verdict: **stalkerware_behavior** (confidence 0.95)
- collected_data: location
- exfil_channel: Location lat/long persisted via WriterSQL and sent by Sender.sendLoc to https://letmespy.com/api/
- c2_endpoint: https://letmespy.com/api/
- obfuscation: False
- rationale: onLocationChanged reads Location.getLatitude/getLongitude and stores them; Locator.getLocation registers requestLocationUpdates. Continuous GPS tracking is the core stalkerware feature here.

## sample_01__pl_lidwin_letmespy_library_WriterSQL__getCall

- sample: sample_01
- method: `Lpl/lidwin/letmespy/library/WriterSQL;->getCall()`
- verdict: **suspicious** (confidence 0.8)
- collected_data: call_log
- exfil_channel: Single queued call row returned for sending
- c2_endpoint: https://letmespy.com/api/
- obfuscation: False
- rationale: Per-record getter for call-log rows in the Sender loop.

## sample_01__pl_lidwin_letmespy_library_WriterSQL__getCalls

- sample: sample_01
- method: `Lpl/lidwin/letmespy/library/WriterSQL;->getCalls()`
- verdict: **suspicious** (confidence 0.85)
- collected_data: call_log
- exfil_channel: Queued call-log rows read back for upload to letmespy.com/api by Sender.sendCall
- c2_endpoint: https://letmespy.com/api/
- obfuscation: False
- rationale: Same staging pattern for call records; pairs with CallOutIn.logCallLog which fills the table.

## sample_01__pl_lidwin_letmespy_library_WriterSQL__getLoc

- sample: sample_01
- method: `Lpl/lidwin/letmespy/library/WriterSQL;->getLoc()`
- verdict: **suspicious** (confidence 0.85)
- collected_data: location
- exfil_channel: Queued location rows read back for upload by Sender.sendLoc to letmespy.com/api
- c2_endpoint: https://letmespy.com/api/
- obfuscation: False
- rationale: Staging getter for GPS fixes; confirms location exfiltration path.

## sample_01__pl_lidwin_letmespy_library_WriterSQL__getMsg

- sample: sample_01
- method: `Lpl/lidwin/letmespy/library/WriterSQL;->getMsg()`
- verdict: **suspicious** (confidence 0.8)
- collected_data: sms
- exfil_channel: Single queued SMS row returned for sending
- c2_endpoint: https://letmespy.com/api/
- obfuscation: False
- rationale: Per-record getter used by the Sender loop; supports the queued-exfiltration model.

## sample_01__pl_lidwin_letmespy_library_WriterSQL__getMsgs

- sample: sample_01
- method: `Lpl/lidwin/letmespy/library/WriterSQL;->getMsgs()`
- verdict: **suspicious** (confidence 0.85)
- collected_data: sms
- exfil_channel: Reads queued SMS records from the local SQLite DB so Sender can POST them to letmespy.com/api
- c2_endpoint: https://letmespy.com/api/
- obfuscation: False
- rationale: The WriterSQL getters are the exfiltration staging area: collected rows are read back and passed to Sender.sendMsg. This confirms the local DB is a queue for the C2 upload.

## sample_02__com_mspy_lite_child_sensor_n__a

- sample: sample_02
- method: `Lcom/mspy/lite/child/sensor/n;->a(Cursor)`
- verdict: **stalkerware_behavior** (confidence 0.9)
- collected_data: sms, call_log
- exfil_channel: Cursor over a content provider (SMS/call log) parsed into model objects stored in the local greenDAO DB, uploaded by DataSenderService via Retrofit2 to cp.mspyonline.com
- c2_endpoint: https://cp.mspyonline.com/
- obfuscation: True
- rationale: The taint flow shows Cursor.getColumnIndex/getInt/getLong/getString feeding Log.d and model construction. DataSenderService reads the SmsItemDao/CallItemDao DAOs and POSTs them with retrofit2 Call.execute(), confirming exfiltration.

## sample_02__global_iocs

- sample: sample_02
- method: `hardcoded indicators (URLs, keys) found in DEX strings`
- verdict: **stalkerware_behavior** (confidence 0.9)
- collected_data: location, sms, call_log, contacts, installed_apps, device_id, sim_info
- exfil_channel: Retrofit2 HTTPS upload to https://cp.mspyonline.com/ and https://pipe.thd.cc/play/
- c2_endpoint: https://cp.mspyonline.com/ (control panel), https://pipe.thd.cc/play/ (data pipe)
- obfuscation: True
- rationale: The app (com.mspy.lite) hardcodes its vendor control panel cp.mspyonline.com and a data pipe pipe.thd.cc/play. Combined with sensors for installed apps, SMS, calls, contacts, location and SIM identifiers, this is monitoring software; the 'lite/parent/child' packaging shows it is marketed as parental control but behaves like stalkerware on the child device.

## sample_03__com_lsdroid_cerberus_BillingService__onStartCommand

- sample: sample_03
- method: `Lcom/lsdroid/cerberus/BillingService;->onStartCommand(Intent,int,int)`
- verdict: **stalkerware_behavior** (confidence 0.95)
- collected_data: device_id, sim_info
- exfil_channel: TelephonyManager.getDeviceId (IMEI) put into BasicNameValuePair and POSTed to https://www.cerberusapp.com/comm/getnon.php
- c2_endpoint: https://www.cerberusapp.com/comm/getnon.php
- obfuscation: False
- rationale: The flow deviceId -> BasicNameValuePair -> HttpPost execute is explicit in the disassembly. Sending the IMEI to the vendor server fingerprints the device to the controller.

## sample_03__com_lsdroid_cerberus_BootReceiver__onReceive

- sample: sample_03
- method: `Lcom/lsdroid/cerberus/BootReceiver;->onReceive(Context,Intent)`
- verdict: **stalkerware_behavior** (confidence 0.9)
- collected_data: location
- exfil_channel: On BOOT_COMPLETED restarts tracking (LocationManager.requestLocationUpdates) so surveillance survives reboots
- c2_endpoint: persistence via RECEIVE_BOOT_COMPLETED
- obfuscation: False
- rationale: The manifest registers this receiver for android.intent.action.BOOT_COMPLETED and it re-arms location updates. Self-restarting after reboot is a hallmark of stalkerware persistence.

## sample_03__com_lsdroid_cerberus_C2DMReceiver__handleMessage

- sample: sample_03
- method: `Lcom/lsdroid/cerberus/C2DMReceiver;->handleMessage()`
- verdict: **stalkerware_behavior** (confidence 0.85)
- collected_data: none
- exfil_channel: Push (C2DM/GCM) messages fetched and dispatched as remote commands to CerberusService
- c2_endpoint: push channel -> cerberusapp.com
- obfuscation: False
- rationale: handleMessage processes c2dm push payloads and forwards command intents; combined with the SMS channel this gives the operator two C2 paths.

## sample_03__com_lsdroid_cerberus_CerberusService__getSimInfo

- sample: sample_03
- method: `Lcom/lsdroid/cerberus/CerberusService;->getSimInfo(String,boolean)`
- verdict: **stalkerware_behavior** (confidence 0.9)
- collected_data: sim_info, device_id, phone_number
- exfil_channel: SIM serial, operator, line1 number, cell location collected and sent via SMS (sendMultipartTextMessage)
- c2_endpoint: SMS + cerberusapp.com
- obfuscation: False
- rationale: Reads TelephonyManager getSimSerialNumber/getLine1Number/getSubscriberId/getCellLocation/getNetworkOperator and exfiltrates by SMS. SIM/device identity theft is typical anti-theft stalkerware behaviour.

## sample_03__com_lsdroid_cerberus_CerberusService__onStartCommand

- sample: sample_03
- method: `Lcom/lsdroid/cerberus/CerberusService;->onStartCommand(Intent,int,int)`
- verdict: **stalkerware_behavior** (confidence 0.98)
- collected_data: call_log, location, microphone, device_id, sim_info
- exfil_channel: Command intents ('call','params','wipe','lock','unlock','alarm','recordAudio','sendCallLog',...) dispatched locally; results sent to cerberusapp.com/comm/*.php or by SMS
- c2_endpoint: https://www.cerberusapp.com/comm/s.php (command fetch) + SMS replies
- obfuscation: False
- rationale: The giant if/else on intent extras dispatches to wipe, wipeSD, lock, unlock, alarm, startEmergency, sendCallLog, recordAudio and more. This is a remote-control command dispatcher, the core of Cerberus.

## sample_03__com_lsdroid_cerberus_CerberusService__replyConnect

- sample: sample_03
- method: `Lcom/lsdroid/cerberus/CerberusService;->replyConnect()`
- verdict: **stalkerware_behavior** (confidence 0.9)
- collected_data: location
- exfil_channel: Current location (lat/long/time/accuracy) posted as 'location' parameter to the vendor server
- c2_endpoint: https://www.cerberusapp.com/comm/
- obfuscation: False
- rationale: Sources Location.getLatitude/getLongitude/getTime flow into a BasicNameValuePair with the key 'location'; this is the periodic check-in of the device position.

## sample_03__com_lsdroid_cerberus_CerberusService__sendDeviceInfo

- sample: sample_03
- method: `Lcom/lsdroid/cerberus/CerberusService;->sendDeviceInfo()`
- verdict: **stalkerware_behavior** (confidence 0.9)
- collected_data: device_id, sim_info, location
- exfil_channel: Device fingerprint (IMEI, SIM, model, location) uploaded to cerberusapp.com/comm/
- c2_endpoint: https://www.cerberusapp.com/comm/
- obfuscation: False
- rationale: Aggregates Utils.deviceId and SIM info and sends them; standard device-enrollment beacon of the control server.

## sample_03__com_lsdroid_cerberus_CerberusService__wipeSD

- sample: sample_03
- method: `Lcom/lsdroid/cerberus/CerberusService;->wipeSD(String)`
- verdict: **stalkerware_behavior** (confidence 0.9)
- collected_data: files
- exfil_channel: Wipes external storage (Environment.getExternalStorageDirectory) and confirms by SMS
- c2_endpoint: remote wipe command via SMS/C2
- obfuscation: False
- rationale: The method targets the external storage directory for deletion and acknowledges by SMS. Remote destructive commands are control-panel features, not user-facing ones.

## sample_03__com_lsdroid_cerberus_ConnectivityReceiver__onReceive

- sample: sample_03
- method: `Lcom/lsdroid/cerberus/ConnectivityReceiver;->onReceive()`
- verdict: **suspicious** (confidence 0.85)
- collected_data: none
- exfil_channel: Periodic connectivity check-in POST to https://www.cerberusapp.com/comm/ping.php
- c2_endpoint: https://www.cerberusapp.com/comm/ping.php
- obfuscation: False
- rationale: The receiver triggers a background thread that posts to ping.php whenever connectivity changes; a keep-alive/beacon to the C2.

## sample_03__com_lsdroid_cerberus_SmsReceiver__onReceive

- sample: sample_03
- method: `Lcom/lsdroid/cerberus/SmsReceiver;->onReceive(Context,Intent)`
- verdict: **stalkerware_behavior** (confidence 0.98)
- collected_data: sms
- exfil_channel: Incoming SMS parsed as commands ('##' prefix, split), abortBroadcast() hides them from the user; commands dispatched to CerberusService
- c2_endpoint: SMS command channel (hidden via abortBroadcast) + https://www.cerberusapp.com/comm/s.php
- obfuscation: False
- rationale: The disassembly shows abortBroadcast() first (the user never sees the command SMS), then pdus extraction and String.contains("##")/split("##") command parsing. Hidden SMS-based C2 is a definitive stalkerware indicator.

## sample_03__com_lsdroid_cerberus_TrackService__onDestroy

- sample: sample_03
- method: `Lcom/lsdroid/cerberus/TrackService;->onDestroy()`
- verdict: **stalkerware_behavior** (confidence 0.97)
- collected_data: location, address
- exfil_channel: Location lat/long + geocoded address sent by SmsManager.sendMultipartTextMessage with a maps.google.com/maps?q=loc: link
- c2_endpoint: SMS exfiltration of location (and https://www.cerberusapp.com/comm/sendlocation.php from TrackService$5)
- obfuscation: False
- rationale: The taint tracker caught Location.getLatitude/getLongitude and Address.getAddressLine flowing into SmsManager.sendMultipartTextMessage, with the string ' http://maps.google.com/maps?q=loc:'. Location exfiltration over SMS is confirmed statically.

## sample_03__global_iocs

- sample: sample_03
- method: `hardcoded indicators (URLs, keys) found in DEX strings`
- verdict: **stalkerware_behavior** (confidence 0.98)
- collected_data: device_id, location, sms, call_log, camera, files, config
- exfil_channel: HTTPS POST to https://www.cerberusapp.com/comm/*.php (login, ping, sendlocation, sendpicture, sendmessage, backupconf, ...) and SMS-based replies
- c2_endpoint: https://www.cerberusapp.com/comm/ + SMS command channel
- obfuscation: False
- rationale: Dozens of cerberusapp.com/comm/*.php endpoints plus SMS command strings ('##' prefix, LOCK/UNLOCK) show a full remote-control C2. The package com.lsdroid.cerberus with device-admin style permissions (WRITE_SECURE_SETTINGS, SYSTEM_ALERT_WINDOW, CALL_PHONE, SEND_SMS) is unambiguous stalkerware/anti-theft spyware.

