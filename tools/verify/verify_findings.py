#!/usr/bin/env python3
# Authors: Shrikant Dineshchandra Nimkar (025639662E), Eris Mustafa (025640773C)
"""Re-check every code-level claim in the SDSSA 2026 report directly against the APKs.

Static only: the APKs are opened as ZIP files and parsed; nothing is installed or executed.

Usage:
    python3 tools/verify/verify_findings.py --apk-dir /path/to/samples [--repo .] [--json out.json]

--apk-dir must contain sample_01.apk, sample_02.apk and sample_03.apk (the course pack).
--repo is the repository root (default: current directory); it is used for the FlowDroid checks.
Exit code 0 when every check passes, 1 otherwise. Check IDs match docs/findings.json.
"""
import argparse
import hashlib
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from apkread import Apk  # noqa: E402

SHA256 = {
    'sample_01': '26deed22f8f2b611a1aeb2abb03d65fde6a31674abbcf09a9d19a85a1b91bbca',
    'sample_02': '2f3a354527bc832ccbaae4ab3c1ac71559b3df284873e0a91f90278bdb765d3b',
    'sample_03': '0a3f396289d0e43afa4bfe5954e99e66e3f4cb4f0454b6105c72b37a67067d08',
}
CHECKS = []


def check(cid, sample, claim):
    def deco(fn):
        CHECKS.append((cid, sample, claim, fn))
        return fn
    return deco


def invokes(ops, needle):
    return any(k == 'invoke' and needle in v for _pc, k, v in ops)


def consts(ops, needle):
    return any(k == 'const-string' and needle in v for _pc, k, v in ops)


def component(apk, suffix):
    for c in apk.components:
        if c['name'] and c['name'].endswith(suffix):
            return c
    return None


def ident(apk, pkg, ver, target):
    got = (apk.manifest_attr('manifest', 'package'), apk.manifest_attr('manifest', 'versionName'),
           apk.manifest_attr('uses-sdk', 'targetSdkVersion'))
    return got == (pkg, ver, target), 'package=%s version=%s targetSdk=%s' % got

# ------------------------------------------------------------------ sample_01 LetMeSpy
L = 'Lpl/lidwin/letmespy/'


@check('S01-ID', 'sample_01', 'Package pl.lidwin.letmespy, version 1.05, target SDK 20')
def _(a, r):
    return ident(a, 'pl.lidwin.letmespy', '1.05', 20)


@check('S01-SMS-IN', 'sample_01', 'SmsIn (SMS_RECEIVED, priority 999) stores body/sender via WriterSQL.addMsg and never aborts')
def _(a, r):
    c = component(a, '.SmsIn')
    ops = a.ops_of(L + 'SmsIn;', 'onReceive')
    aborts = a.refs(lambda v: 'abortBroadcast' in v, L)
    ok = (c and 'android.provider.Telephony.SMS_RECEIVED' in c['actions'] and c['priority'] == 999
          and invokes(ops, 'getMessageBody') and invokes(ops, 'WriterSQL;->addMsg') and not aborts)
    return ok, 'priority=%s addMsg=%s abortBroadcast sites=%d' % (c and c['priority'], invokes(ops, 'addMsg'), len(aborts))


@check('S01-OBSERVERS', 'sample_01', 'LMSService.onCreate observes content://sms and the call log')
def _(a, r):
    ops = a.ops_of(L + 'LMSService;', 'onCreate')
    ok = consts(ops, 'content://sms') and invokes(ops, 'registerContentObserver') and any('CallLog$Calls' in str(v) for _p, _k, v in ops)
    return ok, 'content://sms + registerContentObserver + CallLog$Calls'


@check('S01-UPLOAD', 'sample_01', 'Records are posted to https://letmespy.com/api/ with Apache HttpClient')
def _(a, r):
    url = a.has_string('https://letmespy.com/api/')
    post = a.refs(lambda v: 'HttpClient;->execute' in v, L)
    return url and bool(post), 'url present=%s execute sites=%s' % (url, sorted({m for _c, m in post}))


@check('S01-RECORD', 'sample_01', 'Push command "record": 60 s microphone recording saved as failure_dump.dbx')
def _(a, r):
    rec = a.ops_of(L + 'library/Action;', 'runRecord')
    init = a.ops_of(L + 'library/Action;', '<init>')
    ok = invokes(rec, 'MediaRecorder;->setAudioSource') and consts(rec, 'failure_dump.dbx') and any(k == 'const' and v == 60000 for _p, k, v in init)
    return ok, 'setAudioSource + "failure_dump.dbx" + const 60000 ms'


@check('S01-RECORD-UPLOAD', 'sample_01', 'Sender.sendFile uploads the recording as multipart/form-data to letmespy.com/api/index.php')
def _(a, r):
    ops = a.ops_of(L + 'library/Sender;', 'sendFile')
    task = a.ops_of(L + 'library/Sender$sendFileTask;', 'doInBackground')
    post = a.ops_of(L + 'library/MyIO;', 'PostFile')
    ok = (consts(ops, 'https://letmespy.com/api/index.php?v=') and invokes(ops, 'Sender$sendFileTask;-><init>')
          and invokes(task, 'MyIO;->PostFile') and consts(post, 'name="uploadedfile"'))
    return ok, 'sendFile -> sendFileTask -> MyIO.PostFile (multipart, field "uploadedfile")'


@check('S01-HIDE-ICON', 'sample_01', 'DashboardActivity.hideIcon() disables the launcher component')
def _(a, r):
    ops = a.ops_of(L + 'DashboardActivity;', 'hideIcon')
    return invokes(ops, 'setComponentEnabledSetting'), 'setComponentEnabledSetting in hideIcon'


@check('S01-DIAL-CODE', 'sample_01', 'CallReceiver reopens the app on 123456# and cancels the call (setResultData)')
def _(a, r):
    c = component(a, '.CallReceiver')
    ops = a.ops_of(L + 'CallReceiver;', 'onReceive')
    ok = c and 'android.intent.action.NEW_OUTGOING_CALL' in c['actions'] and consts(ops, '123456#') and invokes(ops, 'setResultData')
    return ok, 'NEW_OUTGOING_CALL + "123456#" + setResultData'


@check('S01-NO-CONTACTS', 'sample_01', 'READ_CONTACTS is declared but no ContactsContract query exists in app code')
def _(a, r):
    perm = any(t == 'uses-permission' and at.get('name') == 'android.permission.READ_CONTACTS' for _d, t, at in a.manifest)
    hits = a.refs(lambda v: 'ContactsContract' in v, L)
    return perm and not hits, 'permission=%s ContactsContract sites=%d' % (perm, len(hits))

# ------------------------------------------------------------------ sample_02 mSpy Lite
M = 'Lcom/mspy/lite/'


@check('S02-ID', 'sample_02', 'Package com.mspy.lite, version 1.4.2, target SDK 25')
def _(a, r):
    return ident(a, 'com.mspy.lite', '1.4.2', 25)


@check('S02-BASE-URL', 'sample_02', 'Retrofit base URL https://pipe.thd.cc/play/ (common.c.a.I), endpoint child/send')
def _(a, r):
    ok = consts(a.ops_of(M + 'common/c/a;', 'I'), 'https://pipe.thd.cc/play/') and a.has_string('child/send')
    users = sorted({c for c, _m in a.refs(lambda v: 'common/c/a;->I' in v, M)})
    return ok and bool(users), 'callers of a.I(): %s' % ', '.join(u.split('/lite/')[1] for u in users)


@check('S02-CP-LINK', 'sample_02', 'cp.mspyonline.com is used only by parent-side UI classes, not by the uploader')
def _(a, r):
    users = sorted({c for c, _m in a.refs(lambda v: 'cp.mspyonline.com' in v, M)})
    ok = bool(users) and not any('child/service' in u or 'DataSender' in u for u in users)
    return ok, ', '.join(u.split('/lite/')[1] for u in users)


@check('S02-UPLOADER', 'sample_02', 'DataSenderService uploads stored records ("Data Sent! Size:")')
def _(a, r):
    hits = a.refs(lambda v: 'Data Sent! Size' in v, M + 'child/service/DataSenderService')
    return bool(hits), str(hits)


@check('S02-CALL-LOG', 'sample_02', 'Sensor n.a(Cursor) reads the call log into CallItemDao after a READ_CALL_LOG check')
def _(a, r):
    ops = a.ops_of(M + 'child/sensor/n;', 'a')
    ok = consts(ops, 'android.permission.READ_CALL_LOG') and any('CallItemDao' in str(v) for _p, _k, v in ops)
    return ok, 'READ_CALL_LOG + CallItemDao'


@check('S02-PHONE-IDS', 'sample_02', 'Sensor q reads IMEI, IMSI, SIM serial and phone number')
def _(a, r):
    ops = [o for (c, _m), v in a.method_ops().items() if c == M + 'child/sensor/q;' for o in v]
    need = ['getDeviceId', 'getSubscriberId', 'getSimSerialNumber', 'getLine1Number']
    got = [n for n in need if invokes(ops, 'TelephonyManager;->' + n)]
    return got == need, ', '.join(got)


@check('S02-FOREGROUND', 'sample_02', 'ChildForegroundService runs as a foreground service (persistent notification)')
def _(a, r):
    hits = a.refs(lambda v: 'startForeground' in v, M + 'child/service/ChildForegroundService')
    return bool(hits), str(sorted({m for _c, m in hits}))


@check('S02-NO-ICON-HIDING', 'sample_02', 'No setComponentEnabledSetting call in com.mspy code')
def _(a, r):
    hits = a.refs(lambda v: 'setComponentEnabledSetting' in v, 'Lcom/mspy/')
    return not hits, '%d call sites' % len(hits)


@check('S02-PANIC-CHILD', 'sample_02', 'Panic mode: child-side shortcut (INSTALL_SHORTCUT); child push handler has no PANIC_START')
def _(a, r):
    shortcut = a.refs(lambda v: 'INSTALL_SHORTCUT' in v, M)
    cf = a.ops_of(M + 'child/receiver/ChildFlowController;', 'onReceive')
    strs = [v for _p, k, v in cf if k == 'const-string']
    ok = bool(shortcut) and any('PANIC_STOP' in s for s in strs) and not any('PANIC_START' in s for s in strs)
    return ok, 'shortcut sites=%s; child push actions=%s' % (sorted({c.split('/lite/')[1] for c, _m in shortcut}), [s.rsplit('.', 1)[-1] for s in strs if 'push.' in s])

# ------------------------------------------------------------------ sample_03 Cerberus
C = 'Lcom/lsdroid/cerberus/'


@check('S03-ID', 'sample_03', 'Package com.lsdroid.cerberus, version 2.3, target SDK 14')
def _(a, r):
    return ident(a, 'com.lsdroid.cerberus', '2.3', 14)


@check('S03-SMS-ABORT', 'sample_03', 'SmsReceiver (priority 2147483647) aborts first, then clearAbortBroadcast for non-CERBERUS SMS')
def _(a, r):
    c = component(a, '.SmsReceiver')
    ops = a.ops_of(C + 'SmsReceiver;', 'onReceive')
    first = next((v for _p, k, v in ops if k == 'invoke'), '')
    ok = c and c['priority'] == 2147483647 and 'abortBroadcast' in first and invokes(ops, 'clearAbortBroadcast') and consts(ops, 'CERBERUS')
    return ok, 'priority=%s first call=%s' % (c and c['priority'], first.split('->')[-1])


@check('S03-HIDE-ICON', 'sample_03', 'CerberusService.hide() disables the launcher component')
def _(a, r):
    return invokes(a.ops_of(C + 'CerberusService;', 'hide'), 'setComponentEnabledSetting'), 'setComponentEnabledSetting in hide()'


@check('S03-DIAL-CODE', 'sample_03', 'StartReceiver (NEW_OUTGOING_CALL) uses default code 23723787 and cancels the call')
def _(a, r):
    c = component(a, '.StartReceiver')
    ops = a.ops_of(C + 'StartReceiver;', 'onReceive')
    ok = c and 'android.intent.action.NEW_OUTGOING_CALL' in c['actions'] and consts(ops, '23723787') and invokes(ops, 'setResultData')
    return ok, 'NEW_OUTGOING_CALL + "23723787" + setResultData'


@check('S03-DEVICE-ADMIN', 'sample_03', 'Device admin receiver; lockNow, resetPassword and wipeData are called')
def _(a, r):
    admin = component(a, '.AdminReceiver')
    calls = [n for n in ('lockNow', 'resetPassword', 'wipeData') if a.refs(lambda v, n=n: 'DevicePolicyManager;->' + n in v, C)]
    ok = admin and admin['attrs'].get('permission') == 'android.permission.BIND_DEVICE_ADMIN' and len(calls) == 3
    return ok, 'BIND_DEVICE_ADMIN + %s' % calls


@check('S03-ROOT', 'sample_03', 'screenshot and reboot commands go through /system/bin/su (root needed)')
def _(a, r):
    users = {m for c, m in a.refs(lambda v: v == '/system/bin/su', C + 'CerberusService')}
    return {'screenshot', 'reboot'} <= users, str(sorted(users))


@check('S03-TLS', 'sample_03', 'FakeTrustManager.checkServerTrusted is empty; FakeSocketFactory used in doHttpGet, doHttpPost, postFile')
def _(a, r):
    ops, units = a.first_ops(C + 'FakeTrustManager;', 'checkServerTrusted')
    empty = len(units) == 1 and ops and ops[0][1] == 'return'
    users = {m for c, m in a.refs(lambda v: 'FakeSocketFactory;-><init>' in v, C + 'Utils')}
    ok = empty and {'doHttpGet', 'doHttpPost', 'postFile'} <= users
    return ok, 'empty body=%s; constructed in %s' % (empty, sorted(users))


@check('S03-ENDPOINTS', 'sample_03', 'Uploads go to https://www.cerberusapp.com/comm/*.php')
def _(a, r):
    eps = ['sendlocation.php', 'sendmessage.php', 'sendpicture.php', 'sendvideo2.php', 'sendaudiofile.php', 'sendemail.php', 'backupconf.php']
    allstr = set(s for d in a.dex for s in d.strings())
    missing = [e for e in eps if not any(s.endswith('/comm/' + e) or ('/comm/' + e) in s for s in allstr)]
    return not missing, 'missing=%s' % missing


@check('S03-SMS-REPLY', 'sample_03', 'TrackService.onDestroy sends a Google Maps link by SMS')
def _(a, r):
    ops = a.ops_of(C + 'TrackService;', 'onDestroy')
    return invokes(ops, 'SmsManager;->send') and consts(ops, 'maps.google.com/maps?q=loc:'), 'SmsManager.send* + maps link'


@check('S03-PUSH-COMMANDS', 'sample_03', 'C2DM handler accepts 24 commands, incl. RECORDAUDIO, SMSLOG, CALLLOG, HIDE, START_TRACKING, WIPE')
def _(a, r):
    strs = {v for _p, k, v in a.ops_of(C + 'C2DMReceiver;', 'handleMessage') if k == 'const-string'}
    need = ['RECORDAUDIO', 'SMSLOG', 'CALLLOG', 'HIDE', 'START_TRACKING', 'WIPE']
    cmds = sorted(s for s in strs if re.fullmatch(r'[A-Z_]+', s))
    return all(n in strs for n in need) and len(cmds) == 24, '%d commands: %s' % (len(cmds), ' '.join(cmds))


@check('S03-SMS-COMMANDS', 'sample_03', 'SMS command list has 19 commands (find ... wipe ... reboot)')
def _(a, r):
    lst = [v for _p, k, v in a.ops_of(C + 'CerberusService;', '<init>') if k == 'const-string' and 'siminfo' in v]
    n = len(lst[0].split()) if lst else 0
    return n == 19, lst[0] if lst else 'not found'


@check('S03-AUDIO', 'sample_03', 'Audio recording uses MediaRecorder with the microphone')
def _(a, r):
    hits = a.refs(lambda v: 'MediaRecorder;->setAudioSource' in v, C)
    return bool(hits), str(sorted({c.split('cerberus/')[1] + '.' + m for c, m in hits}))


@check('S03-RECENTS', 'sample_03', 'Capture activities are excluded from recent apps')
def _(a, r):
    ex = sorted(c['name'].rsplit('.', 1)[-1] for c in a.components if c['kind'] == 'activity' and c['attrs'].get('excludeFromRecents') is True)
    return len(ex) >= 2, ', '.join(ex)

# ------------------------------------------------------------------ concealment triage rules (report Section 5)
PREFIX = {'sample_01': 'Lpl/lidwin/', 'sample_02': 'Lcom/mspy/', 'sample_03': 'Lcom/lsdroid/'}


def concealment_rules(a, prefix):
    """Static triage rules from the report: which concealment signals does an app show?"""
    rules = set()
    if a.refs(lambda v: 'setComponentEnabledSetting' in v, prefix):
        rules.add('a:icon-hiding')
    pkg = a.manifest_attr('manifest', 'package')
    for c in a.components:
        name = c['name'] or ''
        full = pkg + name if name.startswith('.') else (name if '.' in name else pkg + '.' + name)
        cls = 'L' + full.replace('.', '/') + ';'
        ops = [o for (k, _m), v in a.method_ops().items() if cls and k == cls for o in v]
        if 'android.intent.action.NEW_OUTGOING_CALL' in c['actions'] and invokes(ops, 'setResultData'):
            rules.add('b:call-interception')
        if 'android.provider.Telephony.SMS_RECEIVED' in c['actions'] and invokes(ops, 'abortBroadcast'):
            rules.add('c:sms-abort')
    for (k, m), ops in a.method_ops().items():
        if k.startswith(prefix) and m == 'checkServerTrusted' and len(ops) == 1 and ops[0][1] == 'return':
            rules.add('d:empty-trust-manager')
    if any(c['attrs'].get('permission') == 'android.permission.BIND_DEVICE_ADMIN' for c in a.components):
        rules.add('e:device-admin')
    return sorted(rules)


@check('DET-RULES', 'all', 'Concealment rules fire on S01 (a, b) and S03 (a-e) but not on S02')
def _(apks, r):
    got = {n: concealment_rules(apks[n], PREFIX[n]) for n in sorted(apks)}
    want = {'sample_01': ['a:icon-hiding', 'b:call-interception'], 'sample_02': [],
            'sample_03': ['a:icon-hiding', 'b:call-interception', 'c:sms-abort', 'd:empty-trust-manager', 'e:device-admin']}
    return got == want, '; '.join('%s=%s' % (n[-2:], ','.join(v) or 'none') for n, v in got.items())


# ------------------------------------------------------------------ FlowDroid (repository files)


def fd_sources(path):
    root = ET.parse(path).getroot()
    res = list(root.iter('Result'))
    srcs = [s.get('Method') for s in root.iter('Source')]
    return res, srcs


@check('FD-S01', 'repo', 'FlowDroid app1.xml: 1 result, 14 sources, 12 of them WriterSQL.getMsgs/getCalls/getLoc')
def _(a, r):
    res, srcs = fd_sources(os.path.join(r, 'results/flowdroid/app1.xml'))
    w = sum(1 for s in srcs if 'WriterSQL' in s and any(k in s for k in ('getMsgs', 'getCalls', 'getLoc')))
    return len(res) == 1 and len(srcs) == 14 and w == 12, 'results=%d sources=%d WriterSQL=%d' % (len(res), len(srcs), w)


@check('FD-S03', 'repo', 'FlowDroid app3.xml: 14 sources = 6 location, 5 SMS/call log, 3 setup contact')
def _(a, r):
    res, srcs = fd_sources(os.path.join(r, 'results/flowdroid/app3.xml'))
    loc = sum(1 for s in srcs if 'replyConnect' in s or 'TrackService' in s)
    logs = sum(1 for s in srcs if any(k in s for k in ('viewSmsLog', 'viewCallLog', 'getContactByAddr')))
    cfg = sum(1 for s in srcs if 'FirstSimChecker' in s)
    return len(res) == 1 and (loc, logs, cfg) == (6, 5, 3), 'results=%d location=%d logs=%d setup=%d' % (len(res), loc, logs, cfg)


@check('FD-S02', 'repo', 'FlowDroid sample 02: solver ran out of memory; only 2 sink call sites found')
def _(a, r):
    d = os.path.join(r, 'results/flowdroid')
    oom = [f for f in ('app2.log', 'app2_auto_7g.log') if 'Running out of memory' in open(os.path.join(d, f), errors='replace').read()]
    sinks = 'found 45 sources and 2 sinks' in open(os.path.join(d, 'app2.log'), errors='replace').read()
    return len(oom) == 2 and sinks, 'out-of-memory in %s; 45 sources / 2 sinks=%s' % (oom, sinks)

# ------------------------------------------------------------------ runner


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--apk-dir', required=True)
    ap.add_argument('--repo', default='.')
    ap.add_argument('--json')
    args = ap.parse_args()

    apks, results = {}, []
    for name, digest in SHA256.items():
        path = os.path.join(args.apk_dir, name + '.apk')
        got = hashlib.sha256(open(path, 'rb').read()).hexdigest()
        results.append(('%s-SHA256' % name.replace('sample_', 'S'), name, 'SHA-256 matches the report', got == digest, got[:16] + '…'))
        apks[name] = Apk(path)

    for cid, sample, claim, fn in CHECKS:
        try:
            ok, ev = fn(apks if sample == 'all' else apks.get(sample), args.repo)
        except Exception as e:  # report, do not hide
            ok, ev = False, 'error: %r' % e
        results.append((cid, sample, claim, bool(ok), ev))

    width = max(len(r[0]) for r in results)
    for cid, _s, claim, ok, ev in results:
        print('%s  %-*s  %s\n%s  %s' % ('PASS' if ok else 'FAIL', width, cid, claim, ' ' * (width + 6), ev))
    failed = [r for r in results if not r[3]]
    print('\n%d checks, %d passed, %d failed' % (len(results), len(results) - len(failed), len(failed)))
    if args.json:
        with open(args.json, 'w') as f:
            json.dump([dict(id=c, sample=s, claim=cl, passed=ok, evidence=ev) for c, s, cl, ok, ev in results], f, indent=2)
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
