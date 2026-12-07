#!/usr/bin/env python3
# Authors: Shrikant Dineshchandra Nimkar (025639662E), Eris Mustafa (025640773C)
"""
apkstatic.py - static analysis pipeline for the SDSSA 2026 stalkerware project.

Subcommands:
  manifest APK            - manifest / package / permission / component summary (JSON)
  strings  APK            - all DEX strings (JSON list)
  iocs     APK            - extracted URLs, hosts, IPs, emails, key-like strings (JSON)
  apis     APK            - API call census: framework methods used (JSON)
  disasm   APK -o DIR     - smali-style disassembly of every class (.smali files)
  taint    APK -o FILE    - source/sink taint report (JSON)
  all      APK -o DIR     - run everything into DIR

Sources and sinks are configured in sources_sinks.txt next to this script
(FlowDroid-style, curated for stalkerware-relevant APIs).
"""
import sys
import os
# --- Windows-safe console/file IO: never crash on cp1252 consoles or control chars ---
import sys as _sys
for _s in (_sys.stdout, _sys.stderr):
    try:
        _s.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass
import re
import json
import struct as _s
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dexlib import (DexFile, parse_axml, apk_overview, iter_instructions,
                    method_ref_at, string_ref_at, INVOKE_OPS, OP_NAMES)

HERE = os.path.dirname(os.path.abspath(__file__))


def load_sources_sinks():
    src, sink = [], []
    section = None
    with open(os.path.join(HERE, 'sources_sinks.txt'), encoding='utf-8', errors='replace') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if line.startswith('['):
                section = line.strip('[]').lower()
                continue
            (src if section == 'sources' else sink).append(line)
    return src, sink


def sig_matches(sig, patterns):
    return any(re.search(p, sig) for p in patterns)


# --------------------------------------------------------------- manifest ---

def cmd_manifest(apk):
    info, z = apk_overview(apk)
    out = {
        'apk': os.path.basename(apk),
        'entry_count': info['entry_count'],
        'dex_files': info['dex_files'],
        'native_libs': info['native_libs'],
        'assets': info['assets'],
        'certs': info['certs'],
    }
    doc = info.get('manifest')
    if doc:
        pkg = ver = None
        permissions = []
        components = []
        manifest_attrs = {}
        meta = []
        current = None
        for e in doc['elements']:
            a = {x['name']: (x['raw'] if x['raw'] is not None else x['value']) for x in e['attrs']}
            if e['tag'] == 'manifest':
                pkg = a.get('package')
                ver = a.get('android:versionName')
                out['versionCode'] = a.get('android:versionCode')
                for k in ('android:sharedUserId', 'android:debuggable'):
                    if k in a:
                        manifest_attrs[k] = a[k]
            elif e['tag'] in ('uses-permission', 'uses-permission-sdk-23'):
                permissions.append(a.get('android:name'))
            elif e['tag'] == 'application':
                label = a.get('android:label')
                out['app_label_raw'] = label
                out['app_label'] = info['res_strings'].get(str(label).lstrip('@')) if label and str(label).startswith('@') else label
                for k in ('android:allowBackup', 'android:debuggable', 'android:usesCleartextTraffic',
                          'android:networkSecurityConfig', 'android:process', 'android:name'):
                    if k in a:
                        manifest_attrs[k] = a[k]
            elif e['tag'] in ('activity', 'activity-alias', 'service', 'receiver', 'provider'):
                comp = {'type': e['tag'], 'attrs': a, 'actions': [], 'categories': []}
                components.append(comp)
                current = comp
            elif e['tag'] == 'action' and current is not None:
                current['actions'].append(a.get('android:name'))
            elif e['tag'] == 'category' and current is not None:
                current['categories'].append(a.get('android:name'))
            elif e['tag'] == 'meta-data':
                meta.append({'name': a.get('android:name'),
                             'value': a.get('android:value') or a.get('android:resource')})
            elif e['tag'] == 'uses-sdk':
                out['minSdk'] = a.get('android:minSdkVersion')
                out['targetSdk'] = a.get('android:targetSdkVersion')
        out['package'] = pkg
        out['versionName'] = ver
        out['permissions'] = sorted(set(p for p in permissions if p))
        out['components'] = components
        out['meta_data'] = meta
        out['manifest_attrs'] = manifest_attrs
    return out


# ---------------------------------------------------------------- strings ---

def all_dex_strings(apk):
    z = zipfile.ZipFile(apk)
    strings = []
    for n in z.namelist():
        if n.endswith('.dex'):
            dex = DexFile(z.read(n))
            for i in range(dex.string_ids_size):
                strings.append(dex.string(i))
    return strings


def cmd_strings(apk):
    return all_dex_strings(apk)


# ------------------------------------------------------------------ iocs ---

URL_RE = re.compile(r'https?://[^\s"\'<>\\]+', re.I)
HOST_RE = re.compile(r'\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|info|biz|app|xyz|top|ru|cn|tk|onion|su|me|co|us|de|uk|eu|cc|tv|ws|gov|edu|mil|int|pro|name|mobi|asia|cat|jobs|tel|travel|xxx|local|lan|internal|corp)\b', re.I)
IP_RE = re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b')
EMAIL_RE = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b')
KEY_RE = re.compile(r'(?i)(api[_-]?key|apikey|secret|token|password|passwd|credential|auth[_-]?token|access[_-]?key|client[_-]?secret|private[_-]?key)["\']?\s*[:=]\s*["\']?([A-Za-z0-9_\-\.+/=]{8,})')
PATH_RE = re.compile(r'(?:/[a-zA-Z0-9_.-]+){2,}')

SKIP_HOST_PREFIXES = ('java', 'javax', 'android', 'com.android', 'com.google', 'org.w3',
                      'schemas', 'apache', 'googleapis', 'gstatic', 'github', 'xmlpull',
                      'kxml', 'aapt', 'dsi', 'http', 'https', 'www')


def cmd_iocs(apk):
    strings = all_dex_strings(apk)
    urls, hosts, ips, emails, keys, paths = set(), set(), set(), set(), [], set()
    for s in strings:
        for m in URL_RE.findall(s):
            urls.add(m.rstrip('.,;'))
        for m in IP_RE.findall(s):
            ips.add(m)
        for m in EMAIL_RE.findall(s):
            emails.add(m)
        for m in KEY_RE.finditer(s):
            keys.append({'context': s[:120], 'label': m.group(1), 'value': m.group(2)})
        if '://' not in s:
            for m in HOST_RE.findall(s):
                if not IP_RE.fullmatch(m):
                    hosts.add(m)
        for m in PATH_RE.findall(s):
            if any(k in m.lower() for k in ('sdcard', 'external', '/data/', 'cache', '.db', '.xml', '.json', '.txt', '.log')):
                paths.add(m)
    return {
        'urls': sorted(urls),
        'hosts': sorted(h for h in hosts if not h.startswith(SKIP_HOST_PREFIXES)),
        'ips': sorted(ips),
        'emails': sorted(emails),
        'key_like': keys[:200],
        'interesting_paths': sorted(paths)[:100],
    }


# ------------------------------------------------------------------ apis ---

def cmd_apis(apk):
    z = zipfile.ZipFile(apk)
    census = {}
    for n in z.namelist():
        if n.endswith('.dex'):
            dex = DexFile(z.read(n))
            for cls in dex.classes():
                for m in cls['methods']:
                    if not m['code_off']:
                        continue
                    code = dex.code_item(m['code_off'])
                    for off, op, size in iter_instructions(dex, code):
                        try:
                            sig, regs = method_ref_at(dex, code, off)
                        except IndexError:
                            sig = None
                        if sig:
                            census[sig] = census.get(sig, 0) + 1
    return dict(sorted(census.items(), key=lambda kv: -kv[1]))


# ----------------------------------------------------------------- disasm ---

OPNAME = dict(OP_NAMES)
for _op in range(0x2d, 0x32):
    OPNAME[_op] = 'cmp-%02x' % _op
for _op in range(0x32, 0x38):
    OPNAME[_op] = 'if-%02x' % _op
for _op in range(0x38, 0x3e):
    OPNAME[_op] = 'ifz-%02x' % _op
for _op in range(0x44, 0x52):
    OPNAME[_op] = 'arrayop-%02x' % _op
for _op in range(0x52, 0x6e):
    OPNAME[_op] = 'binop-%02x' % _op
for _op in range(0x7b, 0x90):
    OPNAME[_op] = 'unop-%02x' % _op
for _op in range(0x90, 0xb0):
    OPNAME[_op] = 'conv-%02x' % _op
for _op in range(0xb0, 0xd0):
    OPNAME[_op] = 'binop2-%02x' % _op
for _op in range(0xd0, 0xe3):
    OPNAME[_op] = 'binoplit-%02x' % _op


def disassemble_class(dex, cls):
    lines = ['.class L%s; .super %s;' % (
        cls['class'][1:-1].replace('.', '/'),
        (cls['super'] or 'Ljava/lang/Object;')[1:-1].replace('.', '/'))]
    if cls.get('source'):
        lines.append('.source "%s"' % cls['source'])
    for m in cls['methods']:
        lines.append('')
        lines.append('.method %s %s' % (hex(m['access']), m['sig'].replace(' ', '')))
        if not m['code_off']:
            lines.append('.end method')
            continue
        code = dex.code_item(m['code_off'])
        lines.append('    .registers %d' % code['registers'])
        for off, op, size in iter_instructions(dex, code):
            base = code['insns_off']
            raw = _s.unpack_from('<%dH' % min(size, 16), dex.data, base + off * 2)
            opname = OPNAME.get(op, 'op-%02x' % op) if isinstance(op, int) else op
            extra = ''
            if isinstance(op, int):
                try:
                    sig, regs = method_ref_at(dex, code, off)
                except IndexError:
                    sig = None
                if sig:
                    extra = '  # %s' % sig
                elif op in (0x1a, 0x1b):
                    try:
                        sv = string_ref_at(dex, code, off, op)
                    except IndexError:
                        sv = None
                    if sv is not None:
                        extra = '  # "%s"' % sv.replace('\\', '\\\\').replace('"', '\\"')[:200]
            lines.append('    %04x: %-22s %s%s' % (off, opname,
                          ' '.join('%04x' % u for u in raw[1:]), extra))
        lines.append('.end method')
    return '\n'.join(lines) + '\n'


def cmd_disasm(apk, outdir):
    os.makedirs(outdir, exist_ok=True)
    z = zipfile.ZipFile(apk)
    count = 0
    for n in z.namelist():
        if n.endswith('.dex'):
            dex = DexFile(z.read(n))
            for cls in dex.classes():
                path = os.path.join(outdir, cls['class'][1:-1].replace('.', '/') + '.smali')
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, 'w', encoding='utf-8', errors='replace') as f:
                    f.write(disassemble_class(dex, cls))
                count += 1
    return count


# ------------------------------------------------------------------ taint ---

MOVE_OPS_12X = {0x01, 0x04, 0x07}
MOVE_RESULT_OPS = {0x0a, 0x0b, 0x0c}
MOVE_OPS_22X_32X = {0x02, 0x03, 0x05, 0x06, 0x08, 0x09}


def analyze_method_taint(dex, cls, m, sources, sinks):
    """Small intra-procedural taint tracker over DEX bytecode.

    Register abstract value: frozenset of source labels (empty = untainted).
    Conservative on unknown opcodes (destination registers cleared).
    """
    res = {'method': m['sig'], 'class': cls['class'], 'sources': [], 'sinks': [],
           'flows': [], 'strings': []}
    if not m['code_off']:
        return res
    code = dex.code_item(m['code_off'])
    nregs = max(code['registers'], 1)
    regs = [frozenset() for _ in range(nregs)]
    base = code['insns_off']
    data = dex.data
    pending = None
    for off, op, size in iter_instructions(dex, code):
        if not isinstance(op, int):
            continue
        u0 = _s.unpack_from('<H', data, base + off * 2)[0]
        aa = u0 >> 8
        if op in INVOKE_OPS:
            try:
                sig, argregs = method_ref_at(dex, code, off)
            except IndexError:
                continue
            if not sig:
                continue
            argsets = [regs[r % nregs] for r in argregs]
            allsrc = set().union(*argsets) if argsets else set()
            if sig_matches(sig, sources):
                res['sources'].append(sig)
                pending = allsrc | {sig}
            if sig_matches(sig, sinks):
                res['sinks'].append({'sink': sig, 'tainted_args': sorted(allsrc)})
                for s in sorted(allsrc):
                    res['flows'].append({'from': s, 'to': sig})
            continue
        if op in (0x1a, 0x1b):
            try:
                sv = string_ref_at(dex, code, off, op)
            except IndexError:
                sv = None
            if sv is not None:
                res['strings'].append(sv)
            regs[aa % nregs] = frozenset()
            continue
        if op in MOVE_OPS_12X:
            second = (u0 >> 8) & 0xFF
            dst, src = second & 0xF, (second >> 4) & 0xF
            regs[dst % nregs] = regs[src % nregs]
            continue
        if op in MOVE_RESULT_OPS:
            regs[aa % nregs] = pending if pending else frozenset()
            pending = None
            continue
        if op in MOVE_OPS_22X_32X:
            u1 = _s.unpack_from('<H', data, base + (off + 1) * 2)[0]
            if size >= 3:
                u2 = _s.unpack_from('<H', data, base + (off + 2) * 2)[0]
                regs[u1 % nregs] = regs[u2 % nregs]
            else:
                regs[u1 % nregs] = frozenset()
            continue
        if op == 0x22:
            regs[aa % nregs] = frozenset()
            continue
    res['sources'] = sorted(set(res['sources']))
    seen = set()
    sinks_u = []
    for s in res['sinks']:
        if s['sink'] not in seen:
            seen.add(s['sink'])
            sinks_u.append(s)
    res['sinks'] = sinks_u
    uniq = []
    for f in res['flows']:
        k = (f['from'], f['to'])
        if k not in uniq:
            uniq.append(k)
    res['flows'] = [{'from': a, 'to': b} for a, b in uniq]
    res['strings'] = res['strings'][:80]
    return res


def cmd_taint(apk, sources, sinks, outjson):
    z = zipfile.ZipFile(apk)
    report = {'apk': os.path.basename(apk), 'methods': []}
    for n in z.namelist():
        if n.endswith('.dex'):
            dex = DexFile(z.read(n))
            for cls in dex.classes():
                for m in cls['methods']:
                    r = analyze_method_taint(dex, cls, m, sources, sinks)
                    if r['sources'] or r['sinks'] or r['flows']:
                        report['methods'].append(r)
    report['methods'].sort(key=lambda r: (not r['flows'], not r['sources'], r['class']))
    with open(outjson, 'w', encoding='utf-8', errors='replace') as f:
        json.dump(report, f, indent=1)
    return report


# ------------------------------------------------------------------- main ---

def main():
    cmd = sys.argv[1]
    apk = sys.argv[2]
    sources, sinks = load_sources_sinks()
    if cmd == 'manifest':
        print(json.dumps(cmd_manifest(apk), indent=1, default=str))
    elif cmd == 'strings':
        print(json.dumps(cmd_strings(apk), indent=1))
    elif cmd == 'iocs':
        print(json.dumps(cmd_iocs(apk), indent=1))
    elif cmd == 'apis':
        print(json.dumps(cmd_apis(apk), indent=1))
    elif cmd == 'disasm':
        outdir = sys.argv[sys.argv.index('-o') + 1]
        print('classes written:', cmd_disasm(apk, outdir))
    elif cmd == 'taint':
        out = sys.argv[sys.argv.index('-o') + 1]
        rep = cmd_taint(apk, sources, sinks, out)
        print('methods with findings:', len(rep['methods']))
    elif cmd == 'all':
        outdir = sys.argv[sys.argv.index('-o') + 1]
        os.makedirs(outdir, exist_ok=True)
        base = os.path.basename(apk).replace('.apk', '')
        with open(os.path.join(outdir, base + '.manifest.json'), 'w', encoding='utf-8', errors='replace') as f:
            json.dump(cmd_manifest(apk), f, indent=1, default=str)
        with open(os.path.join(outdir, base + '.iocs.json'), 'w', encoding='utf-8', errors='replace') as f:
            json.dump(cmd_iocs(apk), f, indent=1)
        with open(os.path.join(outdir, base + '.apis.json'), 'w', encoding='utf-8', errors='replace') as f:
            json.dump(cmd_apis(apk), f, indent=1)
        with open(os.path.join(outdir, base + '.strings.txt'), 'w', encoding='utf-8', errors='replace') as f:
            for s in cmd_strings(apk):
                f.write(s.replace('\n', '\\n') + '\n')
        cmd_taint(apk, sources, sinks, os.path.join(outdir, base + '.taint.json'))
        n = cmd_disasm(apk, os.path.join(outdir, 'smali'))
        print('done. classes:', n)
    else:
        print(__doc__)


if __name__ == '__main__':
    main()
