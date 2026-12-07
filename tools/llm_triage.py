#!/usr/bin/env python3
# Authors: Shrikant Dineshchandra Nimkar (025639662E), Eris Mustafa (025640773C)
"""
llm_triage.py - LLM-assisted triage of static-analysis findings (SDSSA 2026).

Workflow (offline, auditable):
  1. `prepare` reads the taint/IoC JSON produced by apkstatic.py plus the smali
     dumps, selects the top candidate methods, and writes one prompt file per
     candidate into prompts/ (JSON: id, sample, method, code, indicators).
  2. An LLM (Mistral Large, via Le Chat) answers each prompt; answers are saved
     as answers/<id>.json with fields: id, sample, method, verdict, collected_data,
     exfil_channel, c2_endpoint, obfuscation, confidence, rationale.
  3. `merge` combines the answers into results/llm_findings.md + .json.

This mirrors the LLM-assisted APK inspection approach described in the course
lecture on LLMs for Android app analysis (SDSSA_LectureSecretLoc): the model is
used as a triage/classification aid on decompiled code, never as ground truth.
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
import json
import glob
import re

HERE = os.path.dirname(os.path.abspath(__file__))

PROMPT_TEMPLATE = """You are a security analyst reviewing a decompiled Android app suspected of
stalkerware behaviour. Analyse the method below and answer STRICTLY as JSON.

Sample: {sample}
Method: {method}
Indicators already detected by the non-LLM scanner:
{indicators}

Disassembled code (smali-style, from the APK's DEX):
```smali
{code}
```

Answer with a JSON object with exactly these keys:
  "verdict": one of "stalkerware_behavior", "suspicious", "benign", "unclear"
  "collected_data": list of data categories the method appears to collect
                    (e.g. location, sms, call_log, contacts, microphone, camera,
                     installed_apps, device_id, browser_history, files)
  "exfil_channel": how/where the data goes (URL, SMS, logcat, file, none)
  "c2_endpoint": any command-and-control endpoint found, or null
  "obfuscation": signs of obfuscation/anti-analysis (reflection, native code,
                 encrypted strings, root/debugger checks), true/false
  "confidence": 0-1
  "rationale": 2-4 sentences justifying the verdict
"""


def load_json(p):
    with open(p, encoding='utf-8', errors='replace') as f:
        return json.load(f)


def safe_name(s):
    """Make a filesystem-safe (Windows/macOS/Linux) identifier from a DEX method name."""
    return ''.join('_' if (c in '<>:"\\|?*' or ord(c) < 32) else c for c in s)[:180]

def read_smali_for(results_dir, sample, class_name, method_sig):
    path = os.path.join(results_dir, sample, 'smali', class_name[1:-1].replace('.', '/') + '.smali')
    if not os.path.exists(path):
        return None
    with open(path, encoding='utf-8', errors='replace') as f:
        text = f.read()
    marker = '.method'
    for b in text.split(marker)[1:]:
        header = b.splitlines()[0]
        if method_sig.split('(')[0].split('->')[-1] in header:
            return marker + b.split('.end method')[0] + '.end method'
    return None


def cmd_prepare(results_dir, out_dir, max_per_sample=40):
    os.makedirs(out_dir, exist_ok=True)
    prompts = []
    for tj in sorted(glob.glob(os.path.join(results_dir, '*', '*.taint.json'))):
        sample = os.path.basename(os.path.dirname(tj)).replace('.taint.json', '')
        taint = load_json(tj)
        ioc_path = os.path.join(results_dir, sample, sample + '.iocs.json')
        iocs = load_json(ioc_path) if os.path.exists(ioc_path) else {}
        NETRE = re.compile(r'HttpPost|HttpGet|HttpClient|execute|openConnection|sendMultipartTextMessage|'
                           r'sendTextMessage|OutputStream|URLConnection|Socket|BasicNameValuePair|retrofit|Call;', re.I)
        ranked = [m for m in taint['methods'] if m['flows']] + \
                 [m for m in taint['methods'] if m['sources'] and not m['flows']] + \
                 [m for m in taint['methods'] if not m['sources'] and not m['flows'] and
                  any(NETRE.search(s['sink'] if isinstance(s, dict) else s) for s in m.get('sinks', []))]
        for m in ranked[:max_per_sample]:
            sig = m.get('sig') or m.get('method')
            code = read_smali_for(results_dir, sample, m['class'], sig) or '(code unavailable)'
            indicators = {
                'sources': m.get('sources', []),
                'sinks': [s['sink'] for s in m.get('sinks', [])],
                'flows': m.get('flows', []),
                'urls': iocs.get('urls', [])[:20],
                'hosts': iocs.get('hosts', [])[:20],
                'key_like': iocs.get('key_like', [])[:10],
            }
            pid = '%s__%s__%s' % (sample, m['class'][1:-1].replace('/', '_').replace('.', '_'),
                                   safe_name(sig.split('->')[-1].split('(')[0]))
            pid = pid[:180]
            prompts.append({
                'id': pid, 'sample': sample, 'class': m['class'], 'method': sig,
                'indicators': indicators, 'code': code[:6000],
                'prompt': PROMPT_TEMPLATE.format(sample=sample, method=sig,
                                                indicators=json.dumps(indicators, indent=1)[:2000],
                                                code=code[:6000]),
            })
    for ij in sorted(glob.glob(os.path.join(results_dir, '*', '*.iocs.json'))):
        sample = os.path.basename(os.path.dirname(ij)).replace('.iocs.json', '')
        iocs = load_json(ij)
        if iocs.get('urls') or iocs.get('key_like'):
            prompts.append({
                'id': sample + '__global_iocs', 'sample': sample, 'class': '(global)',
                'method': 'hardcoded indicators (URLs, keys) found in DEX strings',
                'indicators': {'urls': iocs.get('urls', []), 'hosts': iocs.get('hosts', []),
                               'ips': iocs.get('ips', []), 'emails': iocs.get('emails', []),
                               'key_like': iocs.get('key_like', [])},
                'code': '',
                'prompt': PROMPT_TEMPLATE.format(
                    sample=sample, method='hardcoded indicators (URLs, keys) in DEX strings',
                    indicators=json.dumps({'urls': iocs.get('urls', []), 'hosts': iocs.get('hosts', []),
                                           'ips': iocs.get('ips', []), 'emails': iocs.get('emails', []),
                                           'key_like': iocs.get('key_like', [])}, indent=1)[:2500],
                    code='(no code; classify the indicators)'),
            })
    for p in prompts:
        with open(os.path.join(out_dir, p['id'] + '.json'), 'w', encoding='utf-8', errors='replace') as f:
            json.dump(p, f, indent=1)
    with open(os.path.join(out_dir, 'INDEX.json'), 'w', encoding='utf-8', errors='replace') as f:
        json.dump([p['id'] for p in prompts], f, indent=1)
    return len(prompts)


def cmd_merge(answers_dir, out_md, out_json):
    rows = []
    for ap in sorted(glob.glob(os.path.join(answers_dir, '*.json'))):
        try:
            a = load_json(ap)
        except Exception:
            continue
        if 'verdict' in a:
            rows.append(a)
    with open(out_json, 'w', encoding='utf-8', errors='replace') as f:
        json.dump(rows, f, indent=1)
    with open(out_md, 'w', encoding='utf-8', errors='replace') as f:
        f.write('# LLM-assisted triage results\n\n')
        f.write('Model: Mistral Large (via Le Chat). Prompts are stored alongside for audit.\n\n')
        for a in rows:
            f.write('## %s\n\n' % a.get('id'))
            f.write('- sample: %s\n- method: `%s`\n' % (a.get('sample'), a.get('method')))
            f.write('- verdict: **%s** (confidence %s)\n' % (a.get('verdict'), a.get('confidence')))
            f.write('- collected_data: %s\n' % (', '.join(a.get('collected_data') or []) or 'none'))
            f.write('- exfil_channel: %s\n' % (a.get('exfil_channel') or 'none'))
            f.write('- c2_endpoint: %s\n' % (a.get('c2_endpoint') or 'null'))
            f.write('- obfuscation: %s\n' % a.get('obfuscation'))
            f.write('- rationale: %s\n\n' % a.get('rationale'))
    return len(rows)


def main():
    mode = sys.argv[1]
    if mode == 'prepare':
        n = cmd_prepare(sys.argv[2], sys.argv[3])
        print('prompts written:', n)
    elif mode == 'merge':
        n = cmd_merge(sys.argv[2], sys.argv[3], sys.argv[4])
        print('answers merged:', n)
    else:
        print(__doc__)


if __name__ == '__main__':
    main()
