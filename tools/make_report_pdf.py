#!/usr/bin/env python3
"""Minimal dependency-free Markdown -> PDF writer with embedded TrueType fonts.
Usage: python3 tools/make_report_pdf.py report/report.md report/report.pdf
Requires LiberationSerif TTFs (path below); falls back to any .ttf found in the
presentation-builder bundled font directory."""
import re, sys, os, glob

import os as _os
_CANDIDATES = [
    _os.environ.get('SDSSA_FONT_DIR', ''),
    '/home/user/skills/presentation-builder/runtime/library/.bundled/',
    _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), 'fonts'),
]
def find(name):
    for d in _CANDIDATES:
        if d:
            g = glob.glob(_os.path.join(d, name))
            if g: return g[0]
    raise SystemExit('font not found: ' + name + ' (set SDSSA_FONT_DIR to a folder containing the LiberationSerif TTFs)')
FONTS = {
    'reg':  find('LiberationSerif-Regular-*.ttf'),
    'bold': find('LiberationSerif-Bold-*.ttf'),
    'ital': find('LiberationSerif-Italic-*.ttf'),
    'bi':   find('LiberationSerif-BoldItalic-*.ttf'),
}

def u16(b, o): return int.from_bytes(b[o:o+2], 'big')
def i16(b, o): return int.from_bytes(b[o:o+2], 'big', signed=True)
def u32(b, o): return int.from_bytes(b[o:o+4], 'big')

class TTF:
    def __init__(self, path):
        self.data = open(path, 'rb').read()
        d = self.data
        n = u16(d, 4)
        tabs = {}
        for i in range(n):
            o = 12 + 16 * i
            tabs[d[o:o+4].decode('latin1')] = (u32(d, o+8), u32(d, o+12))
        self.upem = u16(d, tabs['head'][0] + 18)
        nhmtx = u16(d, tabs['hhea'][0] + 34)
        ho = tabs['hmtx'][0]
        self.adv = [u16(d, ho + 4*g) for g in range(nhmtx)]
        num_glyphs = u16(d, tabs['maxp'][0] + 4)
        while len(self.adv) < num_glyphs:
            self.adv.append(self.adv[-1] if self.adv else 0)
        co = tabs['cmap'][0]
        num = u16(d, co+2)
        self.cmap = {}
        sub4 = sub12 = None
        for i in range(num):
            o = co + 4 + 8*i
            pid, eid, off = u16(d, o), u16(d, o+2), u32(d, o+4)
            fmt = u16(d, co+off)
            if fmt == 4 and (pid, eid) == (3, 1) and sub4 is None: sub4 = co + off
            if fmt == 12 and sub12 is None: sub12 = co + off
        if sub4 is not None:
            o = sub4
            segX2 = u16(d, o+6); seg = segX2 // 2
            endC = o + 14; startC = endC + segX2 + 2; idD = startC + segX2; idRO = idD + segX2
            for i in range(seg):
                end = u16(d, endC + 2*i); start = u16(d, startC + 2*i)
                delta = i16(d, idD + 2*i); ro = u16(d, idRO + 2*i)
                for c in range(start, min(end, 0xFFFF) + 1):
                    if ro == 0:
                        g = (c + delta) & 0xFFFF
                    else:
                        g = u16(d, idRO + 2*i + ro + 2*(c - start))
                        if g: g = (g + delta) & 0xFFFF
                    if g: self.cmap[c] = g
        elif sub12 is not None:
            o = sub12
            ngrp = u32(d, o+12)
            for i in range(ngrp):
                a = o + 16 + 12*i
                s, e, g0 = u32(d, a), u32(d, a+4), u32(d, a+8)
                for c in range(s, e+1):
                    self.cmap[c] = g0 + (c - s)
        self.widths = []
        for c in range(32, 256):
            g = self.cmap.get(c, 0)
            w = self.adv[g] if 0 < g < len(self.adv) else 0
            self.widths.append(round(1000 * w / self.upem))

ttf = {k: TTF(p) for k, p in FONTS.items()}

PAGE_W, PAGE_H = 595.28, 841.89   # A4 points
ML, MR, MT, MB = 52, 52, 56, 52
BODY = 10.5
LEAD = 14.2

def esc(s):
    return s.replace('\\', r'\\').replace('(', r'\(').replace(')', r'\)')

def w_of(s, bold=False, ital=False):
    f = ttf['bi' if (bold and ital) else 'ital' if ital else 'bold' if bold else 'reg']
    tot = 0
    for ch in s:
        o = ord(ch)
        tot += f.widths[o-32] if 32 <= o <= 255 else 500
    return tot * BODY / 1000.0

def parse_runs(text):
    parts = re.split(r'(\*\*[^*]+\*\*)', text)
    runs = []
    for p in parts:
        if p.startswith('**') and p.endswith('**') and len(p) > 4:
            runs.append((p[2:-2], True))
        elif p:
            runs.append((p, False))
    return runs

def wrap_runs(runs, maxw):
    words = []
    for txt, b in runs:
        for w in txt.split(' '):
            if w != '':
                words.append((w, b))
    lines, cur, curw = [], [], 0.0
    spacew = w_of(' ')
    for w, b in words:
        ww = w_of(w, b)
        add = ww if not cur else ww + spacew
        if cur and curw + add > maxw:
            lines.append(cur); cur, curw = [(w, b)], ww
        else:
            cur.append((w, b)); curw += add
    if cur: lines.append(cur)
    return lines

class Doc:
    def __init__(self):
        self.pages = []
        self.cur = []
        self.y = PAGE_H - MT
        self.pageno = 0
    def newpage(self):
        if self.cur or self.pageno > 0:
            self.pages.append(self.cur)
        self.cur = []
        self.pageno += 1
        self.y = PAGE_H - MT
    def need(self, h):
        if self.y - h < MB:
            self.newpage()
    def text_line(self, x, runs, size=BODY, lead=LEAD, gray=0):
        self.need(lead)
        ops = ['BT', f'{gray} g']
        cx = x
        for txt, b in runs:
            f = 'F2' if b else 'F1'
            ops.append(f'/{f} {size} Tf')
            ops.append(f'{cx:.2f} {self.y:.2f} Td')
            ops.append(f'({esc(txt)}) Tj')
            cx += w_of(txt, b) * size / BODY
        ops.append('ET')
        self.cur.append(' '.join(ops))
        self.y -= lead
    def para(self, text, size=BODY, lead=LEAD, indent=0):
        for line in wrap_runs(parse_runs(text), PAGE_W - ML - MR - indent):
            self.text_line(ML + indent, line, size, lead)
        self.y -= 4
    def h1(self, text):
        self.y -= 10
        self.need(40)
        self.text_line(ML, parse_runs(text), size=15, lead=20)
        self.cur.append(f'0.55 w {ML} {self.y+6:.2f} m {PAGE_W-MR} {self.y+6:.2f} l S')
        self.y -= 8
    def h2(self, text):
        self.need(30)
        self.text_line(ML, parse_runs(text), size=12, lead=17)
        self.y -= 2
    def bullets(self, items):
        for it in items:
            for i, line in enumerate(wrap_runs(parse_runs(it), PAGE_W - ML - MR - 18)):
                self.text_line(ML + (0 if i == 0 else 18), ([('\x95 ', False)] if i == 0 else []) + line, BODY, LEAD)
        self.y -= 4
    def table(self, rows):
        ncol = len(rows[0])
        maxw = [0]*ncol
        for r in rows:
            for i, c in enumerate(r):
                maxw[i] = max(maxw[i], w_of(c))
        total = sum(maxw) or 1
        avail = PAGE_W - ML - MR
        colw = [avail * m / total for m in maxw]
        x0 = ML
        for ri, r in enumerate(rows):
            h = LEAD + 4
            self.need(h + 2)
            if ri == 0:
                self.cur.append(f'0.85 0.85 0.85 rg {x0} {self.y+LEAD-2:.2f} {avail:.2f} {h:.2f} re f 0 g')
            x = x0
            for i, c in enumerate(r):
                self.text_line(x + 4, parse_runs(c), size=9.5, lead=LEAD)
                x += colw[i]
            self.cur.append(f'0.6 w {x0} {self.y+3:.2f} m {x0+avail:.2f} {self.y+3:.2f} l S')
            self.y -= 2
        self.y -= 8
    def footer(self):
        for i, pg in enumerate(self.pages):
            pg.append(f'BT /F1 9 Tf 0.35 g {(PAGE_W/2 - 10):.2f} 30 Td ({i+1}) Tj ET')

# ---------- markdown -> doc ----------
md = open(sys.argv[1], encoding='utf-8').read()
doc = Doc()
lines = md.split('\n')
table_buf, bullet_buf = [], []

def flush_table():
    global table_buf
    if table_buf:
        doc.table(table_buf); table_buf = []
def flush_bullets():
    global bullet_buf
    if bullet_buf:
        doc.bullets(bullet_buf); bullet_buf = []

i = 0
while i < len(lines):
    ln = lines[i].rstrip()
    if ln.startswith('|'):
        flush_bullets()
        cells = [c.strip() for c in ln.strip('|').split('|')]
        if cells and set(cells[0]) <= set('-: '):
            i += 1; continue
        table_buf.append(cells); i += 1; continue
    if table_buf: flush_table()
    if ln.startswith('- '):
        bullet_buf.append(ln[2:]); i += 1; continue
    if bullet_buf: flush_bullets()
    if ln.startswith('### '): doc.h2(ln[4:]); i += 1; continue
    if ln.startswith('## '): doc.h1(ln[3:]); i += 1; continue
    if ln.startswith('# '):  doc.h1(ln[2:]); i += 1; continue
    if ln.strip() == '---': doc.y -= 8; i += 1; continue
    if ln.strip() == '': i += 1; continue
    doc.para(ln.strip()); i += 1
flush_table(); flush_bullets()
doc.newpage()
doc.footer()

# ---------- serialize ----------
out = {}
next_n = 3
n_pages = len(doc.pages)
page_ns, content_ns = [], []
for _ in range(n_pages):
    page_ns.append(next_n); content_ns.append(next_n+1); next_n += 2
font_ns, desc_ns, file_ns = {}, {}, {}
for k in ['F1','F2','F3','F4']:
    font_ns[k] = next_n; desc_ns[k] = next_n+1; file_ns[k] = next_n+2; next_n += 3

out[1] = b'<< /Type /Catalog /Pages 2 0 R >>'
kids = ' '.join(f'{p} 0 R' for p in page_ns)
out[2] = f'<< /Type /Pages /Kids [{kids}] /Count {n_pages} >>'.encode()

for idx, (pn, cn) in enumerate(zip(page_ns, content_ns)):
    content = ('\n'.join(doc.pages[idx])).encode('cp1252', errors='replace')
    out[pn] = (f'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] '
               f'/Resources << /Font << /F1 {font_ns["F1"]} 0 R /F2 {font_ns["F2"]} 0 R /F3 {font_ns["F3"]} 0 R /F4 {font_ns["F4"]} 0 R >> >> '
               f'/Contents {cn} 0 R >>').encode()
    out[cn] = b'<< /Length %d >>\nstream\n' % len(content) + content + b'\nendstream'

kmap = {'F1':'reg','F2':'bold','F3':'ital','F4':'bi'}
bname = {'F1':'LiberationSerif','F2':'LiberationSerif-Bold','F3':'LiberationSerif-Italic','F4':'LiberationSerif-BoldItalic'}
for k in ['F1','F2','F3','F4']:
    t = ttf[kmap[k]]
    widths = ' '.join(str(w) for w in t.widths)
    out[font_ns[k]] = (f'<< /Type /Font /Subtype /TrueType /BaseFont /{bname[k]} '
                       f'/FirstChar 32 /LastChar 255 /Widths [{widths}] '
                       f'/Encoding /WinAnsiEncoding /FontDescriptor {desc_ns[k]} 0 R >>').encode()
    raw = t.data
    out[file_ns[k]] = b'<< /Length %d /Length1 %d >>\nstream\n' % (len(raw), len(raw)) + raw + b'\nendstream'
    out[desc_ns[k]] = (f'<< /Type /FontDescriptor /FontName /{bname[k]} /Flags 32 '
                       f'/FontBBox [-200 -250 1200 950] /ItalicAngle 0 /Ascent 891 /Descent -216 '
                       f'/CapHeight 660 /StemV 80 /FontFile2 {file_ns[k]} 0 R >>').encode()

buf = bytearray(b'%PDF-1.4\n%\xe2\xe3\xcf\xd3\n')
offsets = {}
for n in range(1, next_n):
    offsets[n] = len(buf)
    buf += f'{n} 0 obj\n'.encode() + out[n] + b'\nendobj\n'
xref_pos = len(buf)
buf += f'xref\n0 {next_n}\n'.encode()
buf += b'0000000000 65535 f \n'
for n in range(1, next_n):
    buf += f'{offsets[n]:010d} 00000 n \n'.encode()
buf += f'trailer\n<< /Size {next_n} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n'.encode()

open(sys.argv[2], 'wb').write(bytes(buf))
print('pages:', n_pages, 'bytes:', len(buf))
