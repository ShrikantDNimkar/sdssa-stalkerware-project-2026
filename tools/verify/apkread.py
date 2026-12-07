"""Minimal, dependency-free readers for Android APKs (static only; nothing is executed).

* Binary AndroidManifest.xml (AXML) decoder
* DEX reader: classes, methods, and per-method const-strings / invokes / field refs

Written for the SDSSA 2026 stalkerware project to re-check report claims
without JADX, ApkTool or Androguard. Only the instruction information that
the checks need is decoded (const-string, invoke-*, field access, a few
branch opcodes); everything else is skipped by its known width.
"""
import struct
import zipfile

# ----------------------------------------------------------------- AXML

ANDROID_ATTRS = {
    0x01010003: 'name', 0x01010001: 'label', 0x01010010: 'exported', 0x0101000e: 'enabled',
    0x01010006: 'permission', 0x0101001c: 'priority', 0x0101001e: 'priority',
    0x01010017: 'excludeFromRecents', 0x0101020c: 'minSdkVersion', 0x01010270: 'targetSdkVersion',
    0x0101021b: 'versionCode', 0x0101021c: 'versionName',
}


def _axml_strings(buf, off):
    _t, hsz, _csz, count, _sc, flags, sstart, _ss = struct.unpack_from('<HHIIIIII', buf, off)
    utf8 = bool(flags & 0x100)
    offs = struct.unpack_from('<%dI' % count, buf, off + hsz)
    base = off + sstart
    out = []
    for o in offs:
        p = base + o
        if utf8:
            n = buf[p]; p += 1
            if n & 0x80:
                p += 1
            n = buf[p]; p += 1
            if n & 0x80:
                n = ((n & 0x7f) << 8) | buf[p]; p += 1
            out.append(buf[p:p + n].decode('utf-8', 'replace'))
        else:
            n = struct.unpack_from('<H', buf, p)[0]; p += 2
            if n & 0x8000:
                n = ((n & 0x7fff) << 16) | struct.unpack_from('<H', buf, p)[0]; p += 2
            out.append(buf[p:p + n * 2].decode('utf-16le', 'replace'))
    return out


def decode_manifest(buf):
    """Return a list of (depth, tag, {attr: value}) for every start element."""
    strings, resmap, elems = [], [], []
    off, depth = 8, 0
    while off < len(buf):
        typ, _hsz, csz = struct.unpack_from('<HHI', buf, off)
        if csz == 0:
            break
        if typ == 0x0001:
            strings = _axml_strings(buf, off)
        elif typ == 0x0180:
            resmap = list(struct.unpack_from('<%dI' % ((csz - 8) // 4), buf, off + 8))
        elif typ == 0x0102:
            _ns, name, astart, asize, acount = struct.unpack_from('<iiHHH', buf, off + 16)
            attrs, p = {}, off + 16 + astart
            for _ in range(acount):
                _ans, aname, araw, _vs, _r, vtype, vdata = struct.unpack_from('<iiiHBBI', buf, p)
                p += asize
                an = strings[aname] if 0 <= aname < len(strings) else ''
                if aname < len(resmap) and resmap[aname] in ANDROID_ATTRS:
                    an = ANDROID_ATTRS[resmap[aname]]
                if vtype == 0x03 and araw >= 0:
                    v = strings[araw]
                elif vtype == 0x12:
                    v = bool(vdata)
                elif vtype in (0x10, 0x11):
                    v = vdata if vdata < 0x80000000 else vdata - 0x100000000
                elif araw >= 0:
                    v = strings[araw]
                else:
                    v = vdata
                attrs[an] = v
            elems.append((depth, strings[name], attrs))
            depth += 1
        elif typ == 0x0103:
            depth -= 1
        off += csz
    return elems


def manifest_components(elems):
    """Group receivers/activities/services with their intent-filter actions and priority."""
    comps, cur = [], None
    for depth, tag, attrs in elems:
        if tag in ('activity', 'activity-alias', 'service', 'receiver', 'provider'):
            cur = {'kind': tag, 'name': attrs.get('name'), 'attrs': attrs, 'actions': [], 'priority': None, 'depth': depth}
            comps.append(cur)
        elif cur and depth > cur['depth']:
            if tag == 'action':
                cur['actions'].append(attrs.get('name'))
            elif tag == 'intent-filter' and 'priority' in attrs:
                cur['priority'] = attrs['priority']
        elif cur and depth <= cur['depth']:
            cur = None
    return comps

# ----------------------------------------------------------------- DEX

def _uleb(buf, p):
    r = s = 0
    while True:
        b = buf[p]; p += 1
        r |= (b & 0x7f) << s; s += 7
        if not b & 0x80:
            return r, p


WIDTH = {}
for lo, hi, w in [(0x00, 0x01, 1), (0x02, 0x02, 2), (0x03, 0x03, 3), (0x04, 0x04, 1), (0x05, 0x05, 2), (0x06, 0x06, 3),
                  (0x07, 0x07, 1), (0x08, 0x08, 2), (0x09, 0x09, 3), (0x0a, 0x12, 1), (0x13, 0x13, 2), (0x14, 0x14, 3),
                  (0x15, 0x16, 2), (0x17, 0x17, 3), (0x18, 0x18, 5), (0x19, 0x1a, 2), (0x1b, 0x1b, 3), (0x1c, 0x1c, 2),
                  (0x1d, 0x1e, 1), (0x1f, 0x20, 2), (0x21, 0x21, 1), (0x22, 0x23, 2), (0x24, 0x26, 3), (0x27, 0x28, 1),
                  (0x29, 0x29, 2), (0x2a, 0x2c, 3), (0x2d, 0x3d, 2), (0x3e, 0x43, 1), (0x44, 0x6d, 2), (0x6e, 0x72, 3),
                  (0x73, 0x73, 1), (0x74, 0x78, 3), (0x79, 0x7a, 1), (0x7b, 0x8f, 1), (0x90, 0xaf, 2), (0xb0, 0xcf, 1),
                  (0xd0, 0xe2, 2), (0xe3, 0xf9, 1), (0xfa, 0xfb, 4), (0xfc, 0xfd, 3), (0xfe, 0xff, 2)]:
    for _o in range(lo, hi + 1):
        WIDTH[_o] = w
INVOKE = {0x6e: 'invoke-virtual', 0x6f: 'invoke-super', 0x70: 'invoke-direct', 0x71: 'invoke-static',
          0x72: 'invoke-interface', 0x74: 'invoke-virtual/range', 0x75: 'invoke-super/range',
          0x76: 'invoke-direct/range', 0x77: 'invoke-static/range', 0x78: 'invoke-interface/range'}


class Dex:
    def __init__(self, data):
        self.b = b = data
        (self.str_sz, self.str_off, self.type_sz, self.type_off, self.proto_sz, self.proto_off,
         self.field_sz, self.field_off, self.meth_sz, self.meth_off, self.cls_sz, self.cls_off) = struct.unpack_from('<12I', b, 0x38)
        self._s = {}

    def s(self, i):
        if i not in self._s:
            off = struct.unpack_from('<I', self.b, self.str_off + 4 * i)[0]
            _n, p = _uleb(self.b, off)
            self._s[i] = self.b[p:self.b.index(b'\0', p)].decode('utf-8', 'replace')
        return self._s[i]

    def strings(self):
        return (self.s(i) for i in range(self.str_sz))

    def t(self, i):
        return self.s(struct.unpack_from('<I', self.b, self.type_off + 4 * i)[0])

    def m(self, i):
        c, _pr, n = struct.unpack_from('<HHI', self.b, self.meth_off + 8 * i)
        return '%s->%s' % (self.t(c), self.s(n))

    def f(self, i):
        c, ty, n = struct.unpack_from('<HHI', self.b, self.field_off + 8 * i)
        return '%s->%s:%s' % (self.t(c), self.s(n), self.t(ty))

    def classes(self):
        for i in range(self.cls_sz):
            ci, _fl, sup, _ifs, _src, _ann, data, _sv = struct.unpack_from('<8I', self.b, self.cls_off + 32 * i)
            yield self.t(ci), (self.t(sup) if sup != 0xffffffff else None), data

    def methods(self, data):
        if not data:
            return
        b = self.b
        sf, p = _uleb(b, data); inf, p = _uleb(b, p); dm, p = _uleb(b, p); vm, p = _uleb(b, p)
        for _ in range(sf + inf):
            _, p = _uleb(b, p); _, p = _uleb(b, p)
        for cnt in (dm, vm):
            idx = 0
            for _ in range(cnt):
                d, p = _uleb(b, p); idx += d
                _acc, p = _uleb(b, p); code, p = _uleb(b, p)
                yield idx, code

    def all_methods(self):
        for cname, _sup, data in self.classes():
            for idx, code in self.methods(data):
                yield cname, self.m(idx).split('->', 1)[1], code

    def code_units(self, code):
        n = struct.unpack_from('<I', self.b, code + 12)[0]
        return struct.unpack_from('<%dH' % n, self.b, code + 16)

    def ops(self, code):
        """Yield (pc, kind, value) for const-string, const, invoke, new-instance, field access and return."""
        b = self.b
        n = struct.unpack_from('<I', b, code + 12)[0]
        base, pc = code + 16, 0
        while pc < n:
            u = struct.unpack_from('<H', b, base + 2 * pc)[0]
            op = u & 0xff
            if op == 0 and u != 0:
                if u == 0x0100:
                    sz = struct.unpack_from('<H', b, base + 2 * pc + 2)[0]; pc += 4 + sz * 2; continue
                if u == 0x0200:
                    sz = struct.unpack_from('<H', b, base + 2 * pc + 2)[0]; pc += 2 + sz * 4; continue
                if u == 0x0300:
                    w = struct.unpack_from('<H', b, base + 2 * pc + 2)[0]
                    sz = struct.unpack_from('<I', b, base + 2 * pc + 4)[0]; pc += 4 + (sz * w + 1) // 2; continue
            a = base + 2 * pc
            if op == 0x1a:
                yield pc, 'const-string', self.s(struct.unpack_from('<H', b, a + 2)[0])
            elif op == 0x1b:
                yield pc, 'const-string', self.s(struct.unpack_from('<I', b, a + 2)[0])
            elif op == 0x14:
                yield pc, 'const', struct.unpack_from('<i', b, a + 2)[0]
            elif op == 0x13:
                yield pc, 'const', struct.unpack_from('<h', b, a + 2)[0]
            elif op in INVOKE:
                yield pc, 'invoke', self.m(struct.unpack_from('<H', b, a + 2)[0])
            elif op == 0x22:
                yield pc, 'new-instance', self.t(struct.unpack_from('<H', b, a + 2)[0])
            elif 0x52 <= op <= 0x6d:
                yield pc, 'field', self.f(struct.unpack_from('<H', b, a + 2)[0])
            elif op in (0x0e, 0x0f, 0x10, 0x11):
                yield pc, 'return', op
            pc += WIDTH[op]


class Apk:
    """Read-only view of an APK: manifest elements, components and the merged DEX files."""

    def __init__(self, path):
        with zipfile.ZipFile(path) as z:
            self.manifest = decode_manifest(z.read('AndroidManifest.xml'))
            self.dex = [Dex(z.read(n)) for n in sorted(z.namelist()) if n.startswith('classes') and n.endswith('.dex')]
        self.components = manifest_components(self.manifest)
        self._ops = None

    def manifest_attr(self, tag, attr):
        for _d, t, a in self.manifest:
            if t == tag and attr in a:
                return a[attr]
        return None

    def method_ops(self):
        """Cache {(class, method): [ops...]} for every method with code (several methods may share a name)."""
        if self._ops is None:
            self._ops = {}
            for d in self.dex:
                for cname, mname, code in d.all_methods():
                    if code:
                        self._ops.setdefault((cname, mname), []).extend(d.ops(code))
        return self._ops

    def ops_of(self, cls, meth):
        return self.method_ops().get((cls, meth), [])

    def first_ops(self, cls, meth):
        for d in self.dex:
            for cname, mname, code in d.all_methods():
                if cname == cls and mname == meth and code:
                    return list(d.ops(code)), d.code_units(code)
        return [], ()

    def refs(self, pattern_fn, class_prefix=''):
        """Methods (class, method) whose code contains an op value matching pattern_fn."""
        hits = []
        for (c, m), ops in self.method_ops().items():
            if c.startswith(class_prefix) and any(isinstance(v, str) and pattern_fn(v) for _pc, _k, v in ops):
                hits.append((c, m))
        return hits

    def has_string(self, s):
        return any(s in d.strings() for d in self.dex) if isinstance(s, str) else False
