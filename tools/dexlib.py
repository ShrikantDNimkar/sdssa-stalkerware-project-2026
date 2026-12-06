#!/usr/bin/env python3
"""
dexlib.py - minimal, dependency-free parser for Android DEX files and binary
AndroidManifest.xml (AXML), plus a smali-style disassembler used by the
SDSSA 2026 project.

Only the Python standard library is used so the tool runs in any sandbox.
References: Android DEX format documentation
(https://source.android.com/docs/core/runtime/dex-format) and AXML format.
"""
import struct
import zipfile

# ---------------------------------------------------------------- DEX parsing

def uleb128(data, off):
    result = 0
    shift = 0
    while True:
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return result, off


def decode_mutf8(raw):
    """Decode MUTF-8 bytes (without trailing NUL) to a Python string."""
    out = []
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if b < 0x80:
            out.append(b)
            i += 1
        elif (b & 0xE0) == 0xC0:
            out.append(((b & 0x1F) << 6) | (raw[i + 1] & 0x3F))
            i += 2
        elif (b & 0xF0) == 0xE0:
            out.append(((b & 0x0F) << 12) | ((raw[i + 1] & 0x3F) << 6) | (raw[i + 2] & 0x3F))
            i += 3
        else:
            out.append(b)
            i += 1
    chars = []
    j = 0
    while j < len(out):
        u = out[j]
        if 0xD800 <= u <= 0xDBFF and j + 1 < len(out) and 0xDC00 <= out[j + 1] <= 0xDFFF:
            chars.append(chr(0x10000 + ((u - 0xD800) << 10) + (out[j + 1] - 0xDC00)))
            j += 2
        else:
            chars.append(chr(u))
            j += 1
    return ''.join(chars)


class DexFile:
    """Parsed classes.dex."""

    def __init__(self, data):
        self.data = data
        if data[:4] != b'dex\n':
            raise ValueError('not a DEX file')
        (self.string_ids_size, self.string_ids_off) = struct.unpack_from('<II', data, 56)
        (self.type_ids_size, self.type_ids_off) = struct.unpack_from('<II', data, 64)
        (self.proto_ids_size, self.proto_ids_off) = struct.unpack_from('<II', data, 72)
        (self.field_ids_size, self.field_ids_off) = struct.unpack_from('<II', data, 80)
        (self.method_ids_size, self.method_ids_off) = struct.unpack_from('<II', data, 88)
        (self.class_defs_size, self.class_defs_off) = struct.unpack_from('<II', data, 96)
        self._strings = None
        self._types = None
        self._protos = None
        self._fields = None
        self._methods = None
        self._classes = None

    def string(self, idx):
        if not (0 <= idx < (self.string_ids_size if self._strings is None else len(self._strings))):
            raise IndexError('string idx %d out of range' % idx)
        if self._strings is None:
            offs = struct.unpack_from('<%dI' % self.string_ids_size, self.data, self.string_ids_off)
            vals = []
            for o in offs:
                _, p = uleb128(self.data, o)
                end = self.data.index(b'\x00', p)
                vals.append(decode_mutf8(self.data[p:end]))
            self._strings = vals
        return self._strings[idx]

    def type(self, idx):
        if self._types is None:
            offs = struct.unpack_from('<%dI' % self.type_ids_size, self.data, self.type_ids_off)
            self._types = [self.string(o) for o in offs]
        return self._types[idx]

    def proto(self, idx):
        if self._protos is None:
            vals = []
            for i in range(self.proto_ids_size):
                shorty_idx, ret_idx, params_off = struct.unpack_from('<III', self.data, self.proto_ids_off + i * 12)
                params = []
                if params_off:
                    size = struct.unpack_from('<I', self.data, params_off)[0]
                    for j in range(size):
                        t = struct.unpack_from('<H', self.data, params_off + 4 + j * 2)[0]
                        params.append(self.type(t))
                vals.append((self.string(shorty_idx), self.type(ret_idx), params))
            self._protos = vals
        return self._protos[idx]

    def field(self, idx):
        if self._fields is None:
            vals = []
            for i in range(self.field_ids_size):
                c, t, n = struct.unpack_from('<HHI', self.data, self.field_ids_off + i * 8)
                vals.append((self.type(c), self.type(t), self.string(n)))
            self._fields = vals
        return self._fields[idx]

    def method(self, idx):
        if not (0 <= idx < (self.method_ids_size if self._methods is None else len(self._methods))):
            raise IndexError('method idx %d out of range' % idx)
        if self._methods is None:
            vals = []
            for i in range(self.method_ids_size):
                c, p, n = struct.unpack_from('<HHI', self.data, self.method_ids_off + i * 8)
                shorty, ret, params = self.proto(p)
                sig = '%s->%s(%s)%s' % (self.type(c), self.string(n), ' '.join(params), ret)
                vals.append(sig)
            self._methods = vals
        return self._methods[idx]

    def classes(self):
        if self._classes is not None:
            return self._classes
        out = []
        for i in range(self.class_defs_size):
            (class_idx, access, super_idx, ifaces_off, src_idx, ann_off,
             class_data_off, static_vals_off) = struct.unpack_from('<IIIIIIII', self.data,
                                                                    self.class_defs_off + i * 32)
            cls = {
                'class': self.type(class_idx),
                'super': self.type(super_idx) if super_idx != 0xFFFFFFFF else None,
                'access': access,
                'source': self.string(src_idx) if src_idx != 0xFFFFFFFF else None,
                'methods': [],
            }
            if class_data_off:
                off = class_data_off
                sf, off = uleb128(self.data, off)
                inf, off = uleb128(self.data, off)
                dm, off = uleb128(self.data, off)
                vm, off = uleb128(self.data, off)
                fidx = 0
                for _ in range(sf):
                    d, off = uleb128(self.data, off)
                    a, off = uleb128(self.data, off)
                    fidx += d
                    cls.setdefault('fields', []).append((self.field(fidx), a))
                fidx = 0
                for _ in range(inf):
                    d, off = uleb128(self.data, off)
                    a, off = uleb128(self.data, off)
                    fidx += d
                    cls.setdefault('fields', []).append((self.field(fidx), a))
                midx = 0
                for _ in range(dm):
                    d, off = uleb128(self.data, off)
                    a, off = uleb128(self.data, off)
                    c, off = uleb128(self.data, off)
                    midx += d
                    cls['methods'].append({'sig': self.method(midx), 'access': a, 'code_off': c})
                midx = 0
                for _ in range(vm):
                    d, off = uleb128(self.data, off)
                    a, off = uleb128(self.data, off)
                    c, off = uleb128(self.data, off)
                    midx += d
                    cls['methods'].append({'sig': self.method(midx), 'access': a, 'code_off': c})
            out.append(cls)
        self._classes = out
        return out

    def code_item(self, off):
        regs, ins, outs, tries, dbg, insns_size = struct.unpack_from('<HHHHII', self.data, off)
        return {'off': off, 'registers': regs, 'ins': ins, 'outs': outs,
                'insns_off': off + 16, 'insns_size': insns_size}


# ------------------------------------------------------- instruction walking

def _init_opcodes():
    # Canonical Dalvik opcode sizes in 16-bit code units (formats per
    # https://source.android.com/docs/core/runtime/instruction-formats).
    sizes = {}
    def rng(a, b, n):
        for op in range(a, b + 1):
            sizes[op] = n
    rng(0x00, 0x01, 1)          # nop, move
    sizes[0x02] = 2; sizes[0x03] = 3      # move/from16, move/16
    rng(0x04, 0x04, 1); sizes[0x05] = 2; sizes[0x06] = 3
    rng(0x07, 0x07, 1); sizes[0x08] = 2; sizes[0x09] = 3
    rng(0x0a, 0x12, 1)          # move-result*, move-exception, returns, const/4
    sizes[0x13] = 2; sizes[0x14] = 3; sizes[0x15] = 2
    sizes[0x16] = 2; sizes[0x17] = 3; sizes[0x18] = 5; sizes[0x19] = 2
    rng(0x1a, 0x1c, 2)          # const-string(+jumbo=3), const-class
    sizes[0x1b] = 3
    rng(0x1d, 0x1e, 1)          # monitor-enter/exit
    rng(0x1f, 0x20, 2)          # check-cast, instance-of
    sizes[0x21] = 1             # array-length (12x)
    rng(0x22, 0x23, 2)          # new-instance, new-array
    rng(0x24, 0x26, 3)          # filled-new-array(+range), fill-array-data
    sizes[0x27] = 1             # throw
    sizes[0x28] = 2; sizes[0x29] = 3; sizes[0x2a] = 5   # goto family
    sizes[0x2b] = 3; sizes[0x2c] = 3   # packed/sparse-switch
    rng(0x2d, 0x3d, 2)          # cmp*, if-*
    rng(0x3e, 0x43, 1)          # unused
    rng(0x44, 0x6d, 2)          # array ops, instance ops, static ops
    rng(0x6e, 0x72, 3)          # invoke-*
    sizes[0x73] = 1             # unused
    rng(0x74, 0x78, 3)          # invoke-*/range
    rng(0x79, 0x7a, 1)          # unused
    rng(0x7b, 0x8f, 1)          # unary ops (12x)
    rng(0x90, 0xaf, 2)          # binary ops (23x)
    rng(0xb0, 0xcf, 1)          # binary/2addr (12x)
    rng(0xd0, 0xf9, 1)          # unused
    sizes[0xfa] = 4; sizes[0xfb] = 4   # invoke-polymorphic(+range)
    sizes[0xfc] = 3; sizes[0xfd] = 3   # invoke-custom(+range)
    sizes[0xfe] = 2; sizes[0xff] = 2   # const-method-handle/type
    return sizes

OP_SIZE = _init_opcodes()

OP_NAMES = {
    0x00: 'nop', 0x01: 'move', 0x02: 'move/from16', 0x03: 'move/16',
    0x04: 'move-wide', 0x05: 'move-wide/from16', 0x06: 'move-wide/16',
    0x07: 'move-object', 0x08: 'move-object/from16', 0x09: 'move-object/16',
    0x0a: 'move-result', 0x0b: 'move-result-wide', 0x0c: 'move-result-object',
    0x0d: 'move-exception', 0x0e: 'return-void', 0x0f: 'return', 0x10: 'return-wide',
    0x11: 'return-object', 0x12: 'const/4', 0x13: 'const/16', 0x14: 'const',
    0x15: 'const/high16', 0x16: 'const-wide/16', 0x17: 'const-wide/32',
    0x18: 'const-wide', 0x19: 'const-wide/high16', 0x1a: 'const-string',
    0x1b: 'const-string/jumbo', 0x1c: 'const-class', 0x1d: 'monitor-enter',
    0x1e: 'monitor-exit', 0x1f: 'check-cast', 0x20: 'instance-of',
    0x21: 'array-length', 0x22: 'new-instance', 0x23: 'new-array',
    0x24: 'filled-new-array', 0x25: 'filled-new-array/range', 0x26: 'fill-array-data',
    0x27: 'throw', 0x28: 'goto', 0x29: 'goto/16', 0x2a: 'goto/32',
    0x2b: 'packed-switch', 0x2c: 'sparse-switch',
    0x6e: 'invoke-virtual', 0x6f: 'invoke-super', 0x70: 'invoke-direct',
    0x71: 'invoke-static', 0x72: 'invoke-interface', 0x74: 'invoke-virtual/range',
    0x75: 'invoke-super/range', 0x76: 'invoke-direct/range',
    0x77: 'invoke-static/range', 0x78: 'invoke-interface/range',
    0xfa: 'invoke-polymorphic', 0xfb: 'invoke-polymorphic/range',
    0xfc: 'invoke-custom', 0xfd: 'invoke-custom/range',
}

INVOKE_OPS = set(range(0x6e, 0x73)) | set(range(0x74, 0x79)) | {0xfa, 0xfb, 0xfc, 0xfd}


def iter_instructions(dex, code):
    """Yield (offset_units, opcode, size_units) for each instruction."""
    data = dex.data
    base = code['insns_off']
    size = code['insns_size']
    off = 0
    while off < size:
        u0 = struct.unpack_from('<H', data, base + off * 2)[0]
        op = u0 & 0xFF
        ident = u0 >> 8
        if op == 0x00 and ident in (0x01, 0x02, 0x03):
            if ident == 0x01:      # packed-switch payload
                sz = struct.unpack_from('<H', data, base + (off + 1) * 2)[0]
                n = 4 + 2 * sz
            elif ident == 0x02:    # sparse-switch payload
                sz = struct.unpack_from('<H', data, base + (off + 1) * 2)[0]
                n = 2 + 4 * sz
            else:                  # fill-array-data payload
                width = struct.unpack_from('<H', data, base + (off + 1) * 2)[0]
                cnt = struct.unpack_from('<I', data, base + (off + 2) * 2)[0]
                n = 4 + (cnt * width + 1) // 2
            if n > size - off:      # desync guard: clamp to remaining insns
                n = size - off
            yield (off, 'payload-%02x' % ident, n)
            off += n
            continue
        n = OP_SIZE.get(op, 1)
        yield (off, op, n)
        off += n


def method_ref_at(dex, code, off):
    """If the instruction at unit offset `off` is an invoke, return (sig, arg_regs)."""
    data = dex.data
    base = code['insns_off']
    u0 = struct.unpack_from('<H', data, base + off * 2)[0]
    op = u0 & 0xFF
    aa = u0 >> 8
    if op in INVOKE_OPS:
        if op in (0xfa, 0xfb):
            midx = struct.unpack_from('<H', data, base + (off + 1) * 2)[0]
            if op == 0xfa:
                u2 = struct.unpack_from('<H', data, base + (off + 2) * 2)[0]
                regs = [(u2 >> (4 * i)) & 0xF for i in range(aa)]
            else:
                first = struct.unpack_from('<H', data, base + (off + 2) * 2)[0]
                regs = list(range(first, first + aa))
            return dex.method(midx), regs
        if 0x74 <= op <= 0x78 or op == 0xfd:
            midx = struct.unpack_from('<H', data, base + (off + 1) * 2)[0]
            first = struct.unpack_from('<H', data, base + (off + 2) * 2)[0]
            return dex.method(midx), list(range(first, first + aa))
        midx = struct.unpack_from('<H', data, base + (off + 1) * 2)[0]
        u2 = struct.unpack_from('<H', data, base + (off + 2) * 2)[0]
        regs = [(u2 >> (4 * i)) & 0xF for i in range(aa)]
        return dex.method(midx), regs
    return None, None


def string_ref_at(dex, code, off, op):
    data = dex.data
    base = code['insns_off']
    if op == 0x1a:
        idx = struct.unpack_from('<H', data, base + (off + 1) * 2)[0]
        return dex.string(idx)
    if op == 0x1b:
        idx = struct.unpack_from('<I', data, base + (off + 1) * 2)[0]
        return dex.string(idx)
    return None


# ------------------------------------------------------------- AXML parsing

AXML_STRING_POOL = 0x0001
AXML_RESOURCE_MAP = 0x0180
AXML_START_NS = 0x0100
AXML_END_NS = 0x0101
AXML_START_ELEM = 0x0102
AXML_END_ELEM = 0x0103
AXML_CDATA = 0x0104

# common android attribute resource ids (android.R.attr)
ANDROID_ATTRS = {
    0x01010000: 'theme', 0x01010001: 'label', 0x01010002: 'icon',
    0x01010003: 'name', 0x01010006: 'permission', 0x0101000c: 'enabled',
    0x0101000f: 'debuggable', 0x01010010: 'exported', 0x01010011: 'process',
    0x01010012: 'multiprocess', 0x01010018: 'readPermission',
    0x01010019: 'writePermission', 0x01010020: 'permissionGroup',
    0x0101021b: 'versionCode', 0x01010270: 'targetSdkVersion',
    0x0101020c: 'minSdkVersion', 0x01010272: 'versionName',
    0x01010280: 'allowBackup', 0x0101028e: 'sharedUserId',
    0x010109aa: 'networkSecurityConfig', 0x01010603: 'extractNativeLibs',
    0x01010527: 'immersive', 0x0101001e: 'screenOrientation',
}


def parse_string_pool(data, off):
    (typ, hdr_size, size) = struct.unpack_from('<HHI', data, off)
    (str_count, style_count, flags, strings_start, styles_start) = struct.unpack_from('<IIIII', data, off + 8)
    utf8 = bool(flags & 0x100)
    offsets = struct.unpack_from('<%dI' % str_count, data, off + 28)
    pool = []
    for o in offsets:
        p = off + strings_start + o
        if utf8:
            _, p = uleb128(data, p)
            blen, p = uleb128(data, p)
            pool.append(data[p:p + blen].decode('utf-8', 'replace'))
        else:
            n = struct.unpack_from('<H', data, p)[0]
            p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | struct.unpack_from('<H', data, p)[0]
                p += 2
            pool.append(data[p:p + n * 2].decode('utf-16-le', 'replace'))
    return pool


def parse_axml(data):
    """Parse binary XML (AndroidManifest.xml / res XML) into element dicts."""
    if data[:4] != b'\x03\x00\x08\x00':
        raise ValueError('not binary AXML')
    pool = []
    resmap = []
    off = 8
    size = len(data)
    chunks = []
    while off + 8 <= size:
        typ, hdr_size, chunk_size = struct.unpack_from('<HHI', data, off)
        if chunk_size <= 0 or off + chunk_size > size:
            break
        if typ == AXML_STRING_POOL:
            pool = parse_string_pool(data, off)
        elif typ == AXML_RESOURCE_MAP:
            cnt = (chunk_size - hdr_size) // 4
            resmap = struct.unpack_from('<%dI' % cnt, data, off + hdr_size)
        elif typ == AXML_START_ELEM:
            chunks.append((off, hdr_size, chunk_size))
        off += chunk_size
    elems = []
    for (off, hdr_size, chunk_size) in chunks:
        ns, name, attr_start, attr_size, attr_count, id_idx, class_idx, style_idx = struct.unpack_from(
            '<IIHHHHHH', data, off + 16)
        tag = pool[name] if name < len(pool) else '?'
        attrs = []
        for i in range(attr_count):
            a = off + 16 + attr_start + i * attr_size
            a_ns, a_name, raw = struct.unpack_from('<III', data, a)
            v_size, v_res0, v_type, v_data = struct.unpack_from('<HBBI', data, a + 12)
            if a_name < len(resmap) and resmap[a_name] in ANDROID_ATTRS:
                aname = 'android:' + ANDROID_ATTRS[resmap[a_name]]
            elif a_name < len(pool):
                aname = pool[a_name]
            else:
                aname = '0x%08x' % a_name
            if v_type == 0x03:
                val = pool[v_data] if v_data < len(pool) else str(v_data)
            elif v_type == 0x12:
                val = bool(v_data)
            elif v_type == 0x10:
                val = v_data if v_data < 0x80000000 else v_data - 0x100000000
            elif v_type == 0x01:
                val = '@0x%08x' % v_data
            else:
                val = '0x%08x(t%d)' % (v_data, v_type)
            rawval = pool[raw] if (raw != 0xFFFFFFFF and raw < len(pool)) else None
            attrs.append({'name': aname, 'value': val, 'raw': rawval, 'type': v_type})
        elems.append({'tag': tag, 'attrs': attrs})
    return {'pool': pool, 'elements': elems}


def apk_overview(apk_path):
    """Basic APK facts: entries, dex files, native libs, certs, res strings."""
    z = zipfile.ZipFile(apk_path)
    names = z.namelist()
    info = {'entry_count': len(names), 'entries': names}
    info['dex_files'] = [n for n in names if n.endswith('.dex')]
    info['native_libs'] = [n for n in names if n.startswith('lib/') and n.endswith('.so')]
    info['assets'] = [n for n in names if n.startswith('assets/')][:50]
    info['certs'] = [n for n in names if n.startswith('META-INF/') and
                     (n.endswith('.RSA') or n.endswith('.DSA') or n.endswith('.EC'))]
    labels = {}
    if 'AndroidManifest.xml' in names:
        info['manifest'] = parse_axml(z.read('AndroidManifest.xml'))
    for n in names:
        if n.startswith('res/values') and n.endswith('.xml'):
            try:
                d = parse_axml(z.read(n))
                for e in d['elements']:
                    if e['tag'] == 'string':
                        nm = next((a for a in e['attrs'] if a['name'] == 'name'), None)
                        if nm:
                            labels[nm['value']] = next(
                                (a['raw'] or a['value'] for a in e['attrs'] if a['name'] != 'name'), None)
            except Exception:
                pass
    info['res_strings'] = labels
    return info, z
# --- Windows-safe console/file IO: never crash on cp1252 consoles or control chars ---
import sys as _sys
for _s in (_sys.stdout, _sys.stderr):
    try:
        _s.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass
#!/usr/bin/env python3
"""
dexlib.py - minimal, dependency-free parser for Android DEX files and binary
AndroidManifest.xml (AXML), plus a smali-style disassembler used by the
SDSSA 2026 project.

Only the Python standard library is used so the tool runs in any sandbox.
References: Android DEX format documentation
(https://source.android.com/docs/core/runtime/dex-format) and AXML format.
"""
import struct
import zipfile

# ---------------------------------------------------------------- DEX parsing

def uleb128(data, off):
    result = 0
    shift = 0
    while True:
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return result, off


def decode_mutf8(raw):
    """Decode MUTF-8 bytes (without trailing NUL) to a Python string."""
    out = []
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if b < 0x80:
            out.append(b)
            i += 1
        elif (b & 0xE0) == 0xC0:
            out.append(((b & 0x1F) << 6) | (raw[i + 1] & 0x3F))
            i += 2
        elif (b & 0xF0) == 0xE0:
            out.append(((b & 0x0F) << 12) | ((raw[i + 1] & 0x3F) << 6) | (raw[i + 2] & 0x3F))
            i += 3
        else:
            out.append(b)
            i += 1
    chars = []
    j = 0
    while j < len(out):
        u = out[j]
        if 0xD800 <= u <= 0xDBFF and j + 1 < len(out) and 0xDC00 <= out[j + 1] <= 0xDFFF:
            chars.append(chr(0x10000 + ((u - 0xD800) << 10) + (out[j + 1] - 0xDC00)))
            j += 2
        else:
            chars.append(chr(u))
            j += 1
    return ''.join(chars)


class DexFile:
    """Parsed classes.dex."""

    def __init__(self, data):
        self.data = data
        if data[:4] != b'dex\n':
            raise ValueError('not a DEX file')
        (self.string_ids_size, self.string_ids_off) = struct.unpack_from('<II', data, 56)
        (self.type_ids_size, self.type_ids_off) = struct.unpack_from('<II', data, 64)
        (self.proto_ids_size, self.proto_ids_off) = struct.unpack_from('<II', data, 72)
        (self.field_ids_size, self.field_ids_off) = struct.unpack_from('<II', data, 80)
        (self.method_ids_size, self.method_ids_off) = struct.unpack_from('<II', data, 88)
        (self.class_defs_size, self.class_defs_off) = struct.unpack_from('<II', data, 96)
        self._strings = None
        self._types = None
        self._protos = None
        self._fields = None
        self._methods = None
        self._classes = None

    def string(self, idx):
        if not (0 <= idx < (self.string_ids_size if self._strings is None else len(self._strings))):
            raise IndexError('string idx %d out of range' % idx)
        if self._strings is None:
            offs = struct.unpack_from('<%dI' % self.string_ids_size, self.data, self.string_ids_off)
            vals = []
            for o in offs:
                _, p = uleb128(self.data, o)
                end = self.data.index(b'\x00', p)
                vals.append(decode_mutf8(self.data[p:end]))
            self._strings = vals
        return self._strings[idx]

    def type(self, idx):
        if self._types is None:
            offs = struct.unpack_from('<%dI' % self.type_ids_size, self.data, self.type_ids_off)
            self._types = [self.string(o) for o in offs]
        return self._types[idx]

    def proto(self, idx):
        if self._protos is None:
            vals = []
            for i in range(self.proto_ids_size):
                shorty_idx, ret_idx, params_off = struct.unpack_from('<III', self.data, self.proto_ids_off + i * 12)
                params = []
                if params_off:
                    size = struct.unpack_from('<I', self.data, params_off)[0]
                    for j in range(size):
                        t = struct.unpack_from('<H', self.data, params_off + 4 + j * 2)[0]
                        params.append(self.type(t))
                vals.append((self.string(shorty_idx), self.type(ret_idx), params))
            self._protos = vals
        return self._protos[idx]

    def field(self, idx):
        if self._fields is None:
            vals = []
            for i in range(self.field_ids_size):
                c, t, n = struct.unpack_from('<HHI', self.data, self.field_ids_off + i * 8)
                vals.append((self.type(c), self.type(t), self.string(n)))
            self._fields = vals
        return self._fields[idx]

    def method(self, idx):
        if not (0 <= idx < (self.method_ids_size if self._methods is None else len(self._methods))):
            raise IndexError('method idx %d out of range' % idx)
        if self._methods is None:
            vals = []
            for i in range(self.method_ids_size):
                c, p, n = struct.unpack_from('<HHI', self.data, self.method_ids_off + i * 8)
                shorty, ret, params = self.proto(p)
                sig = '%s->%s(%s)%s' % (self.type(c), self.string(n), ' '.join(params), ret)
                vals.append(sig)
            self._methods = vals
        return self._methods[idx]

    def classes(self):
        if self._classes is not None:
            return self._classes
        out = []
        for i in range(self.class_defs_size):
            (class_idx, access, super_idx, ifaces_off, src_idx, ann_off,
             class_data_off, static_vals_off) = struct.unpack_from('<IIIIIIII', self.data,
                                                                    self.class_defs_off + i * 32)
            cls = {
                'class': self.type(class_idx),
                'super': self.type(super_idx) if super_idx != 0xFFFFFFFF else None,
                'access': access,
                'source': self.string(src_idx) if src_idx != 0xFFFFFFFF else None,
                'methods': [],
            }
            if class_data_off:
                off = class_data_off
                sf, off = uleb128(self.data, off)
                inf, off = uleb128(self.data, off)
                dm, off = uleb128(self.data, off)
                vm, off = uleb128(self.data, off)
                fidx = 0
                for _ in range(sf):
                    d, off = uleb128(self.data, off)
                    a, off = uleb128(self.data, off)
                    fidx += d
                    cls.setdefault('fields', []).append((self.field(fidx), a))
                fidx = 0
                for _ in range(inf):
                    d, off = uleb128(self.data, off)
                    a, off = uleb128(self.data, off)
                    fidx += d
                    cls.setdefault('fields', []).append((self.field(fidx), a))
                midx = 0
                for _ in range(dm):
                    d, off = uleb128(self.data, off)
                    a, off = uleb128(self.data, off)
                    c, off = uleb128(self.data, off)
                    midx += d
                    cls['methods'].append({'sig': self.method(midx), 'access': a, 'code_off': c})
                midx = 0
                for _ in range(vm):
                    d, off = uleb128(self.data, off)
                    a, off = uleb128(self.data, off)
                    c, off = uleb128(self.data, off)
                    midx += d
                    cls['methods'].append({'sig': self.method(midx), 'access': a, 'code_off': c})
            out.append(cls)
        self._classes = out
        return out

    def code_item(self, off):
        regs, ins, outs, tries, dbg, insns_size = struct.unpack_from('<HHHHII', self.data, off)
        return {'off': off, 'registers': regs, 'ins': ins, 'outs': outs,
                'insns_off': off + 16, 'insns_size': insns_size}


# ------------------------------------------------------- instruction walking

def _init_opcodes():
    # Canonical Dalvik opcode sizes in 16-bit code units (formats per
    # https://source.android.com/docs/core/runtime/instruction-formats).
    sizes = {}
    def rng(a, b, n):
        for op in range(a, b + 1):
            sizes[op] = n
    rng(0x00, 0x01, 1)          # nop, move
    sizes[0x02] = 2; sizes[0x03] = 3      # move/from16, move/16
    rng(0x04, 0x04, 1); sizes[0x05] = 2; sizes[0x06] = 3
    rng(0x07, 0x07, 1); sizes[0x08] = 2; sizes[0x09] = 3
    rng(0x0a, 0x12, 1)          # move-result*, move-exception, returns, const/4
    sizes[0x13] = 2; sizes[0x14] = 3; sizes[0x15] = 2
    sizes[0x16] = 2; sizes[0x17] = 3; sizes[0x18] = 5; sizes[0x19] = 2
    rng(0x1a, 0x1c, 2)          # const-string(+jumbo=3), const-class
    sizes[0x1b] = 3
    rng(0x1d, 0x1e, 1)          # monitor-enter/exit
    rng(0x1f, 0x20, 2)          # check-cast, instance-of
    sizes[0x21] = 1             # array-length (12x)
    rng(0x22, 0x23, 2)          # new-instance, new-array
    rng(0x24, 0x26, 3)          # filled-new-array(+range), fill-array-data
    sizes[0x27] = 1             # throw
    sizes[0x28] = 2; sizes[0x29] = 3; sizes[0x2a] = 5   # goto family
    sizes[0x2b] = 3; sizes[0x2c] = 3   # packed/sparse-switch
    rng(0x2d, 0x3d, 2)          # cmp*, if-*
    rng(0x3e, 0x43, 1)          # unused
    rng(0x44, 0x6d, 2)          # array ops, instance ops, static ops
    rng(0x6e, 0x72, 3)          # invoke-*
    sizes[0x73] = 1             # unused
    rng(0x74, 0x78, 3)          # invoke-*/range
    rng(0x79, 0x7a, 1)          # unused
    rng(0x7b, 0x8f, 1)          # unary ops (12x)
    rng(0x90, 0xaf, 2)          # binary ops (23x)
    rng(0xb0, 0xcf, 1)          # binary/2addr (12x)
    rng(0xd0, 0xf9, 1)          # unused
    sizes[0xfa] = 4; sizes[0xfb] = 4   # invoke-polymorphic(+range)
    sizes[0xfc] = 3; sizes[0xfd] = 3   # invoke-custom(+range)
    sizes[0xfe] = 2; sizes[0xff] = 2   # const-method-handle/type
    return sizes

OP_SIZE = _init_opcodes()

OP_NAMES = {
    0x00: 'nop', 0x01: 'move', 0x02: 'move/from16', 0x03: 'move/16',
    0x04: 'move-wide', 0x05: 'move-wide/from16', 0x06: 'move-wide/16',
    0x07: 'move-object', 0x08: 'move-object/from16', 0x09: 'move-object/16',
    0x0a: 'move-result', 0x0b: 'move-result-wide', 0x0c: 'move-result-object',
    0x0d: 'move-exception', 0x0e: 'return-void', 0x0f: 'return', 0x10: 'return-wide',
    0x11: 'return-object', 0x12: 'const/4', 0x13: 'const/16', 0x14: 'const',
    0x15: 'const/high16', 0x16: 'const-wide/16', 0x17: 'const-wide/32',
    0x18: 'const-wide', 0x19: 'const-wide/high16', 0x1a: 'const-string',
    0x1b: 'const-string/jumbo', 0x1c: 'const-class', 0x1d: 'monitor-enter',
    0x1e: 'monitor-exit', 0x1f: 'check-cast', 0x20: 'instance-of',
    0x21: 'array-length', 0x22: 'new-instance', 0x23: 'new-array',
    0x24: 'filled-new-array', 0x25: 'filled-new-array/range', 0x26: 'fill-array-data',
    0x27: 'throw', 0x28: 'goto', 0x29: 'goto/16', 0x2a: 'goto/32',
    0x2b: 'packed-switch', 0x2c: 'sparse-switch',
    0x6e: 'invoke-virtual', 0x6f: 'invoke-super', 0x70: 'invoke-direct',
    0x71: 'invoke-static', 0x72: 'invoke-interface', 0x74: 'invoke-virtual/range',
    0x75: 'invoke-super/range', 0x76: 'invoke-direct/range',
    0x77: 'invoke-static/range', 0x78: 'invoke-interface/range',
    0xfa: 'invoke-polymorphic', 0xfb: 'invoke-polymorphic/range',
    0xfc: 'invoke-custom', 0xfd: 'invoke-custom/range',
}

INVOKE_OPS = set(range(0x6e, 0x73)) | set(range(0x74, 0x79)) | {0xfa, 0xfb, 0xfc, 0xfd}


def iter_instructions(dex, code):
    """Yield (offset_units, opcode, size_units) for each instruction."""
    data = dex.data
    base = code['insns_off']
    size = code['insns_size']
    off = 0
    while off < size:
        u0 = struct.unpack_from('<H', data, base + off * 2)[0]
        op = u0 & 0xFF
        ident = u0 >> 8
        if op == 0x00 and ident in (0x01, 0x02, 0x03):
            if ident == 0x01:      # packed-switch payload
                sz = struct.unpack_from('<H', data, base + (off + 1) * 2)[0]
                n = 4 + 2 * sz
            elif ident == 0x02:    # sparse-switch payload
                sz = struct.unpack_from('<H', data, base + (off + 1) * 2)[0]
                n = 2 + 4 * sz
            else:                  # fill-array-data payload
                width = struct.unpack_from('<H', data, base + (off + 1) * 2)[0]
                cnt = struct.unpack_from('<I', data, base + (off + 2) * 2)[0]
                n = 4 + (cnt * width + 1) // 2
            if n > size - off:      # desync guard: clamp to remaining insns
                n = size - off
            yield (off, 'payload-%02x' % ident, n)
            off += n
            continue
        n = OP_SIZE.get(op, 1)
        yield (off, op, n)
        off += n


def method_ref_at(dex, code, off):
    """If the instruction at unit offset `off` is an invoke, return (sig, arg_regs)."""
    data = dex.data
    base = code['insns_off']
    u0 = struct.unpack_from('<H', data, base + off * 2)[0]
    op = u0 & 0xFF
    aa = u0 >> 8
    if op in INVOKE_OPS:
        if op in (0xfa, 0xfb):
            midx = struct.unpack_from('<H', data, base + (off + 1) * 2)[0]
            if op == 0xfa:
                u2 = struct.unpack_from('<H', data, base + (off + 2) * 2)[0]
                regs = [(u2 >> (4 * i)) & 0xF for i in range(aa)]
            else:
                first = struct.unpack_from('<H', data, base + (off + 2) * 2)[0]
                regs = list(range(first, first + aa))
            return dex.method(midx), regs
        if 0x74 <= op <= 0x78 or op == 0xfd:
            midx = struct.unpack_from('<H', data, base + (off + 1) * 2)[0]
            first = struct.unpack_from('<H', data, base + (off + 2) * 2)[0]
            return dex.method(midx), list(range(first, first + aa))
        midx = struct.unpack_from('<H', data, base + (off + 1) * 2)[0]
        u2 = struct.unpack_from('<H', data, base + (off + 2) * 2)[0]
        regs = [(u2 >> (4 * i)) & 0xF for i in range(aa)]
        return dex.method(midx), regs
    return None, None


def string_ref_at(dex, code, off, op):
    data = dex.data
    base = code['insns_off']
    if op == 0x1a:
        idx = struct.unpack_from('<H', data, base + (off + 1) * 2)[0]
        return dex.string(idx)
    if op == 0x1b:
        idx = struct.unpack_from('<I', data, base + (off + 1) * 2)[0]
        return dex.string(idx)
    return None


# ------------------------------------------------------------- AXML parsing

AXML_STRING_POOL = 0x0001
AXML_RESOURCE_MAP = 0x0180
AXML_START_NS = 0x0100
AXML_END_NS = 0x0101
AXML_START_ELEM = 0x0102
AXML_END_ELEM = 0x0103
AXML_CDATA = 0x0104

# common android attribute resource ids (android.R.attr)
ANDROID_ATTRS = {
    0x01010000: 'theme', 0x01010001: 'label', 0x01010002: 'icon',
    0x01010003: 'name', 0x01010006: 'permission', 0x0101000c: 'enabled',
    0x0101000f: 'debuggable', 0x01010010: 'exported', 0x01010011: 'process',
    0x01010012: 'multiprocess', 0x01010018: 'readPermission',
    0x01010019: 'writePermission', 0x01010020: 'permissionGroup',
    0x0101021b: 'versionCode', 0x01010270: 'targetSdkVersion',
    0x0101020c: 'minSdkVersion', 0x01010272: 'versionName',
    0x01010280: 'allowBackup', 0x0101028e: 'sharedUserId',
    0x010109aa: 'networkSecurityConfig', 0x01010603: 'extractNativeLibs',
    0x01010527: 'immersive', 0x0101001e: 'screenOrientation',
}


def parse_string_pool(data, off):
    (typ, hdr_size, size) = struct.unpack_from('<HHI', data, off)
    (str_count, style_count, flags, strings_start, styles_start) = struct.unpack_from('<IIIII', data, off + 8)
    utf8 = bool(flags & 0x100)
    offsets = struct.unpack_from('<%dI' % str_count, data, off + 28)
    pool = []
    for o in offsets:
        p = off + strings_start + o
        if utf8:
            _, p = uleb128(data, p)
            blen, p = uleb128(data, p)
            pool.append(data[p:p + blen].decode('utf-8', 'replace'))
        else:
            n = struct.unpack_from('<H', data, p)[0]
            p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | struct.unpack_from('<H', data, p)[0]
                p += 2
            pool.append(data[p:p + n * 2].decode('utf-16-le', 'replace'))
    return pool


def parse_axml(data):
    """Parse binary XML (AndroidManifest.xml / res XML) into element dicts."""
    if data[:4] != b'\x03\x00\x08\x00':
        raise ValueError('not binary AXML')
    pool = []
    resmap = []
    off = 8
    size = len(data)
    chunks = []
    while off + 8 <= size:
        typ, hdr_size, chunk_size = struct.unpack_from('<HHI', data, off)
        if chunk_size <= 0 or off + chunk_size > size:
            break
        if typ == AXML_STRING_POOL:
            pool = parse_string_pool(data, off)
        elif typ == AXML_RESOURCE_MAP:
            cnt = (chunk_size - hdr_size) // 4
            resmap = struct.unpack_from('<%dI' % cnt, data, off + hdr_size)
        elif typ == AXML_START_ELEM:
            chunks.append((off, hdr_size, chunk_size))
        off += chunk_size
    elems = []
    for (off, hdr_size, chunk_size) in chunks:
        ns, name, attr_start, attr_size, attr_count, id_idx, class_idx, style_idx = struct.unpack_from(
            '<IIHHHHHH', data, off + 16)
        tag = pool[name] if name < len(pool) else '?'
        attrs = []
        for i in range(attr_count):
            a = off + 16 + attr_start + i * attr_size
            a_ns, a_name, raw = struct.unpack_from('<III', data, a)
            v_size, v_res0, v_type, v_data = struct.unpack_from('<HBBI', data, a + 12)
            if a_name < len(resmap) and resmap[a_name] in ANDROID_ATTRS:
                aname = 'android:' + ANDROID_ATTRS[resmap[a_name]]
            elif a_name < len(pool):
                aname = pool[a_name]
            else:
                aname = '0x%08x' % a_name
            if v_type == 0x03:
                val = pool[v_data] if v_data < len(pool) else str(v_data)
            elif v_type == 0x12:
                val = bool(v_data)
            elif v_type == 0x10:
                val = v_data if v_data < 0x80000000 else v_data - 0x100000000
            elif v_type == 0x01:
                val = '@0x%08x' % v_data
            else:
                val = '0x%08x(t%d)' % (v_data, v_type)
            rawval = pool[raw] if (raw != 0xFFFFFFFF and raw < len(pool)) else None
            attrs.append({'name': aname, 'value': val, 'raw': rawval, 'type': v_type})
        elems.append({'tag': tag, 'attrs': attrs})
    return {'pool': pool, 'elements': elems}


def apk_overview(apk_path):
    """Basic APK facts: entries, dex files, native libs, certs, res strings."""
    z = zipfile.ZipFile(apk_path)
    names = z.namelist()
    info = {'entry_count': len(names), 'entries': names}
    info['dex_files'] = [n for n in names if n.endswith('.dex')]
    info['native_libs'] = [n for n in names if n.startswith('lib/') and n.endswith('.so')]
    info['assets'] = [n for n in names if n.startswith('assets/')][:50]
    info['certs'] = [n for n in names if n.startswith('META-INF/') and
                     (n.endswith('.RSA') or n.endswith('.DSA') or n.endswith('.EC'))]
    labels = {}
    if 'AndroidManifest.xml' in names:
        info['manifest'] = parse_axml(z.read('AndroidManifest.xml'))
    for n in names:
        if n.startswith('res/values') and n.endswith('.xml'):
            try:
                d = parse_axml(z.read(n))
                for e in d['elements']:
                    if e['tag'] == 'string':
                        nm = next((a for a in e['attrs'] if a['name'] == 'name'), None)
                        if nm:
                            labels[nm['value']] = next(
                                (a['raw'] or a['value'] for a in e['attrs'] if a['name'] != 'name'), None)
            except Exception:
                pass
    info['res_strings'] = labels
    return info, z
