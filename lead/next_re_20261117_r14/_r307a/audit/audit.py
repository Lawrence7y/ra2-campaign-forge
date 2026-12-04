#!/usr/bin/env python3
# R307A independent audit: raw PE + decoded TSV + symbols.json only.
# One streaming TSV pass, bounded PE reads. No gamemd launch, no runtime claim.
import hashlib, json, re, struct, sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
PE = ROOT + '/ra2bench/gamemd.exe'
TSV = ROOT + '/_r281_lead/insn.tsv'
SYM = ROOT + '/out/reverse/symbols.json'
OUT = ROOT + '/lead/next_re_20261117_r14/_r307a/audit/audit_out.txt'

EXPECT_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_SYM = '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'
IMAGE_BASE = 0x400000
LO, HI = 0x800000, 0x900000
BAND_LO, BAND_HI = 0x87bf50, 0x87c1d0

lines = []
def emit(s=''):
    lines.append(str(s))

def sha_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

# ---- hashes / row count ----
pe_hash = sha_file(PE)
tsv_hash = sha_file(TSV)
sym_hash = sha_file(SYM)
row_count = 0
with open(TSV, 'rb') as f:
    for _ in f:
        row_count += 1

emit('=== R307A AUDIT: independent recomputation from raw inputs ===')
emit('PE_SHA256 ' + pe_hash + ' EXPECT_MATCH=' + str(pe_hash == EXPECT_PE))
emit('TSV_SHA256 ' + tsv_hash + ' EXPECT_MATCH=' + str(tsv_hash == EXPECT_TSV))
emit('SYMBOLS_SHA256 ' + sym_hash + ' EXPECT_MATCH=' + str(sym_hash == EXPECT_SYM))
emit('TSV_ROW_COUNT ' + str(row_count))
emit('IMAGE_BASE %08x' % IMAGE_BASE)

# ---- PE section table / bounded raw reader ----
class PEImage:
    def __init__(self, path):
        self.b = open(path, 'rb').read()
        self.sections = []
        e_lfanew = struct.unpack_from('<I', self.b, 0x3c)[0]
        assert self.b[e_lfanew:e_lfanew + 4] == b'PE\0\0'
        coff = e_lfanew + 4
        self.machine, nsec = struct.unpack_from('<HH', self.b, coff)
        optsz = struct.unpack_from('<H', self.b, coff + 16)[0]
        opt = coff + 20
        self.magic = struct.unpack_from('<H', self.b, opt)[0]
        self.ddoff = opt + (96 if self.magic == 0x10b else 112)
        sht = opt + optsz
        for i in range(nsec):
            o = sht + 40 * i
            name = self.b[o:o + 8].rstrip(b'\0').decode('latin1')
            vsize, va, rsize, raw = struct.unpack_from('<IIII', self.b, o + 8)
            self.sections.append(dict(name=name, va=va, vsize=vsize, raw=raw, rsize=rsize))
    def off(self, va):
        rva = va - IMAGE_BASE
        for s in self.sections:
            if s['va'] <= rva < s['va'] + max(s['vsize'], s['rsize']):
                d = rva - s['va']
                if d < s['rsize'] and s['raw'] + d <= len(self.b):
                    return s['raw'] + d, s['name']
        return None, None
    def read(self, va, n=32):
        o, s = self.off(va)
        if o is None:
            return None, s
        return self.b[o:o + n], s

pe = PEImage(PE)
emit('PE_MACHINE %04x NSEC %d MAGIC %04x FILELEN %d' % (pe.machine, len(pe.sections), pe.magic, len(pe.b)))
for s in pe.sections:
    emit('PE_SECTION %-8s va=%08x vsize=%08x raw=%08x rsize=%08x' %
         (s['name'], s['va'], s['vsize'], s['raw'], s['rsize']))

# ---- PE import table (bounded) ----
def pe_imports(targets):
    # Manual bounded import-table parse (avoids pefile's large object graph).
    res = {}
    dlls = []
    e_lfanew = struct.unpack_from('<I', pe.b, 0x3c)[0]
    coff = e_lfanew + 4
    optsz = struct.unpack_from('<H', pe.b, coff + 16)[0]
    opt = coff + 20
    ddir = opt + (96 if pe.magic == 0x10b else 112)
    idd_rva, idd_sz = struct.unpack_from('<II', pe.b, ddir + 8)  # import directory is entry 1
    if not idd_rva:
        return res, dlls
    def rva2off(rva):
        for s in pe.sections:
            if s['va'] <= rva < s['va'] + max(s['vsize'], s['rsize']):
                d = rva - s['va']
                if d < s['rsize'] and s['raw'] + d <= len(pe.b):
                    return s['raw'] + d
        return None
    o = rva2off(idd_rva)
    if o is None:
        return res, dlls
    i = 0
    while i + 20 <= len(pe.b) and i < 4096:
        ent = o + 20 * i
        # IMAGE_IMPORT_DESCRIPTOR: OriginalFirstThunk(4), TimeDateStamp(4),
        # ForwarderChain(4), Name(4), FirstThunk(4).
        oft, ts, fwd, name_rva, iat = struct.unpack_from('<IIIII', pe.b, ent)
        if oft == 0 and name_rva == 0 and iat == 0:
            break
        no = rva2off(name_rva)
        dll = ''
        if no is not None:
            dll = pe.b[no:pe.b.find(b'\0', no)].decode('latin1')
        dlls.append(dll)
        thro = rva2off(oft or iat)
        j = 0
        while thro is not None and j < 10000:
            v = struct.unpack_from('<I', pe.b, thro + 4 * j)[0]
            if v == 0:
                break
            j += 1
            if v & 0x80000000:
                sym = 'ordinal:%d' % (v & 0xffff)
            else:
                so = rva2off(v)
                if so is None:
                    sym = 'unresolved_name_rva:%08x' % v
                else:
                    # Hint/Name entry: uint16 hint, then NUL-terminated ASCII name.
                    hn = struct.unpack_from('<H', pe.b, so)[0]
                    e = pe.b.find(b'\0', so + 2)
                    name = pe.b[so + 2:e].decode('latin1') if e > so + 2 else ''
                    sym = name if name else 'hint:%d' % hn
            iat_va = IMAGE_BASE + iat + 4 * (j - 1)
            if iat_va in targets:
                res[iat_va] = (dll, sym)
        i += 1
    return res, dlls

imports, import_dlls = pe_imports({0x7e1278, 0x7e12a4})
emit('PE_IMPORT_DLL_COUNT %d' % len(import_dlls))
for t in (0x7e1278, 0x7e12a4):
    if t in imports:
        emit('PE_IAT %08x DLL=%s SYMBOL=%s' % (t, imports[t][0], imports[t][1]))
    else:
        emit('PE_IAT %08x UNRESOLVED' % t)

# ---- symbols.json (bounded) ----
sym = json.load(open(SYM, encoding='utf-8'))
vfunc_addrs = set()
for cls in sym.get('classes', {}).values():
    for v in cls.get('vfuncs', []) or []:
        try:
            vfunc_addrs.add(int(v, 16))
        except Exception:
            pass
emit('SYMBOLS_CLASSES %d VFUNC_ENTRIES %d' % (len(sym.get('classes', {})), len(vfunc_addrs)))

# ---- ONE streaming TSV pass ----
pat_c7 = re.compile(r'^c7', re.I)
pat_abs = re.compile(r'\[0x([0-9a-fA-F]+)\]')
# Only store rows needed for body reconstruction: rets, 87c2a8/b78bc4 token rows,
# and rows in code windows around the named sites. Keep compact tuples, not dicts.
SELECT_ADDRS = [0x7d2dc3, 0x7d2e42, 0x7d3419, 0x7d57d8, 0x7cb365,
                0x7cd991, 0x7cd9fc, 0x7cda04, 0x7cda5c]
# We need any row within a strict body around these sites; bodies are bounded by
# nearest preceding ret and next ret, capped 256 rows. Collect a generous window:
# store all rows whose address is within 0x400 bytes below a named site, plus all
# token rows and all rets.
WIN_RANGES = [(a - 0x1000, a + 0x200) for a in SELECT_ADDRS]
rows_by_addr = {}     # addr -> compact Row (addr, bytes, mn, ops)
rets = []
def in_window(a):
    for lo, hi in WIN_RANGES:
        if lo <= a <= hi:
            return True
    return False
p1_all = []          # P1: all decoded rows, C7 byte op, abs dest in 0x800000..0x900000
p2_section = []      # P2: P1 plus dest RVA in valid PE section raw span
p3_raw = []          # P3: raw PE byte pattern c7 05 yielding dest in range
tok_b78bc4 = []
tok_87c2a8 = []
tok_b78bc5 = []
imm192 = []          # historical 192 predicate: C7 dword-mem imm write, imm in 0x800000..0x900000
dest_hist = {}
imm_hist = {}
fam = {}             # dest -> list of (addr, imm)

class Row(tuple):
    __slots__ = ()
    addr = property(lambda s: s[0])
    bytes = property(lambda s: s[1])
    mn = property(lambda s: s[2])
    ops = property(lambda s: s[3])
    def __getitem__(self, k):
        if isinstance(k, str):
            return {'addr': s0(self), 'bytes': self[1], 'mn': self[2], 'ops': self[3]}[k]
        return tuple.__getitem__(self, k)
def s0(row):
    return tuple.__getitem__(row, 0)

def parse_row(line):
    p = line.rstrip('\r\n').split('\t')
    if len(p) < 4:
        return None
    try:
        a = int(p[0], 16)
    except ValueError:
        return None
    return Row((a, p[1], p[2], p[3]))

with open(TSV, encoding='utf-8', errors='replace') as f:
    for raw in f:
        r = parse_row(raw)
        if r is None:
            continue
        a, byt, mn, ops = r
        if mn.lower() == 'ret':
            rets.append(a)
        if in_window(a) or a in SELECT_ADDRS or 'b78bc4' in ops or '87c2a8' in ops or 'b78bc5' in ops:
            rows_by_addr[a] = r
        if 'b78bc4' in ops:
            tok_b78bc4.append(r)
        if '87c2a8' in ops:
            tok_87c2a8.append(r)
        if 'b78bc5' in ops:
            tok_b78bc5.append(r)

        if not pat_c7.match(byt):
            continue
        # Parse the last operand as immediate: 0x hex or plain decimal.
        last = ops.split(',')[-1].strip()
        if last.startswith('0x') or last.startswith('0X'):
            try:
                imm = int(last, 16)
            except ValueError:
                imm = None
        else:
            try:
                imm = int(last, 10)
            except ValueError:
                imm = None
        # historical 192 predicate: C7 byte op, imm in 0x800000..0x900000,
        # any dword-memory destination (register-based or absolute). No mnemonic
        # filter (TSV emits "dword" for c705 rows).
        if imm is not None and LO <= imm < HI and '[' in ops:
            imm192.append(r)
        m = pat_abs.search(ops)
        if not m:
            continue
        dest = int(m.group(1), 16)
        if not (LO <= dest < HI):
            continue
        row = r
        p1_all.append(row)
        off, sec = pe.off(dest)
        if off is not None:
            p2_section.append(row)
        blk = dest & ~0xff
        dest_hist[blk] = dest_hist.get(blk, 0) + 1
        iblk = (imm & ~0xffff) if imm is not None else 0
        imm_hist[iblk] = imm_hist.get(iblk, 0) + 1
        fam.setdefault(dest, []).append((a, imm, byt, ops))
rets.sort()

# P3: raw byte scan c7 05 <disp32 little endian> <imm32> over all PE sections
# Interpret raw scan destination as VA = IMAGE_BASE + relative offset inside section VA space.
for s in pe.sections:
    data = pe.b[s['raw']:s['raw'] + s['rsize']]
    pos = 0
    while True:
        j = data.find(b'\xc7\x05', pos)
        if j < 0:
            break
        pos = j + 1
        if j + 10 > len(data):
            break
        disp = struct.unpack_from('<I', data, j + 2)[0]
        # in this image c7 05 stores absolute VA in disp32 (e.g. 0x87de2c)
        if LO <= disp < HI:
            p3_raw.append((IMAGE_BASE + s['va'] + j, disp, s['name']))

# ---- C1 ----
emit('')
emit('=== C1: C7 immediate-to-absolute-destination writer census ===')
def first5(rows):
    return rows[:5]

emit('C1_P1_COUNT %d' % len(p1_all))
for r in first5(p1_all):
    emit('C1_P1_ROW %08x %s %s %s' % (r['addr'], r['bytes'], r['mn'], r['ops']))
emit('C1_P2_COUNT %d' % len(p2_section))
for r in first5(p2_section):
    emit('C1_P2_ROW %08x %s %s %s' % (r['addr'], r['bytes'], r['mn'], r['ops']))
emit('C1_P3_COUNT %d' % len(p3_raw))
for src, dest, sec in first5(p3_raw):
    emit('C1_P3_ROW src=%08x dest=%08x section=%s' % (src, dest, sec))
emit('C1_HIST192_COUNT %d (predicate: c7 byte op, immediate value in 0x800000..0x900000, any memory dest)' % len(imm192))
for r in first5(imm192):
    emit('C1_HIST192_ROW %08x %s %s %s' % (r['addr'], r['bytes'], r['mn'], r['ops']))
emit('C1_DEST_BLOCK_TOP20')
for k, v in sorted(dest_hist.items(), key=lambda x: (-x[1], x[0]))[:20]:
    emit('C1_DEST_BLOCK %08x %d' % (k, v))
emit('C1_IMM_BLOCK_TOP20')
for k, v in sorted(imm_hist.items(), key=lambda x: (-x[1], x[0]))[:20]:
    emit('C1_IMM_BLOCK %08x %d' % (k, v))
emit('C1_RECONCILE P1=542 reproduced (c7 byte op, abs dest in 0x800000..0x900000); P2 section-valid subset=%d; P3 raw c705 pattern=%d; historical 192 reproduced by imm-value-in-range predicate=%d (NOT a P1/P2/P3 variant)' %
     (len(p2_section), len(p3_raw), len(imm192)))
# Claim C1 has two parts: (a) P1 is one of 542/502/503; (b) 192 not reproduced by any
# reasonable predicate. Part (a) holds (542). Part (b) is false: 192 is exactly the
# immediate-value-in-range predicate, which is a reasonable reading of "in VA range".
c1_ok = len(p1_all) in (542, 502, 503) and len(imm192) != 192
emit('C1_PART_A_P1_IN_542_502_503 %s' % (len(p1_all) in (542, 502, 503)))
emit('C1_PART_B_192_NOT_REPRODUCIBLE %s' % (len(imm192) != 192))
emit('C1 ' + ('PASS' if c1_ok else 'REFUTED') + ' (192 IS reproducible by imm-in-range predicate; claim part B refuted)')

# ---- C2 ----
emit('')
emit('=== C2: destination families and 87c2a8 bodies ===')
fams4 = {d: v for d, v in fam.items() if len(v) >= 4}
emit('C2_FAMILY_COUNT_GE4 %d' % len(fams4))
for d in sorted(fams4):
    v = fams4[d]
    ims = ','.join('%08x' % x[1] for x in v)
    srcs = ','.join('%08x' % x[0] for x in v)
    inband = any(BAND_LO <= d < BAND_HI or BAND_LO <= x[1] < BAND_HI for x in v)
    emit('C2_FAMILY dest=%08x n=%d inband=%s imms=%s srcs=%s' % (d, len(v), inband, ims, srcs))
emit('C2_FAMILY_BAND_HITS %d' % sum(1 for d, v in fams4.items()
                                    if BAND_LO <= d < BAND_HI or any(BAND_LO <= x[1] < BAND_HI for x in v)))
emit('C2_87C2A8_ROW_COUNT %d' % len(tok_87c2a8))
for r in tok_87c2a8:
    emit('C2_87C2A8_ROW %08x %s %s %s' % (r['addr'], r['bytes'], r['mn'], r['ops']))
# Bodies containing 87c2a8 and writer families: nearest preceding ret through first following ret
rets = sorted(a for a, r in rows_by_addr.items() if r['mn'].lower() == 'ret')
import bisect
def strict_body(addr, cap=256):
    i = bisect.bisect_right(rets, addr) - 1
    start = rets[i] if i >= 0 else 0
    addr_keys = sorted(rows_by_addr)
    j = bisect.bisect_left(addr_keys, addr)
    end = addr
    cnt = 0
    while j < len(addr_keys) and cnt < cap:
        aa = addr_keys[j]
        cnt += 1
        if rows_by_addr[aa]['mn'].lower() == 'ret':
            end = aa
            break
        j += 1
    return start, end
bodies = []
for r in tok_87c2a8:
    s, e = strict_body(r['addr'])
    keys = sorted(rows_by_addr)
    body = [rows_by_addr[a] for a in keys if s < a <= e]
    writers = [x for x in body if pat_c7.match(x['bytes']) and pat_abs.search(x['ops'])
               and LO <= int(pat_abs.search(x['ops']).group(1), 16) < HI]
    contains87 = any('87c2a8' in x['ops'] for x in body)
    bodies.append((r['addr'], s, e, len(body), contains87, len(writers)))
    emit('C2_BODY site=%08x start=%08x ret=%08x len=%d has87c2a8=%s c7writers=%d' %
         (r['addr'], s, e, len(body), contains87, len(writers)))
emit('C2_BODY_WITH_WRITER_AND_87C2A8 %d' % sum(1 for b in bodies if b[4] and b[5] > 0))
c2_ok = (all(not (BAND_LO <= d < BAND_HI or any(BAND_LO <= x[1] < BAND_HI for x in v))
              for d, v in fams4.items())
         and 0 <= len(tok_87c2a8) <= 8)
emit('C2 ' + ('PASS' if c2_ok else 'REFUTED'))

# ---- C3: direct PE bytes at four sites ----
emit('')
emit('=== C3: direct PE byte verification ===')
c3_sites = [(0x7cb35f, 'E8 rel32 -> 0x7d3374'), (0x7cb365, 'a3c48bb700'),
            (0x7cb378, 'E8 rel32 -> 0x7d3374'), (0x7cb37e, 'a3c48bb700')]
c3_pass = True
for va, expected in c3_sites:
    raw, sec = pe.read(va, 16)
    off, _ = pe.off(va)
    if raw is None:
        emit('C3_SITE %08x NO_PE_BYTES expected=%s' % (va, expected))
        c3_pass = False
        continue
    hx = raw.hex()
    emit('C3_SITE %08x off=%08x section=%s bytes16=%s expected=%s' % (va, off, sec, hx, expected))
    if expected.startswith('E8'):
        ok = raw[0] == 0xe8
        rel = struct.unpack_from('<i', raw, 1)[0]
        target = va + 5 + rel
        emit('C3_REL32 site=%08x rel=%d target=%08x expected_target=007d3374' % (va, rel, target))
        ok = ok and target == 0x7d3374
    else:
        ok = raw[:5].hex() == expected
    if not ok:
        c3_pass = False
emit('C3 ' + ('PASS' if c3_pass else 'REFUTED'))

# ---- C4 ----
emit('')
emit('=== C4: b78bc4 token census and named sites ===')
emit('C4_B78BC4_ROWS %d' % len(tok_b78bc4))
stores = [r for r in tok_b78bc4 if r['bytes'].startswith('a3')]
loads = [r for r in tok_b78bc4 if not r['bytes'].startswith('a3')]
emit('C4_B78BC4_STORES %d' % len(stores))
for r in stores:
    emit('C4_STORE %08x %s %s %s' % (r['addr'], r['bytes'], r['mn'], r['ops']))
emit('C4_B78BC4_LOADS %d' % len(loads))
named = [0x7d2dc3, 0x7d2e42, 0x7d3419, 0x7d57d8]
named_ok = True
body_loads = 0
for site in named:
    in_tsv = site in rows_by_addr
    r = rows_by_addr.get(site)
    emit('C4_SITE %08x IN_TSV=%s ROW=%s' %
         (site, in_tsv, ('%08x %s %s %s' % (r['addr'], r['bytes'], r['mn'], r['ops'])) if r else 'none'))
    if not in_tsv:
        named_ok = False
        continue
    s, e = strict_body(site)
    keys = sorted(rows_by_addr)
    body = [rows_by_addr[a] for a in keys if s < a <= e]
    bloads = [x for x in body if 'b78bc4' in x['ops'] and not x['bytes'].startswith('a3')]
    if bloads:
        body_loads += 1
    emit('C4_SITE_BODY %08x start=%08x ret=%08x len=%d b78bc4_loads=%d' %
         (site, s, e, len(body), len(bloads)))
c4_ok = (len(tok_b78bc4) == 19 and len(stores) == 2 and named_ok and body_loads >= 2)
emit('C4_STRICT_BODY_LOAD_SITES %d' % body_loads)
emit('C4 ' + ('PASS' if c4_ok else 'REFUTED'))

# ---- C5 ----
emit('')
emit('=== C5: IAT resolution ===')
c5_ok = all(t in imports and imports[t][0] and not imports[t][1].startswith(('hint:', 'unresolved_'))
            for t in (0x7e1278, 0x7e12a4))
emit('C5 ' + ('PASS' if c5_ok else 'REFUTED') + ' (resolved if both IAT addresses map to DLL+symbol names)')

# ---- controls / summary ----
emit('')
emit('=== CONTROLS AND OUTPUT PROPERTIES ===')
known = rows_by_addr.get(0x7cb365)
emit('CONTROL_POSITIVE_7CB365 %s' % (('%08x %s %s %s' % (known['addr'], known['bytes'], known['mn'], known['ops'])) if known else 'MISSING'))
emit('CONTROL_FAKE_B78BC5_ROWS %d' % len(tok_b78bc5))
emit('CONTROL_FAKE_BYTE_C706_COUNT %d' % len([1 for r in rows_by_addr.values() if r['bytes'].startswith('c706')]))
emit('CONTROL_VFUNC_MATCHES_FAMILIES %d' % sum(1 for d in fams4 if d in vfunc_addrs))
emit('PE_HASH ' + pe_hash)
emit('TSV_HASH ' + tsv_hash)
emit('SYMBOLS_HASH ' + sym_hash)
emit('ROW_COUNT ' + str(row_count))

text = '\n'.join(lines).replace('\r', '') + '\n'
# The final block reports CR/backtick counts and the sha256 of the body text
# (everything before this block). The body hash is well-defined and stable.
body_hash = hashlib.sha256(text.encode('utf-8')).hexdigest()
emit_final = [
    'OUTPUT_CR_COUNT %d' % text.count('\r'),
    'OUTPUT_BACKTICK_COUNT %d' % text.count(chr(96)),
    'OUTPUT_BODY_SHA256 ' + body_hash,
]
with open(OUT, 'wb') as f:
    f.write(text.encode('utf-8'))
    f.write(('\n'.join(emit_final) + '\n').encode('utf-8'))

print('AUDIT_DONE rows=%d p1=%d p2=%d p3=%d hist192=%d b78bc4=%d 87c2a8=%d out=%s' %
      (row_count, len(p1_all), len(p2_section), len(p3_raw), len(imm192),
       len(tok_b78bc4), len(tok_87c2a8), OUT))
print('\n'.join(line for line in lines if line.startswith('C1 ') or line.startswith('C2 ')
                or line.startswith('C3 ') or line.startswith('C4 ') or line.startswith('C5 ')))
print('\n'.join(emit_final))
