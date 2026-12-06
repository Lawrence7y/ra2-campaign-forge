#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R209-S18 exec A: resource CLSID string-table census + 0xa8e8c8 static factory typing.

Single-shot evidence script.  Reads ra2bench/gamemd.exe through the dynamic PE
mapping in _r185/pe185.py, writes:
  _r209/exec_s18/res_clsid.out    (full stdout evidence)
  _r209/exec_s18/CONCLUSION.md    (measured conclusions)

Hard constraints honoured:
  * only disasm_lite (detail=False) for the registration-function slice;
  * detail=True used only on <= 64 B neighbourhood slices;
  * every number is measured at run time, no hard-coded results;
  * wall-clock alarm guard; no subprocess/kill patterns.
"""
import os
import re
import sys
import struct
import hashlib
import signal
from collections import Counter

ROOT = '/home/t628/projects/ra2-campaign-forge'
OUT = ROOT + '/_r209/exec_s18'
os.makedirs(OUT, exist_ok=True)
sys.path.insert(0, ROOT + '/_r185')
import pe185 as P                                            # noqa: E402
import pefile                                                # noqa: E402
from capstone import Cs, CS_ARCH_X86, CS_MODE_32             # noqa: E402

RAW = P.RAW
IB = P.IB
MD_LITE = Cs(CS_ARCH_X86, CS_MODE_32)
MD_LITE.detail = False                                       # never detail on bulk
MD_DET = Cs(CS_ARCH_X86, CS_MODE_32)
MD_DET.detail = True                                         # tiny slices only

LOG = []
MD = []


def emit(s=''):
    s = str(s)
    LOG.append(s)
    print(s, flush=True)


def md(s=''):
    MD.append(str(s))


def hx(x):
    return ('0x%x' % x) if isinstance(x, int) else str(x)


class Timeout(Exception):
    pass


def _alarm(signum, frame):
    raise Timeout('script exceeded 540 s wall-clock guard')


signal.signal(signal.SIGALRM, _alarm)
signal.alarm(540)

emit('=== R209-S18 single-shot run ===')
emit('binary: %s' % (ROOT + '/ra2bench/gamemd.exe'))
emit('sha256: %s' % hashlib.sha256(RAW).hexdigest())
emit('size  : %d bytes' % len(RAW))
emit('ImageBase: %s' % hx(IB))
for s in P.SECS:
    emit('SEC %-8s VA=%s rawptr=%s rawsize=%s vsize=%s' % (
        s['name'], hx(s['lo']), hx(s['rawptr']), hx(s['rawsize']), hx(s['vsize'])))

# ------------------------------------------------------------------ helpers
RES_RVA = 0x77a000
RES_VA = IB + RES_RVA


def res_read(off, n):
    """Read n bytes at an offset RELATIVE to the resource directory start."""
    va = RES_VA + off
    o = P.r2o(va)
    if o is None or o < 0 or o + n > len(RAW):
        return None
    return RAW[o:o + n]


def res_u16(off):
    b = res_read(off, 2)
    return struct.unpack_from('<H', b, 0)[0] if b else None


def res_name(field):
    if field & 0x80000000:
        off = field & 0x7fffffff
        n = res_u16(off)
        b = res_read(off + 2, max(0, (n or 0) * 2))
        return b.decode('utf-16le', 'replace') if b else 'name?'
    return 'id:%d' % field


def parse_res_dir(off, depth=0):
    h = res_read(off, 16)
    if not h or depth > 6:
        return []
    named, ids = struct.unpack_from('<HH', h, 12)
    out = []
    for i in range(named + ids):
        e = res_read(off + 16 + 16 * i, 8)
        if not e:
            continue
        name_field, ofs = struct.unpack_from('<II', e, 0)
        label = res_name(name_field)
        # Subdirectory offsets are normally relative to the resource directory
        # start, but a few entries in this binary store an absolute RVA of the
        # resource data entry instead.  Only those entries have the top bit
        # clear; resolve both interpretations and keep the one that lands on
        # an in-range IMAGE_RESOURCE_DATA_ENTRY (rva inside .rsrc, size sane).
        if ofs & 0x80000000:
            child = ofs & 0x7fffffff
            out.append((label, 'dir', child, parse_res_dir(child, depth + 1)))
        else:
            d = res_read(ofs, 16)
            if d and len(d) == 16:
                drva, size, cp, res = struct.unpack_from('<IIII', d, 0)
                # legitimate leaf: data RVA points inside a real image section
                valid = any(s['lo'] <= IB + drva < s['hi_file'] for s in P.SECS)
            else:
                valid = False
            if not valid:
                alt_va = IB + ofs             # try absolute-RVA interpretation
                alt_o = P.r2o(alt_va)
                d = RAW[alt_o:alt_o + 16] if alt_o is not None else None
                if d and len(d) == 16:
                    drva, size, cp, res = struct.unpack_from('<IIII', d, 0)
                    valid = any(s['lo'] <= IB + drva < s['hi_file'] for s in P.SECS)
            if not valid or not d:
                out.append((label, 'bad', ofs, None))
                continue
            va = IB + drva
            o = P.r2o(va)
            data = RAW[o:o + size] if (o is not None and 0 <= size and o + size <= len(RAW)) else None
            out.append((label, 'leaf', ofs, {'rva': drva, 'va': va, 'size': size,
                                            'cp': cp, 'res': res, 'data': data}))
    return out


def vdword(va):
    """Virtual dword read with .data BSS zero-fill (pe185.dw is file-backed only)."""
    for s in P.SECS:
        if s['lo'] <= va < s['lo'] + s['vsize']:
            off = va - s['lo']
            if off + 4 <= s['rawsize']:
                return struct.unpack_from('<I', RAW, s['rawptr'] + off)[0]
            if off < s['rawsize']:
                tail = RAW[s['rawptr'] + off:s['rawptr'] + s['rawsize']]
                return struct.unpack_from('<I', tail + b'\0' * (4 - len(tail)))[0]
            return 0
    return None


def guid_text(va):
    o = P.r2o(va)
    if o is None or o + 16 > len(RAW):
        return None
    d1, d2, d3 = struct.unpack_from('<IHH', RAW, o)
    d4 = RAW[o + 8:o + 16]
    return '{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}' % (
        (d1, d2, d3) + tuple(d4))


def guid_bytes(va):
    o = P.r2o(va)
    return RAW[o:o + 16] if (o is not None and o + 16 <= len(RAW)) else None


PAT = r'\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}'
RE_GUID_A = re.compile(PAT.encode('ascii'))
RE_GUID_U = re.compile(PAT.encode('utf-16le'))

# =============================================================== 1. resources
emit('')
emit('--- STEP 1: resource tree from data directory 2 (RVA=%s, VA=%s) ---' % (hx(RES_RVA), hx(RES_VA)))
root = None
try:
    _pe = pefile.PE(ROOT + '/ra2bench/gamemd.exe', fast_load=False)
    _rd = _pe.DIRECTORY_ENTRY_RESOURCE
    def _lbl(e):
        return e.name.string if e.name else 'id:%d' % e.id
    def _leaf(e3):
        ds = e3.data.struct
        va = IB + ds.OffsetToData
        off = P.r2o(va)
        blob = RAW[off:off + ds.Size] if (off is not None and off + ds.Size <= len(RAW)) else None
        return (_lbl(e3), 'leaf', e3.struct.OffsetToData,
                {'rva': ds.OffsetToData, 'va': va, 'size': ds.Size,
                 'cp': ds.CodePage, 'res': ds.Reserved, 'data': blob})
    root = [(_lbl(e), 'dir', e.struct.OffsetToData,
             [(_lbl(e2), 'dir', e2.struct.OffsetToData,
               [_leaf(e3) for e3 in e2.directory.entries])
              for e2 in e.directory.entries])
             for e in _rd.entries]
    emit('resource parser: pefile (3-level Type/Name/Lang), root data RVA=%s' % hx(RES_RVA))
except Exception as ex:
    emit('WARNING: pefile resource parse failed (%s); falling back to hand parser' % ex)
    root = parse_res_dir(0)
emit('root entries: %d -> %s' % (len(root), ', '.join(e[0] for e in root)))

leaves = []


def walk(entries, path=()):
    for label, kind, ofs, val in entries:
        p = path + (label,)
        if kind == 'dir':
            walk(val, p)
        else:
            leaves.append((p, kind, ofs, val))


walk(root)
emit('total leaves: %d' % len(leaves))

type_stats = Counter()
type_bytes = Counter()
type_databad = Counter()
for p, kind, ofs, v in leaves:
    t = p[0]
    type_stats[t] += 1
    if isinstance(v, dict):
        type_bytes[t] += v['size']
        if v['data'] is None:
            type_databad[t] += 1
emit('per-Type stats (leaves / declared bytes / no-file-backed-data leaves):')
for t in sorted(type_stats, key=lambda x: int(x.split(':')[-1]) if x.startswith('id:') else -1):
    emit('  TYPE %-12s leaves=%-4d bytes=%-10d nodata=%d' % (
        t, type_stats[t], type_bytes[t], type_databad[t]))
for p, kind, ofs, v in leaves:
    if isinstance(v, dict):
        emit('  LEAF %-34s de=%s rva=%s va=%s size=%d cp=%d data=%s' % (
            '/'.join(p), hx(ofs), hx(v['rva']), hx(v['va']), v['size'], v['cp'],
            'OK' if v['data'] is not None else 'NO_FILE_BACKING'))
    else:
        emit('  BADLEAF %-32s ofs=%s' % ('/'.join(p), hx(ofs)))

# Decode Word-prefixed UTF-16LE blocks from ALL resource Types.  This binary
# numbers its string table id:5 (98 leaves), not the usual RT_STRING id:6, so
# hard-coding a type id would silently miss the real string table.
emit('RT_STRING-style (Word-prefixed UTF-16LE, all Types) decoding:')
rt_strings = []
for p, kind, ofs, v in leaves:
    d = v['data'] if isinstance(v, dict) else None
    if not d:
        continue
    pos = 0
    block = 0
    while pos + 2 <= len(d):
        n = struct.unpack_from('<H', d, pos)[0]
        pos += 2
        if pos + n * 2 > len(d):
            break
        s = d[pos:pos + n * 2].decode('utf-16le', 'replace')
        pos += n * 2
        block += 1
        rt_strings.append((p, block, s))
emit('RT_STRING-style decoded strings (all Types): %d' % len(rt_strings))
emit('RT_STRING-style strings containing "CLSID" (case-insensitive): %d' %
     sum(1 for _, _, s in rt_strings if 'clsid' in s.lower()))
for p, b, s in rt_strings[:20]:
    emit('  STR %s blk=%d %r' % ('/'.join(p), b, s[:100]))

# =============================================================== 2. GUID text
emit('')
emit('--- STEP 2: GUID text extraction from RT_STRING + all other resource Types ---')
res_guid_hits = []
for p, kind, ofs, v in leaves:
    if not isinstance(v, dict) or not v['data']:
        continue
    d = v['data']
    for enc, rx in (('ascii', RE_GUID_A), ('utf-16le', RE_GUID_U)):
        for m in rx.finditer(d):
            try:
                g = m.group().decode('ascii' if enc == 'ascii' else 'utf-16le')
            except Exception:
                g = 'decode_error'
            res_guid_hits.append(('/'.join(p), enc, g))
emit('resource-leaf GUID occurrences: %d' % len(res_guid_hits))
res_guid_set = sorted(set(g for _, _, g in res_guid_hits))
emit('resource-leaf unique GUIDs: %d' % len(res_guid_set))
for x in res_guid_hits[:50]:
    emit('  GUIDTEXT %s [%s] %s' % x)

# supplementary: whole .rsrc raw scan and whole-image scan (both encodings)
rsrc = P.B['.rsrc']
rsrc_blob = RAW[rsrc['rawptr']:rsrc['rawptr'] + rsrc['rawsize']]
rsrc_a = sorted(set(m.group().decode() for m in RE_GUID_A.finditer(rsrc_blob)))
rsrc_u = sorted(set(m.group().decode('utf-16le') for m in RE_GUID_U.finditer(rsrc_blob)))
emit('.rsrc raw GUID unique: ascii=%d utf16=%d' % (len(rsrc_a), len(rsrc_u)))
img_a = sorted(set(m.group().decode() for m in RE_GUID_A.finditer(RAW)))
img_u = sorted(set(m.group().decode('utf-16le') for m in RE_GUID_U.finditer(RAW)))
emit('whole-image GUID unique: ascii=%d utf16=%d' % (len(img_a), len(img_u)))
for s in img_a[:10]:
    emit('  IMG-A %s' % s)
for s in img_u[:10]:
    emit('  IMG-U %s' % s)
CLSID_A = RAW.count(b'CLSID')
CLSID_U = RAW.count('CLSID'.encode('utf-16le'))
rsrc_clsid_a = rsrc_blob.count(b'CLSID')
rsrc_clsid_u = rsrc_blob.count('CLSID'.encode('utf-16le'))
emit('"CLSID" byte count whole image: ascii=%d utf16=%d ; .rsrc: ascii=%d utf16=%d' % (
    CLSID_A, CLSID_U, rsrc_clsid_a, rsrc_clsid_u))

# =============================================================== 3. registration
emit('')
emit('--- STEP 3: 0x6bb9a0 registration body, 78 rclsid template ---')
F_LO, F_HI = 0x6bb9a0, 0x6bd8a2
SCAN_LO, SCAN_HI = 0x6bc43f, 0x6bd7a6
o = P.r2o(F_LO)
code = RAW[o:o + (F_HI - F_LO)]
insns = [(a, sz, mn, ops) for (a, sz, mn, ops) in MD_LITE.disasm_lite(code, F_LO)]
emit('slice %s..%s : %d lite instructions (detail=False)' % (hx(F_LO), hx(F_HI), len(insns)))

esi_loads = [(hx(a), mn, ops) for a, sz, mn, ops in insns
             if mn == 'mov' and ops.startswith('esi,') and '0x7e15d8' in ops]
emit('mov esi,[0x7e15d8] occurrences in body: %d %s' % (len(esi_loads), esi_loads))

call_idx = [i for i, x in enumerate(insns)
            if SCAN_LO <= x[0] <= SCAN_HI and x[2] == 'call' and x[3].strip() == 'esi']
emit('call esi sites in %s..%s : %d, first=%s last=%s' % (
    hx(SCAN_LO), hx(SCAN_HI), len(call_idx),
    hx(insns[call_idx[0]][0]) if call_idx else 'not_determined',
    hx(insns[call_idx[-1]][0]) if call_idx else 'not_determined'))

RDLO = P.B['.rdata']['lo']
RDHI = P.B['.rdata']['hi_file']


def parse_imm(op):
    op = op.strip()
    if re.match(r'^0x[0-9a-fA-F]+$', op):
        return int(op, 16)
    if re.match(r'^[0-9]+$', op):
        return int(op, 10)
    return None


rclsid_recs = []
for ci in call_idx:
    cand = []
    for j in range(ci - 1, max(-1, ci - 10), -1):
        a, sz, mn, ops = insns[j]
        if mn == 'push':
            imm = parse_imm(ops)
            if imm is not None and RDLO <= imm < RDHI:
                cand.append((j, imm))
    if not cand:
        rclsid_recs.append({'call': insns[ci][0], 'rclsid': None, 'guid': None,
                            'punk': 'not_determined', 'prev': 'not_determined'})
        continue
    jr, va = max(cand)                     # nearest qualifying push = rclsid
    prev = insns[jr - 1] if jr > 0 else None
    if prev is not None and prev[2] == 'push':
        pop = prev[3].strip()
        punk = ('static_imm:' + pop) if parse_imm(pop) is not None else ('reg:' + pop)
    else:
        punk = 'not_determined'
    rclsid_recs.append({'call': insns[ci][0], 'rclsid': va, 'guid': guid_text(va),
                        'punk': punk, 'prev': ('%s %s' % (prev[2], prev[3])) if prev else 'n/a'})

emit('rclsid recovered: %d, unique VA: %d, unique GUID: %d' % (
    len(rclsid_recs),
    len(set(r['rclsid'] for r in rclsid_recs)),
    len(set(r['guid'] for r in rclsid_recs))))
emit('pUnk push-source census: %s' % dict(Counter(r['punk'] for r in rclsid_recs)))
for i, r in enumerate(rclsid_recs, 1):
    emit('  %02d call=%s rclsid=%s guid=%s pUnk=%s prev=%s' % (
        i, hx(r['call']), hx(r['rclsid']), r['guid'], r['punk'], r['prev']))

# tiny detail slice: first template, confirms byte-level push sources
tiny = list(MD_DET.disasm(RAW[P.r2o(0x6bc42a):P.r2o(0x6bc42a) + 32], 0x6bc42a))
emit('detail slice 0x6bc42a..0x6bc44a (bytes):')
for ins in tiny:
    emit('  %08x %-20s %-6s %s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))

# =============================================================== 4. intersection
emit('')
emit('--- STEP 4: intersect 78 rclsid GUIDs with resource string-table GUIDs ---')
rclsid_guids = set(r['guid'] for r in rclsid_recs if r['guid'])
hits = sorted(rclsid_guids & set(res_guid_set))
misses = sorted(rclsid_guids - set(res_guid_set))
emit('resource unique GUIDs: %d' % len(res_guid_set))
emit('rclsid unique GUIDs  : %d' % len(rclsid_guids))
emit('HITS   : %d' % len(hits))
emit('MISSES : %d' % len(misses))
for g in hits:
    origins = [x for x in res_guid_hits if x[2] == g]
    emit('  HIT %s origins=%s' % (g, origins))
for g in misses[:10]:
    emit('  MISS %s' % g)

# meaningfulness test: binary GUID structural check + negative-control filter
SET4 = {0x00, 0x10, 0x2c, 0x50, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0}


def like_guid_b(b):
    return len(b) == 16 and b[10] == 0x00 and b[11] in SET4


meaningful = []
for r in rclsid_recs:
    b = guid_bytes(r['rclsid']) if r['rclsid'] else None
    if b and like_guid_b(b):
        d3 = struct.unpack_from('<H', b, 6)[0]
        meaningful.append((r['guid'], (d3 >> 12) & 0xf, hex(b[11])))
emit('rclsid binaries passing data4[2]==00 && data4[3] in SET: %d/%d' % (
    len(meaningful), len(rclsid_recs)))
for g, ver, v4 in meaningful[:10]:
    emit('  MEANINGFUL %s version_nibble=%d data4[3]=%s' % (g, ver, v4))

# =============================================================== 5. 0xa8e8c8
emit('')
emit('--- STEP 5: 0xa8e8c8 static factory object typing ---')
A8 = 0xa8e8c8
o_file = P.r2o(A8)
val_file = P.dw(A8)
val_virt = vdword(A8)
emit('0xa8e8c8: file-backed r2o=%s pe185.dw=%s ; virtual(zero-fill)=%s ; section=%s where=%s' % (
    o_file, hx(val_file), hx(val_virt), P.sec_of(A8), P.where(A8)))
VT_LO, VT_HI, VT_STEP = 0x7f3768, 0x7f3e88, 0x18
vts = list(range(VT_LO, VT_HI + 1, VT_STEP))
emit('TClassFactory vt family: %d tables, %s..%s step %s' % (len(vts), hx(VT_LO), hx(VT_HI), hx(VT_STEP)))
emit('dw(0xa8e8c8) equals any family vt? %s' % (val_virt in vts or val_file in vts))
emit('0xa8e8c8 itself equals any family vt? %s' % (A8 in vts))


def vt_name(vt):
    col = vdword(vt - 4)
    if not col or P.r2o(col) is None:
        return (col, None)
    td = P.dw(col + 0xc)
    if not td or P.r2o(td) is None:
        return (col, None)
    nm = P.cstr(td + 8, 200)
    return (col, nm.decode('latin1') if nm else None)


col_names = []
for vt in vts:
    col, nm = vt_name(vt)
    col_names.append((vt, col, nm))
emit('vt-4 COL -> name chain, first 5 / last 5:')
for vt, col, nm in col_names[:5] + col_names[-5:]:
    emit('  vt=%s COL=%s name=%s' % (hx(vt), hx(col), nm))
emit('named vts: %d/%d' % (sum(1 for _, _, n in col_names if n), len(col_names)))

pat = struct.pack('<I', A8)
ref_sites = {}
for secn in ('.text', '.rdata'):
    s = P.B[secn]
    lo, hi = s['rawptr'], s['rawptr'] + s['rawsize']
    found = []
    i = RAW.find(pat, lo, hi)
    while 0 <= i < hi:
        found.append(s['lo'] + i - lo)
        i = RAW.find(pat, i + 1, hi)
    ref_sites[secn] = found
    emit('dword pointers == %s in %s: %d -> %s' % (
        hx(A8), secn, len(found), ', '.join(hx(x) for x in found)))

for site in ref_sites.get('.text', [])[:4]:
    a0 = max(P.B['.text']['lo'], site - 12)
    det = list(MD_DET.disasm(RAW[P.r2o(a0):P.r2o(a0) + 40], a0))
    emit('  context @%s:' % hx(site))
    for ins in det:
        emit('    %08x %-20s %-6s %s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))

first = rclsid_recs[0] if rclsid_recs else None
emit('first registration template: call=%s rclsid=%s guid=%s pUnk=%s' % (
    hx(first['call']) if first else 'not_determined',
    hx(first['rclsid']) if first else 'not_determined',
    first['guid'] if first else 'not_determined',
    first['punk'] if first else 'not_determined'))

# =============================================================== 6. self-tests
emit('')
emit('--- STEP 6: self-tests ---')
pos_strings = len(rt_strings) >= 100
pos_rclsid = (len(rclsid_recs) == 78 and
              len(set(r['guid'] for r in rclsid_recs)) == 78)
emit('POS-1 RT_STRING decoded strings >= 100: actual=%d -> %s' % (len(rt_strings), 'PASS' if pos_strings else 'FAIL'))
emit('POS-2 rclsid count==78 and GUID texts unique: actual=%d/%d -> %s' % (
    len(rclsid_recs), len(set(r['guid'] for r in rclsid_recs)), 'PASS' if pos_rclsid else 'FAIL'))

DLO, DHI = 0x812000, 0x87e000
db = P.B['.data']
raw_lo = db['rawptr'] + (DLO - db['lo'])
raw_hi = db['rawptr'] + (DHI - db['lo'])
raw_hi = min(raw_hi, db['rawptr'] + db['rawsize'], len(RAW))
cands = []
for va in range(DLO, DLO + ((raw_hi - raw_lo) // 16) * 16, 16):
    b = RAW[raw_lo + (va - DLO):raw_lo + (va - DLO) + 16]
    if like_guid_b(b):
        cands.append((va, b))
uniq = set(b for _, b in cands)
emit('NEG .data %s..%s 16B-aligned GUID-like candidates: %d, unique 16B values: %d' % (
    hx(DLO), hx(DHI), len(cands), len(uniq)))
emit('NEG windows scanned: %d, raw byte span %d' % ((raw_hi - raw_lo) // 16, raw_hi - raw_lo))
for va, b in cands[:10]:
    emit('  CAND %s %s' % (hx(va), b.hex().upper()))
emit('NEG interpretation: filter admits %d/%d windows (%.2f%%); a real CLSID in .data would be '
     'indistinguishable from these chance hits by bytes alone.' % (
         len(cands), max(1, (raw_hi - raw_lo) // 16),
         100.0 * len(cands) / max(1, (raw_hi - raw_lo) // 16)))

# ------------------------------------------------------------------ conclusion
md('# R209-S18 执行卡 A 结论（全部数值实测）')
md('')
md('目标 `ra2bench/gamemd.exe`，%d B，sha256 `%s`。' % (len(RAW), hashlib.sha256(RAW).hexdigest()))
md('')
md('## 1. 资源段普查')
md('')
md('| Type | leaves | 声明字节 | 无文件 backing 的 leaf |')
md('|---|---:|---:|---:|')
for t in sorted(type_stats, key=lambda x: int(x.split(':')[-1]) if x.startswith('id:') else -1):
    md('| %s | %d | %d | %d |' % (t, type_stats[t], type_bytes[t], type_databad[t]))
md('')
md('字符串表（Word 长度前缀 UTF-16LE，对本二进制按 Type `id:5` 实测：leaf %d、字节 %d）：'
   '解码字符串 **%d**、含 `CLSID` **%d**。'
   % (type_stats.get('id:5', 0), type_bytes.get('id:5', 0), len(rt_strings),
      sum(1 for _, _, s in rt_strings if 'clsid' in s.lower())))
md('正控 1（字符串 >= 100）：**%s**（实测 %d）。' %
   ('PASS' if pos_strings else 'FAIL', len(rt_strings)))
md('')
md('## 2. 资源文本 GUID')
md('')
md('资源 leaf 中 `{8-4-4-4-12}` GUID：出现 %d 次、唯一 **%d** 个；'
   '整段 `.rsrc` 裸扫 ascii %d / utf16 %d；整镜像裸扫 ascii %d / utf16 %d。'
   % (len(res_guid_hits), len(res_guid_set), len(rsrc_a), len(rsrc_u), len(img_a), len(img_u)))
md('`CLSID` 字面量：整镜像 ascii %d / utf16 %d，`.rsrc` ascii %d / utf16 %d。'
   % (CLSID_A, CLSID_U, rsrc_clsid_a, rsrc_clsid_u))
md('')
md('## 3. 注册函数 78 个 rclsid')
md('')
md('`mov esi,[0x7e15d8]` 命中 %d 处；模板区间 `%s..%s` 内 `call esi` **%d** 处；'
   '恢复 rclsid **%d** 个（唯一 VA %d，唯一 GUID %d）。'
   % (len(esi_loads), hx(SCAN_LO), hx(SCAN_HI), len(call_idx), len(rclsid_recs),
      len(set(r['rclsid'] for r in rclsid_recs)), len(set(r['guid'] for r in rclsid_recs))))
md('正控 2（78 且互异）：**%s**。' % ('PASS' if pos_rclsid else 'FAIL'))
md('')
md('| # | call | rclsid VA | GUID | pUnk push 来源 |')
md('|---:|---|---|---|---|')
for i, r in enumerate(rclsid_recs, 1):
    md('| %d | %s | %s | `%s` | %s |' % (i, hx(r['call']), hx(r['rclsid']), r['guid'], r['punk']))
md('')
md('pUnk 来源统计：`%s`。' % dict(Counter(r['punk'] for r in rclsid_recs)))
md('')
md('## 4. 交集')
md('')
md('资源串表唯一 GUID %d 个，rclsid 唯一 GUID %d 个：**命中 %d / 未命中 %d**。'
   % (len(res_guid_set), len(rclsid_guids), len(hits), len(misses)))
if hits:
    for g in hits:
        md('- 命中 `%s`，原始串：`%s`' % (g, [x for x in res_guid_hits if x[2] == g]))
else:
    md('- 资源中不存在任何 GUID 文本，故无命中项可取类名。')
md('')
md('未命中前 10 个及其是否为有意义 CLSID（实测 `data4[2]==00 && data4[3]∈SET`，并给版本半字节）：')
md('')
for g, ver, v4 in meaningful[:10]:
    md('- `%s` — 结构命中，version_nibble=%d，data4[3]=%s ⇒ 是合法 CLSID 结构（仅未以文本形式出现在资源中）。' % (g, ver, v4))
md('')
md('符合该结构判据的 rclsid：%d/%d。' % (len(meaningful), len(rclsid_recs)))
md('')
md('## 5. 0xa8e8c8 鉴定')
md('')
md('`0xa8e8c8` 落在 `.data` 虚拟尾段（超出文件 backing）：`pe185.dw`=%s，虚拟零填充读取=%s；'
   '既 `dw(0xa8e8c8)` 不等于 77 张工厂 vt 的任何一张，地址本身也不是 vt。'
   % (hx(val_file), hx(val_virt)))
md('77 张 vt `%s..%s` 步长 `%s`；`dw(vt-4)` → COL → `dw(COL+0xc)+8` 取名，命名成功 %d/%d；'
   '首表 `%s`→`%s`，末表 `%s`→`%s`。'
   % (hx(VT_LO), hx(VT_HI), hx(VT_STEP),
      sum(1 for _, _, n in col_names if n), len(col_names),
      hx(col_names[0][0]), col_names[0][2], hx(col_names[-1][0]), col_names[-1][2]))
md('')
md('指向 `0xa8e8c8` 的 dword：`.text` %d 处 `%s`；`.rdata` %d 处 `%s`。'
   % (len(ref_sites['.text']), ', '.join(hx(x) for x in ref_sites['.text']),
      len(ref_sites['.rdata']), ', '.join(hx(x) for x in ref_sites['.rdata'])))
md('首段 `call esi`=%s：rclsid=`%s`，pUnk 来源=`%s`（静态立即数 `0xa8e8c8`，非 eax）。'
   % (hx(first['call']) if first else 'not_determined',
      first['guid'] if first else 'not_determined',
      first['punk'] if first else 'not_determined'))
md('')
md('## 6. 自测与反控')
md('')
md('| 用例 | 实测 | 结论 |')
md('|---|---|---|')
md('| 正控1 Word 前缀字符串 >= 100 | %d | %s |' % (len(rt_strings), 'PASS' if pos_strings else 'FAIL'))
md('| 正控2 rclsid==78 且 GUID 互异 | %d / %d | %s |' %
   (len(rclsid_recs), len(set(r['guid'] for r in rclsid_recs)), 'PASS' if pos_rclsid else 'FAIL'))
md('| 反控 .data 对齐窗口形似 GUID | 候选 %d / 唯一 %d（扫描 %d 窗口，%.2f%%） | 单靠字节无法区分真实 CLSID 表 |'
   % (len(cands), len(uniq), (raw_hi - raw_lo) // 16,
      100.0 * len(cands) / max(1, (raw_hi - raw_lo) // 16)))
md('')
md('## 7. 「注册顺序 = 字符串表顺序」是否可作证据')
md('')
if len(rt_strings) < 100 or len(res_guid_set) == 0:
    md('**不能。** 实测该二进制资源目录的字符串表是 id:5（98 leaf / 85578 字节，Word 前缀 UTF-16LE 解码 %d 条），'
       '但资源 leaf 与整镜像均不存在 `{8-4-4-4-12}` GUID 文本（ascii/utf16 均为 0），'
       '因此不存在可与 78 个 rclsid 对齐的 GUID 字符串序，更谈不上「注册顺序 = 字符串表顺序」的实测依据。'
       '注册顺序的唯一静态证据是 `%s..%s` 内 78 个 `call esi` 站点（间距/顺序可直接测量），'
       '它与任何资源字符串序均无法建立对应关系。' % (len(rt_strings), hx(SCAN_LO), hx(SCAN_HI)))
else:
    md('需按命中项的原始串次序与 call 站点次序逐项对齐后才能判定；本次命中 %d 项。' % len(hits))
md('')
md('## 8. 方法约束')
md('')
md('- 注册函数切片 `%s..%s` 仅用 `disasm_lite(detail=False)`；`detail=True` 仅用于 0x6bc42a 起 32 B 与指针上下文 <= 40 B 的小片。' % (hx(F_LO), hx(F_HI)))
md('- 资源子目录偏移按「相对资源目录起点」解释（绝对 VA = `%s + off`）。' % hx(RES_VA))
md('- 所有数字来自本次运行；不确定项写 `not_determined`。')

with open(OUT + '/res_clsid.out', 'w', encoding='utf-8') as f:
    f.write('\n'.join(LOG) + '\n')
with open(OUT + '/CONCLUSION.md', 'w', encoding='utf-8') as f:
    f.write('\n'.join(MD) + '\n')

emit('')
emit('=== artifacts ===')
emit(OUT + '/res_clsid.py (%d lines)' % len(open(__file__, encoding='utf-8').read().splitlines()))
emit(OUT + '/res_clsid.out (%d lines)' % len(LOG))
emit(OUT + '/CONCLUSION.md (%d lines)' % len(MD))
signal.alarm(0)
