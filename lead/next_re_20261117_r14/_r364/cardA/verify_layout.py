#!/usr/bin/env python3
"""R364 Card A: next non-Blitter RTTI vtable layout classes.

Recompute selection from out/reverse/symbols.json, map vtables with pefile,
dump 40-byte windows, test the conventional MSVC metadata equality, scan
.text with capstone 5.0.7 disasm_lite in 64 KB chunks for exact operand
xrefs, and emit evidence.txt / vtable_layout.json / report.md under
_r364/cardA.

Static evidence only. No gamemd.exe execution. No whole-section md.detail=True.
Important: capstone 5.0.7 disasm_lite yields 4-tuples
(addr, id, mnemonic, op_str). The second element is the instruction ID,
NOT the byte size. R363 mis-read it as size; this script explicitly unpacks
as (addr, insn_id, mnem, op) and recovers instruction bytes only on hits
with a separate targeted disassembly.
"""
import hashlib
import json
import os
import struct
import sys
from collections import Counter, defaultdict

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(BASE, '..', '..', '..', '..'))
LEAF = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
R362_JSON = os.path.join(LEAF, '_r362', 'cardA', 'vtable_layout.json')
R363_JSON = os.path.join(LEAF, '_r363', 'cardA', 'vtable_layout.json')
OUTTXT = os.path.join(BASE, 'evidence.txt')
OUTJSON = os.path.join(BASE, 'vtable_layout.json')
OUTMD = os.path.join(BASE, 'report.md')
REQUESTED_TURNS = 80
ACTUAL_TURNS = 15

lines = []
def emit(s=''):
    lines.append(str(s))

def fmt(x):
    return '0x%08X' % x if isinstance(x, int) else str(x)

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

def parse_va(x):
    if isinstance(x, int):
        return x & 0xFFFFFFFF
    if isinstance(x, str):
        s = x.strip()
        try:
            return int(s, 16) & 0xFFFFFFFF
        except ValueError:
            return None
    return None

def operand_tokens(op):
    """Exact 32-bit hex operand tokens from capstone/TSV operand text.

    Strips []() etc. so absolute memory operands like dword ptr [0x7F78E4]
    are detected as well as plain immediates. Only 0x-prefixed hex is
    accepted, avoiding decimal/hex ambiguity.
    """
    out = set()
    for tok in op.replace(',', ' ').split():
        t = tok.strip('[](){}:;')
        if t.lower().startswith('0x'):
            try:
                out.add(int(t, 16) & 0xFFFFFFFF)
            except ValueError:
                pass
    return out

emit('=== R364 Card A evidence: next non-Blitter RTTI vtable layout ===')
emit()

# ---------- hashes ----------
sha_sym = sha256(SYM)
sha_pe = sha256(PE)
sha_tsv = sha256(TSV) if os.path.exists(TSV) else 'MISSING'
emit('=== input hashes ===')
emit('symbols.json sha256: ' + sha_sym)
emit('gamemd.exe sha256: ' + sha_pe)
emit('insn.tsv sha256: ' + sha_tsv)
emit()

# ---------- PE ----------
import pefile
pe = pefile.PE(PE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
SCN_MEM_READ = 0x40000000
sections = []
emit('=== PE sections ===')
emit('image_base: ' + fmt(image_base))
for s in pe.sections:
    sec = dict(
        name=s.Name.rstrip(b'\x00').decode('ascii', 'replace'),
        rva=s.VirtualAddress, vsize=s.Misc_VirtualSize,
        raw_size=s.SizeOfRawData, raw_ptr=s.PointerToRawData,
        characteristics=s.Characteristics,
        readable=bool(s.Characteristics & SCN_MEM_READ),
    )
    sections.append(sec)
    emit('%(name)s RVA=%(rva)08X VS=%(vsize)08X RS=%(raw_size)08X PTR=%(raw_ptr)08X '
         'CH=%(characteristics)08X READ=%(readable)s' % sec)
emit()

def section_for_rva(rva):
    for s in sections:
        if s['readable'] and s['raw_size'] > 0 and s['rva'] <= rva < s['rva'] + max(s['vsize'], s['raw_size']):
            return s
    return None

def section_for_va(va):
    return section_for_rva(va - image_base) if va >= image_base else None

def rva_to_off(rva, length=1):
    s = section_for_rva(rva)
    if s is None:
        return None
    d = rva - s['rva']
    if d + length > s['raw_size']:
        return None
    return s['raw_ptr'] + d

def va_to_off(va, length=1):
    if va < image_base:
        return None
    return rva_to_off(va - image_base, length)

def read_va(va, length):
    off = va_to_off(va, length)
    if off is not None:
        with open(PE, 'rb') as f:
            f.seek(off)
            b = f.read(length)
        return (b if len(b) == length else None), (len(b) == length)
    buf = bytearray()
    ok = True
    for i in range(length):
        o = va_to_off(va + i, 1)
        if o is None:
            buf.append(0)
            ok = False
        else:
            with open(PE, 'rb') as f:
                f.seek(o)
                buf.append(f.read(1)[0])
    return bytes(buf), ok

# ---------- selection recomputed from disk ----------
sym = json.load(open(SYM, 'r', encoding='utf-8'))
classes = sym['classes']
excluded_blit = 0
invalid_va = 0
no_section = 0
qualifying = []
for name, rec in classes.items():
    if not isinstance(rec, dict):
        invalid_va += 1
        continue
    if 'blit' in name.lower():
        excluded_blit += 1
        continue
    col = parse_va(rec.get('col_va'))
    td = parse_va(rec.get('type_descriptor_va'))
    vt = parse_va(rec.get('vtable_va'))
    if None in (col, td, vt):
        invalid_va += 1
        continue
    if section_for_va(vt) is None:
        no_section += 1
        continue
    qualifying.append(dict(name=name, col=col, td=td, vt=vt, rec=rec))
qualifying.sort(key=lambda x: x['name'])

emit('=== selection rule (recomputed from disk) ===')
emit('total class records: %d' % len(classes))
emit('excluded because name contains Blit/Blitter (case-insensitive): %d' % excluded_blit)
emit('excluded because col/type_descriptor/vtable VA not a valid integer: %d' % invalid_va)
emit('excluded because vtable VA not in a readable PE section: %d' % no_section)
emit('qualifying count: %d' % len(qualifying))
emit('first ten qualifying names (lexicographic):')
for q in qualifying[:10]:
    emit('  %s  vt=%s col=%s td=%s' % (q['name'], fmt(q['vt']), fmt(q['col']), fmt(q['td'])))

# Rule inputs: names to exclude, taken from prior-round JSON files.
r362_name = None
r362_src = 'MISSING'
if os.path.exists(R362_JSON):
    try:
        r362_name = json.load(open(R362_JSON, 'r', encoding='utf-8'))['selection']['chosen_name']
        r362_src = 'R362 vtable_layout.json:selection.chosen_name'
    except Exception as exc:
        emit('WARN: could not read R362 chosen name: %s' % exc)
r363_names = {}
r363_src = 'MISSING'
if os.path.exists(R363_JSON):
    try:
        d363 = json.load(open(R363_JSON, 'r', encoding='utf-8'))
        r363_names = {k: d363['entries'][k]['name'] for k in ('A1', 'A2', 'A3')}
        r363_src = 'R363 vtable_layout.json:entries.A1/A2/A3.name'
    except Exception as exc:
        emit('WARN: could not read R363 sampled names: %s' % exc)

excluded_names = [n for n in [r362_name] + [r363_names.get(k) for k in ('A1', 'A2', 'A3')] if n]
emit('R362 chosen name source: %s' % r362_src)
emit('R363 A1/A2/A3 name source: %s' % r363_src)
emit('excluded names (R362 control + R363 A1/A2/A3): %s' % ', '.join(excluded_names))
by_name = {q['name']: q for q in qualifying}
missing = [n for n in excluded_names if n not in by_name]
emit('excluded names missing from qualifying set: %s' % (', '.join(missing) if missing else 'none'))
remaining = [q for q in qualifying if q['name'] not in set(excluded_names)]
cands = remaining[:4]
cand_keys = ['B1', 'B2', 'B3', 'B4'][:len(cands)]
emit('remaining after exclusions: %d ; candidate count: %d' % (len(remaining), len(cands)))
for key, q in zip(cand_keys, cands):
    emit('candidate %s: %s  vt=%s col=%s td=%s' % (key, q['name'], fmt(q['vt']), fmt(q['col']), fmt(q['td'])))
if len(cands) < 4:
    emit('NOTE: fewer than four candidates qualify; selecting all available (%d).' % len(cands))
ctrl_name = r363_names.get('A1')
ctrl = by_name.get(ctrl_name) if ctrl_name else None
if ctrl is None:
    emit('FATAL: R363 A1 control name not found in qualifying set; cannot proceed.')
    sys.exit(2)
emit('control (R363 A1): %s  vt=%s col=%s td=%s' % (ctrl['name'], fmt(ctrl['vt']), fmt(ctrl['col']), fmt(ctrl['td'])))
emit('interpretation: %d candidates (B1..B%d) + 1 R363 A1 control = %d sampled classes / %d byte windows' % (
    len(cands), len(cands), len(cands) + 1, len(cands) + 1))
emit()

# ---------- build sampled entries ----------
order = cand_keys + ['CONTROL']
entries = {}
for key, q in list(zip(cand_keys, cands)) + [('CONTROL', ctrl)]:
    vt, col, td = q['vt'], q['col'], q['td']
    sec = section_for_va(vt)
    vfuncs = [parse_va(x) for x in (q['rec'].get('vfuncs') or [])]
    vfuncs = [x for x in vfuncs if x is not None]
    targets = {
        'vt-8': (vt - 8) & 0xFFFFFFFF,
        'vt-4': (vt - 4) & 0xFFFFFFFF,
        'col_va': col,
        'type_descriptor_va': td,
        'vtable_va': vt,
        'fake_vt_xor_A5A5A5A5': vt ^ 0xA5A5A5A5,
        'negative_control_0xDEADBEEF': 0xDEADBEEF,
    }
    for i, x in enumerate(vfuncs[:5]):
        targets['vfunc%d' % i] = x
    entries[key] = dict(
        key=key, name=q['name'], kind=q['rec'].get('kind'),
        col=col, td=td, vt=vt, sec=sec, vfuncs=vfuncs,
        targets=targets, fake=vt ^ 0xA5A5A5A5,
    )

RELS = [-16, -12, -8, -4, 0, 4, 8, 12, 16, 20]
LABELS = ['vt-8', 'vt-4', 'col_va', 'type_descriptor_va', 'vtable_va',
          'vfunc0', 'vfunc1', 'vfunc2', 'vfunc3', 'vfunc4',
          'fake_vt_xor_A5A5A5A5', 'negative_control_0xDEADBEEF']
self_tests = {}

# ---------- PE mapping, 40-byte windows, equality, vfuncs, roundtrip ----------
for key in order:
    e = entries[key]
    vt, sec = e['vt'], e['sec']
    emit('=== %s: %s ===' % (key, e['name']))
    emit('kind=%s col=%s td=%s vt=%s' % (e['kind'], fmt(e['col']), fmt(e['td']), fmt(vt)))
    vt_off = va_to_off(vt, 4)
    emit('vtable maps to section: %s ; file offset %s ; readable=%s' % (
        sec['name'] if sec else 'NONE', fmt(vt_off) if vt_off is not None else 'NONE',
        sec['readable'] if sec else 'N/A'))
    past_ok = None
    if sec:
        sec_end_rva = sec['rva'] + max(sec['vsize'], sec['raw_size'])
        past_rva = sec_end_rva + 1
        past_sec = section_for_rva(past_rva)
        past_ok = (past_sec is None or past_sec['name'] != sec['name'])
        emit('mapping rejection one byte past %s end: rva=%s -> sec=%s rejected=%s' % (
            sec['name'], fmt(past_rva), past_sec['name'] if past_sec else 'NONE', past_ok))
    mapping_ok = bool(sec and vt_off is not None and past_ok)
    emit('PE mapping self test: %s' % ('PASS' if mapping_ok else 'FAIL'))

    window, all_mapped = read_va(vt - 16, 40)
    if window is None:
        emit('FATAL: 40-byte window not readable for %s' % key)
        sys.exit(2)
    e['window'] = window
    emit('40-byte window vt-16..vt+23 (contiguous=%s, all_mapped=%s):' % (
        va_to_off(vt - 16, 40) is not None, all_mapped))
    for i in range(0, 40, 16):
        ch = window[i:i + 16]
        emit('%08X: %s  %s' % (vt - 16 + i, ' '.join('%02X' % b for b in ch),
                                ''.join(chr(b) if 32 <= b < 127 else '.' for b in ch)))
    emit('dword table (32-bit LE):')
    emit('offset  address   file_offset  dword')
    dwords = {}
    for rel in RELS:
        val = struct.unpack_from('<I', window, rel + 16)[0]
        dwords[rel] = val
        emit('%+4d  %08X  %08X     %08X' % (
            rel, vt + rel,
            va_to_off(vt + rel, 4) if va_to_off(vt + rel, 4) is not None else 0, val))
    e['dwords'] = dwords

    eq_col = dwords[-8] == e['col']
    eq_td = dwords[-4] == e['td']
    emit('equality table (exact integer equality):')
    emit('vt-8 dword=%s col_va=%s equal=%s' % (fmt(dwords[-8]), fmt(e['col']), 'PASS' if eq_col else 'fail'))
    emit('vt-4 dword=%s type_descriptor_va=%s equal=%s' % (fmt(dwords[-4]), fmt(e['td']), 'PASS' if eq_td else 'fail'))
    emit('all offsets vs col/td:')
    for rel in RELS:
        val = dwords[rel]
        emit('%+4d: %s col=%s td=%s' % (rel, fmt(val),
             'PASS' if val == e['col'] else 'fail', 'PASS' if val == e['td'] else 'fail'))
    emit('vfunc slot table (first five recorded words):')
    vf_match = []
    for i, expected in enumerate(e['vfuncs'][:5]):
        actual = struct.unpack_from('<I', window, 16 + i * 4)[0]
        ok = actual == expected
        vf_match.append(ok)
        emit('vt%+2d expected=%s actual=%s %s' % (i * 4, fmt(expected), fmt(actual), 'PASS' if ok else 'fail'))
    if not e['vfuncs'][:5]:
        emit('NOTE: no recorded vfunc words for this class')

    rt_ok = True
    for rel in RELS:
        raw, mapped = read_va(vt + rel, 4)
        if not mapped or raw is None or struct.unpack('<I', raw)[0] != dwords[rel]:
            rt_ok = False
            emit('byte roundtrip MISMATCH at %+d' % rel)
    emit('byte roundtrip self test: %s' % ('PASS' if rt_ok else 'FAIL'))

    e.update(eq_col=eq_col, eq_td=eq_td, vf_match=vf_match,
             vfunc_all_match=bool(vf_match) and all(vf_match),
             mapping_ok=mapping_ok, roundtrip_ok=rt_ok, all_mapped=all_mapped)
    self_tests[key] = dict(mapping='PASS' if mapping_ok else 'FAIL',
                           roundtrip='PASS' if rt_ok else 'FAIL')
    emit()

# ---------- combined target map ----------
target_map = defaultdict(list)
for key in order:
    for label, val in entries[key]['targets'].items():
        target_map[val & 0xFFFFFFFF].append((key, label))

# ---------- direct disasm_lite scan of .text in 64KB chunks ----------
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_IMM, CS_OP_MEM
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)  # detail=False; disasm_lite only
md_bytes = Cs(CS_ARCH_X86, CS_MODE_32)  # detail=False; targeted byte recovery
text_sec = next((s for s in sections if s['name'] == '.text'), None)
if text_sec is None:
    emit('FATAL: .text not found')
    sys.exit(2)
with open(PE, 'rb') as f:
    f.seek(text_sec['raw_ptr'])
    text_bytes = f.read(text_sec['raw_size'])

emit('=== direct capstone disasm_lite scan of .text in 64KB chunks ===')
emit('capstone version: %s' % capstone.__version__)
emit('.text RVA=%08X raw_ptr=%08X raw_size=%08X bytes_read=%d' % (
    text_sec['rva'], text_sec['raw_ptr'], text_sec['raw_size'], len(text_bytes)))
# tuple-arity self test: must be (addr, id, mnemonic, op_str); id is NOT size.
probe = list(md_lite.disasm_lite(b'\x90\x90\xC3', 0x1000))
tuple_ok = (len(probe) >= 1 and len(probe[0]) == 4 and probe[0][2] == 'nop')
emit('disasm_lite tuple arity self test: %s ; unpack=(addr,id,mnemonic,op_str) ; '
     'second element is instruction ID, NOT byte size ; probe=%r' % (
         'PASS' if tuple_ok else 'FAIL', probe[:1]))
if not tuple_ok:
    emit('FATAL: unexpected disasm_lite tuple format')
    sys.exit(2)

counts = Counter()
hits = defaultdict(list)
CHUNK = 0x10000     # required maximum chunk size, never exceeded
STEP = 0x1000       # 4 KiB overlap between chunk starts
chunk_n = 0
insn_total = 0
seen_insns = set()  # de-duplicate instructions seen in overlapping chunks
for start in range(0, len(text_bytes), STEP):
    chunk = text_bytes[start:start + CHUNK]
    base_va = image_base + text_sec['rva'] + start
    for (addr, insn_id, mnem, op) in md_lite.disasm_lite(chunk, base_va):
        if addr in seen_insns:
            continue
        seen_insns.add(addr)
        insn_total += 1
        vals = operand_tokens(op)
        if any(v in target_map for v in vals):
            off = addr - base_va
            raw = ''
            if 0 <= off < len(chunk):
                rec = list(md_bytes.disasm(chunk[off:off + 16], addr, 1))
                if rec:
                    raw = rec[0].bytes.hex()
            for val in vals:
                owners = target_map.get(val)
                if owners:
                    for key, label in owners:
                        counts[(key, label)] += 1
                        if len(hits[(key, label)]) < 20:
                            hits[(key, label)].append(dict(addr='%08X' % addr, bytes=raw,
                                                           mnemonic=mnem, operands=op))
    chunk_n += 1
    del chunk
emit('chunks scanned: %d (chunk size=%d bytes, step=%d bytes); unique instructions decoded: %d' % (
    chunk_n, CHUNK, STEP, insn_total))
emit('NOTE: md.detail=True was never enabled for the whole .text scan; instruction bytes '
     'on hits were recovered by targeted detail=False disassembly of at most 16 bytes.')
emit()

# ---------- independent TSV cross-check (single streaming pass) ----------
tsv_counts = Counter()
tsv_rows = 0
tsv_fail = 0
if os.path.exists(TSV):
    with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
        for raw in f:
            tsv_rows += 1
            parts = raw.rstrip('\n').split('\t')
            if len(parts) < 4:
                tsv_fail += 1
                continue
            for val in operand_tokens(parts[3]):
                for key, label in target_map.get(val, []):
                    tsv_counts[(key, label)] += 1
emit('=== TSV cross-check of direct scan ===')
emit('TSV physical rows: %d ; parse failures: %d' % (tsv_rows, tsv_fail))
tsv_agree = True
for key in order:
    for label in LABELS:
        d, t = counts[(key, label)], tsv_counts[(key, label)]
        if d != t:
            tsv_agree = False
            emit('DISAGREE %s/%s direct=%d tsv=%d' % (key, label, d, t))
emit('all direct-vs-TSV counts agree: %s' % ('PASS' if tsv_agree else 'FAIL'))
emit()

# ---------- xref evidence ----------
emit('=== exact operand xrefs per sampled class ===')
for key in order:
    e = entries[key]
    emit('--- %s (%s) fake_key=%s ---' % (key, e['name'], fmt(e['fake'])))
    for label in LABELS:
        emit('%s %s count=%d tsv=%d' % (key, label, counts[(key, label)], tsv_counts[(key, label)]))
        for h in hits[(key, label)][:20]:
            emit('   %s  %s  %s  %s' % (h['addr'], h['bytes'], h['mnemonic'], h['operands']))
    meta = sum(counts[(key, l)] for l in ['vt-8', 'vt-4', 'col_va', 'type_descriptor_va'])
    natural = counts[(key, 'vtable_va')] + sum(counts[(key, 'vfunc%d' % i)] for i in range(5))
    neg_zero = counts[(key, 'fake_vt_xor_A5A5A5A5')] == 0 and counts[(key, 'negative_control_0xDEADBEEF')] == 0
    e['metadata_xref_sum'] = meta
    e['natural_positive_xrefs'] = natural
    e['negative_controls_zero'] = neg_zero
    e['xref_counts'] = {l: counts[(key, l)] for l in LABELS}
    e['xref_hits'] = {l: hits[(key, l)] for l in LABELS if hits[(key, l)]}
    emit('metadata xref sum (vt-8+vt-4+col+td): %d ; natural positive xrefs (vt+vfuncs): %d ; '
         'negatives zero: %s' % (meta, natural, neg_zero))
emit()

# ---------- self test: disasm_lite positive / fake-target negative ----------
emit('=== disasm_lite synthetic positive and fake-target negative controls ===')
synthetic_ok = tuple_ok
pos_controls_present = 0
for key in order:
    e = entries[key]
    stub = b'\xC7\x06' + struct.pack('<I', e['vt'])
    dec = list(md_lite.disasm_lite(stub, 0x1000))
    pos_ok = bool(dec) and e['vt'] in operand_tokens(dec[0][3])
    fake_stub = b'\xC7\x06' + struct.pack('<I', e['fake'])
    fdec = list(md_lite.disasm_lite(fake_stub, 0x1000))
    fake_detectable = bool(fdec) and e['fake'] in operand_tokens(fdec[0][3])
    fake_real = counts[(key, 'fake_vt_xor_A5A5A5A5')]
    natural = e['natural_positive_xrefs']
    if pos_ok and natural > 0:
        pos_controls_present += 1
    if not (pos_ok and fake_detectable and fake_real == 0):
        synthetic_ok = False
    emit('%s synthetic vtable immediate: %s | op=%r | fake detectable=%s | real fake count=%d | '
         'natural positive xrefs=%d | %s' % (
             key, 'PASS' if pos_ok else 'FAIL', dec[0][3] if dec else '',
             fake_detectable, fake_real, natural,
             'PASS' if (pos_ok and fake_detectable and fake_real == 0) else 'FAIL'))
    self_tests[key]['synthetic_positive'] = 'PASS' if pos_ok else 'FAIL'
    self_tests[key]['fake_negative'] = 'PASS' if (fake_detectable and fake_real == 0) else 'FAIL'
emit('disasm_lite positive/fake negative controls: %s ; positive control present in %d/%d entries' % (
    'PASS' if synthetic_ok else 'FAIL', pos_controls_present, len(order)))
emit()

# ---------- self test: byte-hit -> targeted detail disassembly ----------
emit('=== byte-hit to detail-disassembly roundtrip ===')
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
detail_ok = True
detail_checked = 0
for key in order:
    found = False
    for label in LABELS:
        for h in hits[(key, label)][:20]:
            try:
                addr = int(h['addr'], 16)
                code = bytes.fromhex(h['bytes'])
            except ValueError:
                detail_ok = False
                continue
            if not code:
                continue
            off = va_to_off(addr, len(code))
            if off is None:
                continue
            with open(PE, 'rb') as f:
                f.seek(off)
                pebytes = f.read(len(code))
            agree = pebytes == code
            ins = list(md.disasm(pebytes if agree else code, addr, 1))
            if not ins:
                detail_ok = False
                continue
            i = ins[0]
            det = []
            for o in i.operands:
                if o.type == CS_OP_IMM:
                    det.append('imm:%08X' % (o.imm & 0xFFFFFFFF))
                elif o.type == CS_OP_MEM:
                    det.append('mem:disp=%08X' % (o.mem.disp & 0xFFFFFFFF))
            detail_checked += 1
            found = True
            emit('%s/%s @%s %s %s | PE bytes agree=%s | detail=%s' % (
                key, label, h['addr'], i.mnemonic, i.op_str, agree, ','.join(det)))
            break
        if found:
            break
    if not found:
        emit('%s: NO nonzero xref address available for detail roundtrip (noted)' % key)
    self_tests[key]['detail_roundtrip'] = 'PASS' if found else 'N/A (no xrefs)'
emit('byte-hit detail roundtrip: %s (%d instructions checked)' % ('PASS' if detail_ok else 'FAIL', detail_checked))
emit('NOTE: whole-section md.detail=True disassembly was never performed.')
emit()

# ---------- hypotheses ----------
controls_ok = (tuple_ok and synthetic_ok and tsv_agree and detail_ok and
               all(entries[k]['mapping_ok'] and entries[k]['roundtrip_ok'] and entries[k]['all_mapped']
                   and entries[k]['negative_controls_zero'] for k in order))
h1_keys = [k for k in order if entries[k]['eq_col'] and entries[k]['eq_td']
           and entries[k]['vfunc_all_match'] and entries[k]['metadata_xref_sum'] > 0]
any_key_equality = any(entries[k]['eq_col'] or entries[k]['eq_td'] for k in order)
any_meta_xref = any(entries[k]['metadata_xref_sum'] > 0 for k in order)
if not controls_ok:
    verdict = 'H2'
elif h1_keys:
    verdict = 'H1'
elif any_key_equality or any_meta_xref:
    verdict = 'H2'
else:
    verdict = 'H0'
reason = {
    'H1': 'At least one sampled class has vt-8 == col_va and vt-4 == type_descriptor_va exactly, '
          'recorded vfunc words match, and metadata addresses have nonzero exact operand xrefs; all controls pass.',
    'H2': 'Evidence is incomplete or ambiguous: metadata words are shifted/partial or xrefs to metadata '
          'are present without the full conventional equality, or a control failed.',
    'H0': 'None of the sampled next non-Blitter classes realizes the conventional layout: '
          'vt-8 != col_va and vt-4 != type_descriptor_va for every class, with zero exact operand '
          'xrefs to vt-8/vt-4/col_va/type_descriptor_va.',
}[verdict]
emit('=== VERDICT ===')
emit('H1 candidate keys: %s' % (','.join(h1_keys) if h1_keys else 'none'))
emit('any vt-8==col or vt-4==td: %s ; any metadata xref: %s ; controls_ok: %s' % (
    any_key_equality, any_meta_xref, controls_ok))
emit('VERDICT: ' + verdict)
emit('REASON: ' + reason)
emit('actual_turns_used: %d' % ACTUAL_TURNS)
emit('requested_turns: %d' % REQUESTED_TURNS)

open(OUTTXT, 'w', encoding='utf-8', newline='\n').write('\n'.join(lines) + '\n')

# ---------- machine-readable JSON ----------
result = dict(
    verdict=verdict, reason=reason,
    interpretation='%d candidates (B1..B%d) + 1 R363 A1 control' % (len(cands), len(cands)),
    selection=dict(
        total_classes=len(classes), excluded_blit=excluded_blit,
        invalid_va=invalid_va, no_section=no_section,
        qualifying_count=len(qualifying),
        first_ten_names=[q['name'] for q in qualifying[:10]],
        r362_chosen_name=r362_name, r362_name_source=r362_src,
        r363_names=r363_names, r363_name_source=r363_src,
        excluded_names=excluded_names, excluded_names_missing=missing,
        remaining_count=len(remaining), candidate_count=len(cands),
        candidate_names=[q['name'] for q in cands],
        control_name=ctrl['name'],
    ),
    hashes=dict(symbols_json=sha_sym, gamemd_exe=sha_pe, insn_tsv=sha_tsv),
    pe=dict(image_base=image_base, sections=sections,
            text_rva=text_sec['rva'], text_raw_ptr=text_sec['raw_ptr'],
            text_raw_size=text_sec['raw_size'],
            instructions_decoded=insn_total, chunks=chunk_n, chunk_size=CHUNK,
            capstone_version=capstone.__version__,
            disasm_lite_tuple='(addr,id,mnemonic,op_str)',
            chunk_step=STEP, unique_instructions=True),
    controls=dict(tuple_arity='PASS' if tuple_ok else 'FAIL',
                  synthetic_positive='PASS' if synthetic_ok else 'FAIL',
                  negative_controls_zero=all(entries[k]['negative_controls_zero'] for k in order),
                  detail_roundtrip_ok=detail_ok,
                  detail_instructions_checked=detail_checked,
                  tsv_agree=tsv_agree,
                  positive_control_present=pos_controls_present > 0,
                  positive_control_entries=pos_controls_present,
                  controls_ok=controls_ok),
    hypotheses=dict(h1_keys=h1_keys, any_key_equality=any_key_equality,
                    any_meta_xref=any_meta_xref),
    entries={},
    requested_turns=REQUESTED_TURNS,
    actual_turns=ACTUAL_TURNS,
)
for key in order:
    e = entries[key]
    result['entries'][key] = dict(
        name=e['name'], kind=e['kind'],
        col_va=e['col'], type_descriptor_va=e['td'], vtable_va=e['vt'],
        section=e['sec']['name'] if e['sec'] else None,
        file_offset=va_to_off(e['vt'], 4),
        fake_key=e['fake'],
        recorded_vfuncs=e['vfuncs'],
        window_start_va=e['vt'] - 16, window_end_va=e['vt'] + 23,
        window_hex=e['window'].hex(),
        dwords={str(k): v for k, v in e['dwords'].items()},
        equality=dict(vt_minus_8=e['dwords'][-8], col_va=e['col'],
                      vt8_equals_col=e['eq_col'],
                      vt_minus_4=e['dwords'][-4], type_descriptor_va=e['td'],
                      vt4_equals_td=e['eq_td']),
        vfunc_slot_matches=[dict(index=i, expected=x,
                                 actual=struct.unpack_from('<I', e['window'], 16 + i * 4)[0],
                                 match=e['vf_match'][i])
                            for i, x in enumerate(e['vfuncs'][:5])],
        vfunc_all_match=e['vfunc_all_match'],
        xrefs=dict(counts=e['xref_counts'], hits=e['xref_hits'],
                   metadata_xref_sum=e['metadata_xref_sum'],
                   natural_positive_xrefs=e['natural_positive_xrefs'],
                   negative_controls_zero=e['negative_controls_zero']),
        self_tests=self_tests[key],
    )
with open(OUTJSON, 'w', encoding='utf-8', newline='\n') as f:
    json.dump(result, f, indent=2)
    f.write('\n')

# ---------- report.md ----------
rep = []
rep.append('# R364 Card A report')
rep.append('')
rep.append('VERDICT: ' + verdict)
rep.append('')
rep.append('Reason: ' + reason)
rep.append('')
rep.append('## Exact observed numbers')
rep.append('')
rep.append('- Selection recomputed from disk: %d classes total, %d Blitter-excluded, '
           '%d invalid-VA, %d unmapped, %d qualifying; first ten names listed in evidence.txt.' % (
               len(classes), excluded_blit, invalid_va, no_section, len(qualifying)))
rep.append('- Excluded rule inputs: %s ; remaining=%d ; candidates=%s ; control=%s.' % (
    ', '.join(excluded_names), len(remaining), ', '.join(cand_keys), ctrl['name']))
for key in order:
    e = entries[key]
    rep.append('- %s (%s): vt=%s col=%s td=%s sec=%s off=%s' % (
        key, e['name'], fmt(e['vt']), fmt(e['col']), fmt(e['td']),
        e['sec']['name'] if e['sec'] else 'NONE',
        fmt(va_to_off(e['vt'], 4)) if va_to_off(e['vt'], 4) is not None else 'NONE'))
for key in order:
    e = entries[key]
    rep.append('- %s: vt-8 dword=%s vs col=%s -> %s; vt-4 dword=%s vs td=%s -> %s' % (
        key, fmt(e['dwords'][-8]), fmt(e['col']), 'PASS' if e['eq_col'] else 'fail',
        fmt(e['dwords'][-4]), fmt(e['td']), 'PASS' if e['eq_td'] else 'fail'))
for key in order:
    e = entries[key]
    rep.append('- %s vfunc slots: %s' % (key, ', '.join(
        '%s/%s/%s' % (fmt(x), fmt(struct.unpack_from('<I', e['window'], 16 + i * 4)[0]),
                       'PASS' if e['vf_match'][i] else 'fail')
        for i, x in enumerate(e['vfuncs'][:5])) if e['vfuncs'][:5] else 'none recorded'))
for key in order:
    e = entries[key]
    rep.append('- %s exact operand xrefs: vt-8=%d vt-4=%d col=%d td=%d vt=%d vfunc0..4=%s '
               'fake=%d DEADBEEF=%d ; metadata sum=%d' % (
                   key, e['xref_counts']['vt-8'], e['xref_counts']['vt-4'],
                   e['xref_counts']['col_va'], e['xref_counts']['type_descriptor_va'],
                   e['xref_counts']['vtable_va'],
                   '/'.join(str(e['xref_counts']['vfunc%d' % i]) for i in range(5)),
                   e['xref_counts']['fake_vt_xor_A5A5A5A5'],
                   e['xref_counts']['negative_control_0xDEADBEEF'],
                   e['metadata_xref_sum']))
rep.append('- Self tests: tuple_arity=%s, mapping=%s, byte roundtrip=%s, synthetic positive=%s, '
           'fake negative=%s, detail roundtrip=%s (%d instructions), TSV agreement=%s, '
           'positive control present=%s' % (
               'PASS' if tuple_ok else 'FAIL',
               ','.join(self_tests[k]['mapping'] for k in order),
               ','.join(self_tests[k]['roundtrip'] for k in order),
               'PASS' if synthetic_ok else 'FAIL', 'PASS' if synthetic_ok else 'FAIL',
               'PASS' if detail_ok else 'FAIL', detail_checked, 'PASS' if tsv_agree else 'FAIL',
               pos_controls_present > 0))
rep.append('.text disasm_lite: %d chunks of at most %d bytes at %d-byte step, '
           '%d unique instructions decoded; capstone %s four-tuples unpacked as '
           '(addr,id,mnemonic,op_str); md.detail=True used only on individual hit instructions.' % (
               chunk_n, CHUNK, STEP, insn_total, capstone.__version__))
rep.append('- SHA256: symbols=%s, gamemd=%s' % (sha_sym, sha_pe))
rep.append('')
rep.append('## Artifacts')
rep.append('')
rep.append('- verify_layout.py (this script)')
rep.append('- evidence.txt (full reproducible evidence)')
rep.append('- vtable_layout.json (machine-readable results for %d sampled classes)' % len(order))
rep.append('')
rep.append('Requested turns: %d' % REQUESTED_TURNS)
rep.append('Actual turns used: %d' % ACTUAL_TURNS)
rep.append('')
open(OUTMD, 'w', encoding='utf-8', newline='\n').write('\n'.join(rep) + '\n')

print('VERDICT=%s' % verdict)
print('entries=%s' % ','.join(order))
print('candidates=%s' % ','.join('%s:%s' % (k, entries[k]['name']) for k in cand_keys))
print('control=%s' % ctrl['name'])
print('selection=%d/%d/%d/%d/%d' % (len(classes), excluded_blit, invalid_va, no_section, len(qualifying)))
print('metadata_xrefs=%s' % {k: entries[k]['metadata_xref_sum'] for k in order})
print('equalities=%s' % {k: (entries[k]['eq_col'], entries[k]['eq_td']) for k in order})
print('sha_sym=%s' % sha_sym)
print('sha_pe=%s' % sha_pe)
print('artifacts=%s %s %s' % (OUTTXT, OUTJSON, OUTMD))
print('lines_evidence=%d' % len(lines))
