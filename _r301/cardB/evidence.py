#!/usr/bin/env python3
# R301 Card B: derived-slot and hoisted-RTTI evidence for INoticeSink/INoticeSource.
# One process, one bounded PE reader, one streaming TSV pass. LF-only, no backticks.
import os, re, sys, json, struct, hashlib

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PE_PATH = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYM_PATH = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
TSV_PATH = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
CARD_PATH = os.path.join(ROOT, 'lead', 'next_re_20261117_r14', '_cards', 'r301_notice_sync_source.md')
OUT = []
def emit(s=''):
    OUT.append(str(s))
def u32(v):
    return '%08X' % (v & 0xffffffff)
def hexb(b):
    return b.hex().upper()
def sha_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

IMAGE_BASE = 0x400000
DERIVED = [('LoadProgressMgr', 0x7ECF64, 0x554400, 'INoticeSink'),
           ('ProgressScreenClass', 0x7F0064, 0x643E80, 'INoticeSource')]
DERIVED_COL = {0x804F10: 'LoadProgressMgr', 0x808180: 'ProgressScreenClass'}
BASE_TD = {0x816B50: 'INoticeSink', 0x8177E8: 'INoticeSource'}
BASE_COL = {'INoticeSink': 0x7FAFC0, 'INoticeSource': 0x7FB160}
BODY_STARTS = [0x554400, 0x643E80, 0x4C9150]

# ---------- bounded PE section walk ----------
with open(PE_PATH, 'rb') as f:
    pe_head = f.read(0x1000)
assert pe_head[:2] == b'MZ'
e_lfanew = struct.unpack_from('<I', pe_head, 0x3c)[0]
assert pe_head[e_lfanew:e_lfanew + 4] == b'PE\0\0'
coff = e_lfanew + 4
nsect = struct.unpack_from('<H', pe_head, coff + 2)[0]
optsz = struct.unpack_from('<H', pe_head, coff + 16)[0]
image_base = struct.unpack_from('<I', pe_head, coff + 20 + 28)[0]
sec_off = coff + 20 + optsz
assert sec_off + nsect * 40 <= 0x1000
sections = []
with open(PE_PATH, 'rb') as f:
    for s in range(nsect):
        f.seek(sec_off + s * 40)
        rec = f.read(40)
        name = rec[:8].split(b'\0')[0].decode('ascii', 'replace')
        vsize, vaddr, rsize, raddr = struct.unpack_from('<IIII', rec, 8)
        sections.append((name, vaddr, vsize, raddr, rsize))

def va_to_off(va):
    rva = va - image_base
    for name, vaddr, vsize, raddr, rsize in sections:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            off = raddr + (rva - vaddr)
            if off < raddr + rsize:
                return off, name
    return None, None

def read_va(va, n):
    off, sec = va_to_off(va)
    if off is None:
        return None, None, None
    with open(PE_PATH, 'rb') as f:
        f.seek(off)
        b = f.read(n)
    return b, off, sec

# ---------- symbols ----------
with open(SYM_PATH, 'r', encoding='utf-8') as f:
    sym = json.load(f)
C = sym['classes']
emit('=== R301 CARD B : DERIVED SLOT AND HOISTED RTTI ===')
emit('symbols image_base=%s ; PE image_base=%s ; classes=%d ; sections=%d'
     % (sym['image_base'], u32(image_base), len(C), len(sections)))
emit()
emit('=== [1] SYMBOL FILTER AND FULL RECORDS ===')
for base in ('INoticeSink', 'INoticeSource'):
    names = sorted(k for k, v in C.items() if base in v.get('bases', []))
    emit('base=%s filtered_count=%d' % (base, len(names)))
    emit('names=%s' % ','.join(names))
for name, vtable, slot, base in DERIVED:
    emit('record %s=%s' % (name, json.dumps(C[name], sort_keys=True)))
emit()

# ---------- PE vtable reads ----------
emit('=== [2] DERIVED VTABLE DWORD READS ===')
vtable_reads = {}
for name, vtable, slot, base in DERIVED:
    b, off, sec = read_va(vtable - 4, 20)
    assert b is not None and len(b) == 20
    words = struct.unpack('<5I', b)
    vtable_reads[name] = words
    emit('%s vtable=%s section=%s offset=%s bytes=%s'
         % (name, u32(vtable), sec, u32(off), hexb(b)))
    emit('  vtable-4@%s = %s bytes=%s' % (u32(vtable - 4), u32(words[0]), hexb(b[0:4])))
    emit('  slot0  @%s = %s bytes=%s' % (u32(vtable), u32(words[1]), hexb(b[4:8])))
    emit('  slot1  @%s = %s bytes=%s' % (u32(vtable + 4), u32(words[2]), hexb(b[8:12])))
    emit('  slot2  @%s = %s bytes=%s' % (u32(vtable + 8), u32(words[3]), hexb(b[12:16])))
    emit('  slot3  @%s = %s bytes=%s' % (u32(vtable + 12), u32(words[4]), hexb(b[16:20])))
    emit('  slot0_equals_sym_vfunc=%s ; slot0_equals_0x554400=%s ; slot0_equals_0x643E80=%s'
         % (words[1] == int(C[name]['vfuncs'][0], 16), words[1] == 0x554400, words[1] == 0x643E80))
emit()

# ---------- PE RTTI reads ----------
emit('=== [3] DERIVED VTABLE-4 RTTI RESOLUTION ===')
for va, cls in sorted(DERIVED_COL.items()):
    b, off, sec = read_va(va, 16)
    assert b is not None and len(b) == 16
    words = struct.unpack('<4I', b)
    rec = C[cls]
    emit('%s class_record=%s' % (cls, json.dumps(rec, sort_keys=True)))
    emit('  read@%s section=%s offset=%s bytes=%s dwords=%s'
         % (u32(va), sec, u32(off), hexb(b), ','.join(u32(w) for w in words)))
    emit('  symbols.col_va=%s equals_read_va=%s ; symbols.type_descriptor_va=%s'
         % (rec['col_va'], int(rec['col_va'], 16) == va, rec['type_descriptor_va']))
    col_rec = C.get(cls)
    vtable_va = int(col_rec['vtable_va'], 16) if col_rec else None
    col_at_va = u32(vtable_reads[cls][0]) if cls in vtable_reads else 'NONE'
    td_va = int(col_rec['type_descriptor_va'], 16) if col_rec else None
    td_b, td_off, td_sec = read_va(td_va, 16) if td_va is not None else (None, None, None)
    td_words = struct.unpack('<4I', td_b) if td_b else ()
    td_match = [k for k, v in C.items()
                if str(v.get('col_va') or '').upper() == col_at_va or str(v.get('type_descriptor_va') or '').upper() == col_at_va]
    emit('  vtable-4 dword0=%s resolves_to_symbols=%s' % (col_at_va, ','.join(td_match) if td_match else 'none'))
    emit('  TD@%s bytes=%s dwords=%s' % (u32(td_va) if td_va else 'NONE', hexb(td_b) if td_b else 'NONE', ','.join(u32(w) for w in td_words)))
    emit('  TD+12 points_to_COL=%s' % (len(td_words) == 4 and td_words[3] == int(col_rec['col_va'], 16) if col_rec else False))
    emit('  TD+8 points_to_vtable=%s' % (len(td_words) == 4 and td_words[2] == int(col_rec['vtable_va'], 16) if col_rec else False))
    emit('  RTTI_source_vtable_minus4=%s' % col_at_va)
    emit('  RTTI_is_base_COL=%s (%s) ; RTTI_is_derived_COL=%s (%s)'
         % (int(col_at_va, 16) in BASE_COL.values() if col_at_va != 'NONE' else False,
            ','.join(u32(k) for k, v in BASE_COL.items() if u32(v) == col_at_va) or 'none',
            col_rec is not None and col_at_va == str(col_rec['col_va']).upper(),
            col_rec['col_va'] if col_rec else 'none'))
    emit('  col_dword_equals_derived_COL(%s)=%s' % (rec['col_va'], col_at_va == str(rec['col_va']).upper()))
    emit('  col_dword_equals_base_COL=%s' % (int(col_at_va, 16) in BASE_COL.values() if col_at_va != 'NONE' else False))
for va, base in sorted(BASE_TD.items()):
    b, off, sec = read_va(va, 16)
    assert b is not None and len(b) == 16
    emit('base_TD %s@%s section=%s offset=%s bytes=%s'
         % (base, u32(va), sec, u32(off), hexb(b)))
    emit('  symbols.col_va=%s type_descriptor_va=%s' % (C[base]['col_va'], C[base]['type_descriptor_va']))
    emit('  base_COL_present_in_symbol_records=%s' % (u32(BASE_COL[base]) in [str(v.get('col_va') or '').upper() for v in C.values()]))
emit()

# ---------- one TSV streaming pass ----------
CALL_TARGETS = {0x554400: 'LoadProgressMgr.slot0', 0x643E80: 'ProgressScreenClass.slot0'}
NEG_CALL = {0x554401: 'neg_0x554401', 0x643E81: 'neg_0x643E81'}
VTargets = {0x7ECF64: 'LoadProgressMgr.vtable', 0x7F0064: 'ProgressScreenClass.vtable'}
NEG_VT = {0x7ECF65: 'neg_0x7ECF65', 0x7F0065: 'neg_0x7F0065'}
MARGIN = 0x40
call_hits = {k: [] for k in CALL_TARGETS}
neg_call_hits = {k: [] for k in NEG_CALL}
vt_hits = {k: [] for k in VTargets}
neg_vt_hits = {k: [] for k in NEG_VT}
tok_mentions = {k: 0 for k in CALL_TARGETS}
head = {}
tail = {}
line_no = 0
row_count = 0
pat_call_tok = re.compile(r'\b(?:0x)?(554400|643e80)\b', re.I)
pat_vt_tok = re.compile(r'\b(?:0x)?(7ecf64|7f0064)\b', re.I)
pat_neg_tok = {0x554401: re.compile(r'\b(?:0x)?554401\b', re.I),
               0x643E81: re.compile(r'\b(?:0x)?643e81\b', re.I),
               0x7ECF65: re.compile(r'\b(?:0x)?7ecf65\b', re.I),
               0x7F0065: re.compile(r'\b(?:0x)?7f0065\b', re.I)}
neg_mentions = {k: 0 for k in pat_neg_tok}
rows = []
with open(TSV_PATH, 'r', encoding='utf-8', errors='replace') as f:
    for line_no, line in enumerate(f, 1):
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        try:
            addr = int(p[0], 16)
            raw = p[1].strip()
            mnem = p[2].strip()
            ops = p[3].strip()
        except ValueError:
            continue
        row_count += 1
        r = (line_no, addr, raw, mnem, ops)
        rows.append(r)
        if addr in BODY_STARTS:
            head[addr] = len(rows) - 1
        if mnem.lower() == 'ret':
            tail[addr] = len(rows) - 1
            continue
        # unqualified operand-token mentions for all positive and negative targets
        for m in pat_call_tok.finditer(ops):
            tok_mentions[int(m.group(1), 16)] += 1
        for m in pat_vt_tok.finditer(ops):
            pass
        for k, pat in pat_neg_tok.items():
            if pat.search(ops):
                neg_mentions[k] += 1
        # direct E8/E9 rel32 decode from byte field
        if mnem.lower() in ('call', 'jmp') and len(raw) >= 10 and raw[:2].upper() in ('E8', 'E9'):
            try:
                rel = int.from_bytes(bytes.fromhex(raw[2:10]), 'little', signed=True)
            except ValueError:
                rel = None
            if rel is not None:
                target = (addr + 5 + rel) & 0xffffffff
                if target in CALL_TARGETS:
                    call_hits[target].append(r)
                if target in NEG_CALL:
                    neg_call_hits[target].append(r)
        # immediate stores of vtable addresses: mov [..], imm32 / push imm32 / mov reg, imm32
        if re.search(r'\b(?:mov|push|add|sub|cmp|xor|or|and|lea)\b', mnem, re.I):
            for m in re.finditer(r'\b(?:0x)?(7ecf64|7f0064|7ecf65|7f0065)\b', ops, re.I):
                v = int(m.group(1), 16)
                if v in VTargets:
                    vt_hits[v].append(r)
                if v in NEG_VT:
                    neg_vt_hits[v].append(r)
emit('=== [4] SINGLE TSV STREAM ===')
emit('tsv_lines=%d decoded_rows=%d' % (line_no, row_count))

def fmt_hit(r, tag):
    return ('%s line=%d addr=%s bytes=%s mnem=%s operands=%s'
            % (tag, r[0], u32(r[1]), r[2], r[3], r[4]))
for target, label in CALL_TARGETS.items():
    emit('-- direct E8/E9 into %s (%s): count=%d' % (u32(target), label, len(call_hits[target])))
    for r in call_hits[target]:
        emit('  ' + fmt_hit(r, 'CALL'))
    emit('  operand_token_mentions=%d' % tok_mentions[target])
for target, label in NEG_CALL.items():
    emit('-- negative direct E8/E9 into %s: count=%d (required 0)' % (u32(target), len(neg_call_hits[target])))
    for r in neg_call_hits[target]:
        emit('  ' + fmt_hit(r, 'NEG_CALL'))
    emit('  negative_operand_token_mentions=%d' % neg_mentions[target])
for target, label in VTargets.items():
    emit('-- immediate stores of %s (%s): count=%d' % (u32(target), label, len(vt_hits[target])))
    for r in vt_hits[target]:
        emit('  ' + fmt_hit(r, 'VT-STORE'))
for target, label in NEG_VT.items():
    emit('-- negative immediate stores of %s: count=%d (required 0)' % (u32(target), len(neg_vt_hits[target])))
    for r in neg_vt_hits[target]:
        emit('  ' + fmt_hit(r, 'NEG-VT'))
    emit('  negative_operand_token_mentions=%d' % neg_mentions[target])
emit()

# ---------- ret-bounded bodies ----------
emit('=== [5] RET-BOUNDED SLOT0 BODIES ===')
body_info = {}
for start in BODY_STARTS:
    if start not in head:
        emit('%s: MISSING_ENTRY' % u32(start))
        continue
    i = head[start]
    j = tail.get(start)
    if j is None or j < i:
        j = i
        while j + 1 < len(rows) and rows[j][3].lower() != 'ret':
            j += 1
    body = rows[i:j + 1]
    raw = ''.join(r[2] for r in body)
    body_info[start] = body
    emit('%s entry_line=%d ret_line=%d instruction_count=%d byte_count=%d first_addr=%s last_addr=%s'
         % (u32(start), body[0][0], body[-1][0], len(body), len(raw) // 2,
            u32(body[0][1]), u32(body[-1][1])))
    emit('  raw_bytes=%s' % raw.upper())
    emit('  body_sha256=%s' % hashlib.sha256(bytes.fromhex(raw)).hexdigest())
    for r in body:
        emit('  ' + fmt_hit(r, 'INSN'))
if 0x554400 in body_info and 0x643E80 in body_info:
    a = ''.join(r[2] for r in body_info[0x554400]).upper()
    b = ''.join(r[2] for r in body_info[0x643E80]).upper()
    emit('derived_bodies_byte_identical=%s' % (a == b))
if 0x4C9150 in body_info:
    base_raw = ''.join(r[2] for r in body_info[0x4C9150]).upper()
    for start in (0x554400, 0x643E80):
        if start in body_info:
            r = ''.join(x[2] for x in body_info[start]).upper()
            emit('%s byte_identical_to_0x4C9150=%s' % (u32(start), r == base_raw))
emit()

# ---------- controls, hashes and final sha ----------
emit('=== [6] CONTROLS ===')
pos1 = all(u32(vtable_reads[n][1]) == u32(slot) for n, _, slot, _ in DERIVED)
pos2 = all(int(C[n]['vfuncs'][0], 16) == slot for n, _, slot, _ in DERIVED)
pos3 = all(int(C[n]['col_va'], 16) == va for va, n in DERIVED_COL.items())
pos4 = len(call_hits[0x554400]) + len(call_hits[0x643E80]) + len(vt_hits[0x7ECF64]) + len(vt_hits[0x7F0064]) > 0
neg_ok = (sum(len(v) for v in neg_call_hits.values()) == 0 and
          sum(len(v) for v in neg_vt_hits.values()) == 0 and
          sum(neg_mentions.values()) == 0)
emit('positive_control_1_derived_slot0_equals_symbols_vfunc=%s' % pos1)
emit('positive_control_2_symbols_vfunc_equals_target_body=%s' % pos2)
emit('positive_control_3_derived_col_va_equals_read_va=%s' % pos3)
emit('positive_control_4_call_or_store_hits_present=%s' % pos4)
emit('negative_control_targets=%s' % ','.join(u32(k) for k in list(NEG_CALL) + list(NEG_VT)))
emit('negative_control_decoded_call_hits=%d immediate_store_hits=%d operand_token_mentions=%d'
     % (sum(len(v) for v in neg_call_hits.values()),
        sum(len(v) for v in neg_vt_hits.values()), sum(neg_mentions.values())))
emit('positive_controls=%s negative_controls=%s'
     % ('PASS' if all([pos1, pos2, pos3, pos4]) else 'FAIL', 'PASS' if neg_ok else 'FAIL'))
emit()
emit('=== [7] INPUT HASHES ===')
emit('script_sha256=%s' % sha_file(os.path.abspath(__file__)))
emit('pe_sha256=%s' % sha_file(PE_PATH))
emit('symbols_sha256=%s' % sha_file(SYM_PATH))
emit('tsv_sha256=%s' % sha_file(TSV_PATH))
emit('card_sha256=%s' % sha_file(CARD_PATH))

report = '\n'.join(OUT) + '\n'
if '\r' in report or chr(96) in report:
    sys.stderr.write('ERROR: CR or backtick in output\n')
    sys.exit(2)
body_sha = hashlib.sha256(report.encode('utf-8')).hexdigest()
report += '=== FINAL RESULT SHA256 (all preceding bytes) ===\nresult_sha256=%s\n' % body_sha
sys.stdout.write(report)
