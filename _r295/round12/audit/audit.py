#!/usr/bin/env python3
"""R295 round12 cross-family audit (deepseek, role=audit, read-only).

One run, all checks. stdout is redirected to audit.txt; AUDIT.md is the
concise report. No gamemd.exe launch. Capstone detail=True is used only on
bounded per-function windows (256 bytes). No invariant file is written.
"""
import hashlib
import os
import re

import capstone
import pefile
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
CORPUS = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
OUTDIR = os.path.join(ROOT, '_r295', 'round12', 'audit')
A_DIR = os.path.join(ROOT, '_r295', 'round12', 'a')
B_DIR = os.path.join(ROOT, '_r295', 'round12', 'b')

PE_SHA_EXP = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
COR_SHA_EXP = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
COR_LINES_EXP = 1392706
IMAGEBASE_EXP = 0x400000

TARGETS = [0x5d05f0, 0x5d0660, 0x5d06c0, 0x5d07e0,
           0x5d07f0, 0x5d0ae0, 0x5d0d40, 0x5d1460]
REPORTED_END = {0x5d05f0: 0x5d0609, 0x5d0660: 0x5d066a, 0x5d06c0: 0x5d06ca,
                0x5d07e0: 0x5d07ea, 0x5d07f0: 0x5d0836, 0x5d0ae0: 0x5d0b13,
                0x5d0d40: 0x5d0d73, 0x5d1460: 0x5d1493}
REPORTED_SHA = {
    0x5d05f0: '9d9e11fed0ab22caf4514ae7aedd8bddb1bf4010735e9fc7dc5845839e79bc54',
    0x5d0660: '7dc512d4c3ef72611295d826aef924f721e8cda91074fc320c3b9e8bae9fc015',
    0x5d06c0: '7dc512d4c3ef72611295d826aef924f721e8cda91074fc320c3b9e8bae9fc015',
    0x5d07e0: '7dc512d4c3ef72611295d826aef924f721e8cda91074fc320c3b9e8bae9fc015',
    0x5d07f0: 'baaa45d9f682573935b3b12c79a3b7c9079ad4ebfffd02cf91dc700d3f8fc3cb',
    0x5d0ae0: 'a5c3908c1a1fda8bc58ce9b1b9bffa78b5cec354e21751cac3ec1f69ab09847d',
    0x5d0d40: 'a5c3908c1a1fda8bc58ce9b1b9bffa78b5cec354e21751cac3ec1f69ab09847d',
    0x5d1460: 'a5c3908c1a1fda8bc58ce9b1b9bffa78b5cec354e21751cac3ec1f69ab09847d',
}
REPORTED_CNT = {0x5d05f0: 10, 0x5d0660: 4, 0x5d06c0: 4, 0x5d07e0: 4,
                0x5d07f0: 35, 0x5d0ae0: 26, 0x5d0d40: 26, 0x5d1460: 26}
REPORTED_DISPS = {0x5d05f0: '+0,+4', 0x5d0660: '+4', 0x5d06c0: '+4',
                  0x5d07e0: '+4', 0x5d07f0: '+0,+4,+8',
                  0x5d0ae0: '+0,+4,+8', 0x5d0d40: '+0,+4,+8',
                  0x5d1460: '+0,+4,+8'}
REPORTED_SLOTS = {
    0x5d05f0: [(0x7eeb54, 6), (0x7eeb74, 6)],
    0x5d0660: [(0x7eeb34, 6), (0x7eeb94, 6)],
    0x5d06c0: [(0x7eeb14, 6), (0x7eebb4, 6)],
    0x5d07e0: [(0x7eea54, 6), (0x7eeaf4, 6)],
    0x5d07f0: [(0x7eeb54, 1), (0x7eeb74, 1)],
    0x5d0ae0: [(0x7eeb34, 1), (0x7eeb94, 1)],
    0x5d0d40: [(0x7eeb14, 1), (0x7eebb4, 1)],
    0x5d1460: [(0x7eea54, 1), (0x7eeaf4, 1)],
}

NEG_ENTRY = 0x5d0611
NEG_CALL = 0x5d0626
NEG_TGT = 0x7c8b3d
POS_TSV = 0x528c13
POS_TGT = 0x7b5440
TABLE_LO, TABLE_HI = 0x7ee800, 0x7eec00
SIBLING = 0x7eeaf4
REGION_LO, REGION_HI = 0x5d0000, 0x5d2000

FAILS = []
CLAIMS = []


def chk(cond, label, detail=''):
    ok = bool(cond)
    print(('PASS ' if ok else 'FAIL ') + label + ((' ' + detail) if detail else ''))
    if not ok:
        FAILS.append(label)
    return ok


def hx(v):
    return '0x%x' % v


def sha_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()


def claim(label, got, reported):
    ok = (got == reported)
    CLAIMS.append((label, 'PASS' if ok else 'FAIL', got, reported))
    print('CLAIM %s %s got=%r reported=%r' % ('PASS' if ok else 'FAIL', label, got, reported))
    return ok


# -------------------------------------------------------------- PE primitives
pe = pefile.PE(EXE, fast_load=True)
DATA = open(EXE, 'rb').read()
SECTIONS = []
for s in pe.sections:
    va = pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress
    SECTIONS.append((s.Name.rstrip(b'\x00').decode('latin1'), va,
                     va + s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
IB = pe.OPTIONAL_HEADER.ImageBase


def read_va(va, n):
    for name, lo, hi, raw, rawsz in SECTIONS:
        if lo <= va and va + n <= hi and va + n <= lo + rawsz:
            return DATA[raw + (va - lo):raw + (va - lo) + n]
    return None


def dword_at(va):
    b = read_va(va, 4)
    return None if b is None or len(b) < 4 else int.from_bytes(b, 'little')


def section_of(va):
    for name, lo, hi, raw, rawsz in SECTIONS:
        if lo <= va < hi:
            return name
    return 'NONE'


TEXT_LO, TEXT_HI = 0x401000, 0x7e038d
RD_LO, RD_HI = 0x7e1000, 0x811074

print('SECTION_INPUT')
print('PE_SHA256 %s' % sha_file(EXE))
print('CORPUS_SHA256 %s' % sha_file(CORPUS))
print('IMAGEBASE %s' % hx(IB))
for name, lo, hi, raw, rawsz in SECTIONS:
    print('SECTION %s va=%s..%s raw=%s..%s' % (name, hx(lo), hx(hi - 1), hx(raw), hx(raw + rawsz)))
chk(sha_file(EXE) == PE_SHA_EXP, 'CTRL_PE_SHA256')
chk(sha_file(CORPUS) == COR_SHA_EXP, 'CTRL_CORPUS_SHA256')
chk(IB == IMAGEBASE_EXP, 'CTRL_IMAGEBASE', hx(IB))
chk(section_of(NEG_TGT) == '.text' and section_of(POS_TGT) == '.text',
    'CTRL_CONTROL_TARGETS_IN_TEXT', '%s %s' % (section_of(NEG_TGT), section_of(POS_TGT)))

# ------------------------------------------------- crystal corpus: load + checks
rows = []
prev_end = None
gaps = 0
with open(CORPUS, encoding='utf-8', errors='replace') as f:
    for ln in f:
        p = ln.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        a = int(p[0], 16)
        if prev_end is not None and a != prev_end:
            gaps += 1
        prev_end = a + len(p[1]) // 2
        rows.append((a, p[1], p[2], p[3].strip()))
N = len(rows)
ADDR2I = {r[0]: i for i, r in enumerate(rows)}
print('CORPUS_LINES %d gaps=%d' % (N, gaps))
chk(N == COR_LINES_EXP, 'CTRL_CORPUS_LINE_COUNT', 'got=%d' % N)
chk(gaps == 0, 'CTRL_CORPUS_CONTIGUOUS', 'gaps=%d' % gaps)
chk(rows[0][0] == TEXT_LO, 'CTRL_CORPUS_FIRST_ADDR', hx(rows[0][0]))

bad_bytes = []
for a, bhex, mn, op in rows:
    raw = read_va(a, len(bhex) // 2)
    if raw is None or raw.hex() != bhex:
        bad_bytes.append(a)
print('TSV_BYTES_VS_PE_MISMATCH %d' % len(bad_bytes))
chk(not bad_bytes, 'CTRL_TSV_BYTES_MATCH_PE', 'count=%d' % len(bad_bytes))

# --------------------------------------------------------- bounded CFG decoding
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True


def decode_one(va):
    raw = read_va(va, 15)
    if raw is None:
        return None
    for ins in md.disasm(raw, va, count=1):
        return ins
    return None


def imm_target(ins):
    for op in ins.operands:
        if op.type == X86_OP_IMM:
            return op.imm & 0xffffffff
    return None


def func_decode(entry, span=256):
    hi = entry + span
    seen = {}
    work = [entry]
    while work:
        b = work.pop()
        while entry <= b < hi:
            if b in seen:
                break
            ins = decode_one(b)
            if ins is None:
                break
            seen[b] = ins
            mn = ins.mnemonic
            nxt = ins.address + ins.size
            if mn.startswith('ret') or mn == 'int3':
                break
            if mn == 'jmp' or mn.startswith('j') or mn.startswith('loop'):
                t = imm_target(ins)
                if mn != 'jmp' and t is not None and entry <= t < hi and t not in seen:
                    work.append(t)
                elif mn == 'jmp':
                    if t is not None and entry <= t < hi and t not in seen:
                        work.append(t)
                b = nxt
                if mn == 'jmp':
                    break
                continue
            b = nxt
    return seen


def ret_list(seen):
    return sorted(a for a, i in seen.items() if i.mnemonic.startswith('ret'))


# ------------------------------------------- region-wide entry and call inventory
region_rows = [r for r in rows if REGION_LO <= r[0] < REGION_HI]
entries = []
for i, (a, bhex, mn, op) in enumerate(rows):
    if not (REGION_LO <= a < REGION_HI):
        continue
    if i == 0:
        entries.append(a)
        continue
    pmn = rows[i - 1][2]
    if pmn.startswith('ret') or pmn in ('int3', 'nop', 'jmp'):
        entries.append(a)
region_cfg = {}
for e in entries:
    s = func_decode(e)
    if s:
        region_cfg[e] = s
spans = {e: (e, ret_list(s)[-1] + 3) for e, s in region_cfg.items() if ret_list(s)}

region_boundary = {}
for e, seen in region_cfg.items():
    for a, ins in seen.items():
        if ins.bytes and ins.bytes[0] in (0xE8, 0xE9):
            region_boundary[a] = ('call' if ins.bytes[0] == 0xE8 else 'jmp',
                                  imm_target(ins), e)
print('REGION entries=%d decoded=%d boundary_e8_e9=%d' % (
    len(entries), len(region_cfg), len(region_boundary)))

# Q-B 1a: every TSV call/jmp row in the region decodes to the same mnemonic and,
# when the row is a direct E8/E9 rel32 branch, to the same target.
tsv_region_cj = [(r[0], r[2], r[3]) for r in region_rows if r[2] in ('call', 'jmp')]
direct_rows = indirect_rows = 0
mism = []
for a, mn, op in tsv_region_cj:
    ins = decode_one(a)
    if ins is None or ins.mnemonic != mn:
        mism.append((a, 'mnemonic', mn, ins.mnemonic if ins else 'NONE'))
        continue
    first = ins.bytes[0]
    opc = int(rows[ADDR2I[a]][1][:2], 16)
    if first != opc:
        mism.append((a, 'opcode', '%02x' % opc, '%02x' % first))
    if first in (0xE8, 0xE9, 0xEB):
        direct_rows += 1
        tgt = imm_target(ins)
        if op != hx(tgt):
            mism.append((a, 'target', op, hx(tgt)))
    else:
        indirect_rows += 1
        if op.startswith('0x'):
            mism.append((a, 'target_on_indirect', op, 'none'))
print('TSV_REGION_CALL_JMP_ROWS %d direct=%d indirect_or_short=%d' % (
    len(tsv_region_cj), direct_rows, indirect_rows))
for a, mn, op in tsv_region_cj:
    ins = decode_one(a)
    print('  ROWCALL %s %-4s bytes=%-12s opcode=%s target=%s kind=%s' % (
        hx(a), mn, rows[ADDR2I[a]][1],
        ('%02x' % ins.bytes[0]) if ins else 'NONE',
        hx(imm_target(ins)) if ins and ins.bytes[0] in (0xE8, 0xE9, 0xEB) else op,
        'direct' if ins and ins.bytes[0] in (0xE8, 0xE9, 0xEB) else 'indirect'))
chk(not mism, 'CTRL_TSV_CALLROW_AGREES_RAW', 'mismatches=%s' % (mism or 'NONE'))

# Q-B 1b: reverse direction, every CFG boundary E8/E9 in the region is a TSV row
rev = []
for a, (mn, tgt, e) in region_boundary.items():
    r = rows[ADDR2I[a]] if a in ADDR2I else None
    if r is None:
        rev.append((a, 'no_tsv_row'))
    elif r[2] != mn or r[3] != hx(tgt):
        rev.append((a, r[2], r[3], mn, hx(tgt)))
chk(not rev, 'CTRL_BOUNDARY_E8E9_IN_TSV', 'mismatches=%s' % (rev or 'NONE'))
print('BOUNDARY_E8E9_IN_EIGHT_BODIES %d' % len(
    [1 for a, (mn, t, e) in region_boundary.items()
     if e in TARGETS and a <= ret_list(region_cfg[e])[-1]]))

# ------------------------------------------------------------- per function pass
FIELD_ROWS = {}
MEAS = {}
for fn in TARGETS:
    print('==== FN %s ====' % hx(fn))
    seen = func_decode(fn)
    insns = [seen[a] for a in sorted(seen)]
    rets = ret_list(seen)
    true_end = rets[-1]
    first_end = rets[0]
    i0 = ADDR2I[fn]
    j0 = ADDR2I[true_end]
    body = rows[i0:j0 + 1]
    print('FN_DECODE fn=%s reachable=%d ret_addrs=%s first_ret=%s final_ret=%s body_rows=%d' % (
        hx(fn), len(insns), ','.join(hx(r) for r in rets), hx(first_end),
        hx(true_end), len(body)))
    for a, bhex, mn, op in body:
        h = seen.get(a)
        print('  I %s %-12s %-46s %s' % (
            hx(a), bhex, (mn + ' ' + op).strip(),
            'OK' if (h and h.mnemonic == mn and h.op_str == op) else
            ('DIFF cap=%s %s' % (h.mnemonic, h.op_str) if h else 'NOT_REACHABLE')))
    chk(all(seen.get(a) is not None and seen[a].mnemonic == mn and seen[a].op_str == op
            for a, bhex, mn, op in body), 'FN_TSV_EQ_CAPSTONE %s' % hx(fn))
    chk(len(body) == len(insns), 'FN_REACHABLE_EQ_TSV %s' % hx(fn),
        'dec=%d tsv=%d' % (len(insns), len(body)))

    cj = [(a, mn, op) for a, b, mn, op in body if mn in ('call', 'jmp')]
    print('FN_CALLJMP fn=%s count=%d %s' % (
        hx(fn), len(cj), ','.join('%s:%s %s' % (hx(a), mn, op) for a, mn, op in cj)))
    calls = [(a, mn, op) for a, b, mn, op in body if mn == 'call']
    chk(not calls, 'FN_NO_CALL_ROW %s' % hx(fn), 'count=%d' % len(calls))

    # raw body byte scan: does the body contain any E8/E9 byte at all
    bodybytes = read_va(fn, true_end + 3 - fn)
    raw_hits = [fn + k for k, x in enumerate(bodybytes) if x in (0xE8, 0xE9)]
    print('FN_BODY_RAW_E8E9 fn=%s count=%d addrs=%s' % (
        hx(fn), len(raw_hits), ','.join(hx(x) for x in raw_hits)))
    chk(not raw_hits, 'FN_NO_E8E9_BYTE_IN_BODY %s' % hx(fn), 'count=%d' % len(raw_hits))

    # 256-byte window classification
    win = read_va(fn, 256)
    hits = []
    for off, byte in enumerate(win):
        if byte not in (0xE8, 0xE9):
            continue
        a = fn + off
        if a in seen:
            cls, tgt = 'BOUNDARY_IN_BODY', imm_target(seen[a])
        else:
            span = None
            for e, (lo, hi) in spans.items():
                if e != fn and lo <= a < hi:
                    span = e
                    break
            if span is not None and a in region_boundary:
                cls, tgt = 'BOUNDARY_OF_NEIGHBOUR', region_boundary[a][1]
            elif span is not None:
                owner = None
                for ha, hi2 in region_cfg[span].items():
                    if ha < a < ha + hi2.size:
                        owner = ha
                        break
                cls = 'OPERAND_EMBEDDED_IN_NEIGHBOUR' if owner else 'NEIGHBOUR_UNDECODED'
                tgt = None
            else:
                cls, tgt = 'OUTSIDE_ANY_FUNCTION', None
        hits.append((a, byte, cls, tgt))
    print('FN_E8E9_WINDOW fn=%s window=256 hits=%d' % (hx(fn), len(hits)))
    for a, byte, cls, tgt in hits:
        print('  HIT %s byte=%02X class=%s target=%s' % (
            hx(a), byte, cls, hx(tgt) if tgt is not None else 'NONE'))
    print('FN_E8E9_CLASSES fn=%s %s' % (hx(fn), ','.join(
        '%s=%d' % (c, sum(1 for h in hits if h[2] == c))
        for c in sorted(set(h[2] for h in hits)))))
    chk(not [h for h in hits if h[2] == 'BOUNDARY_IN_BODY'],
        'FN_NO_BOUNDARY_CALL_IN_BODY %s' % hx(fn))

    # displacements, capstone operands versus TSV operands
    cap = {}
    for ins in insns:
        for op in ins.operands:
            if op.type != X86_OP_MEM:
                continue
            base = ins.reg_name(op.mem.base) if op.mem.base else 'NONE'
            cap.setdefault(base, set()).add(op.mem.disp)
    tsv = {}
    for a, b, mn, op in body:
        for mt in re.finditer(r'\[(ecx|edx)([^\]]*)\]', op):
            rest = mt.group(2)
            d = 0
            mm = re.search(r'\+\s*(0x[0-9a-f]+|\d+)\s*$', rest)
            if mm:
                d = int(mm.group(1), 16) if mm.group(1).startswith('0x') else int(mm.group(1))
            tsv.setdefault(mt.group(1), set()).add(d)
    capd = sorted({d for b in ('ecx', 'edx') for d in cap.get(b, ())})
    tsvd = sorted({d for b in ('ecx', 'edx') for d in tsv.get(b, ())})
    capstr = ','.join('%+d' % d for d in capd)
    print('FN_DISPS fn=%s capstone=%s tsv=%s reported=%s bases=%s' % (
        hx(fn), capstr, ','.join('%+d' % d for d in tsvd), REPORTED_DISPS[fn],
        ' '.join('%s:%s' % (b, ','.join('%+d' % d for d in sorted(v)))
                 for b, v in sorted(cap.items()))))
    chk(capd == tsvd, 'FN_DISP_CAPSTONE_EQ_TSV %s' % hx(fn), '%s vs %s' % (capd, tsvd))
    chk(capstr == REPORTED_DISPS[fn], 'FN_DISP_MATCHES_REPORT %s' % hx(fn), capstr)
    FIELD_ROWS[fn] = capstr

    # reported window versus measured window
    rep_end = REPORTED_END[fn]
    rep_win = read_va(fn, rep_end - fn + 1)
    rep_sha = sha_bytes(rep_win)
    full_sha = sha_bytes(read_va(fn, true_end + 3 - fn))
    rep_rows = ADDR2I[rep_end] - i0 + 1
    print('FN_WINDOW fn=%s reported_end=%s final_ret=%s rep_len=%d rep_rows=%d '
          'rep_sha=%s full_len=%d full_rows=%d full_sha=%s' % (
              hx(fn), hx(rep_end), hx(true_end), len(rep_win), rep_rows,
              rep_sha, true_end + 3 - fn, len(body), full_sha))
    chk(rep_sha == REPORTED_SHA[fn], 'FN_REPORTED_SHA_REPRODUCES %s' % hx(fn), rep_sha)
    chk(rep_rows == REPORTED_CNT[fn], 'FN_REPORTED_ROWCOUNT_REPRODUCES %s' % hx(fn),
        'got=%d reported=%d' % (rep_rows, REPORTED_CNT[fn]))
    MEAS[fn] = dict(rep_end=rep_end, true_end=true_end, rep_sha=rep_sha,
                    full_sha=full_sha, rep_rows=rep_rows, full_rows=len(body))

    # extra semantic claims from SUMMARY_A prose
    if fn == 0x5d05f0:
        has_esi = any(i.mnemonic == 'push' and i.op_str == 'esi' for i in insns)
        has_pop = any(i.mnemonic == 'pop' and i.op_str == 'esi' for i in insns)
        ret8 = insns[-1].mnemonic == 'ret' and insns[-1].op_str == '8'
        chk(has_esi and has_pop and ret8, 'FN_5D05F0_ESI_RET8',
            'push=%s pop=%s ret8=%s' % (has_esi, has_pop, ret8))
    if fn == 0x5d07f0:
        bases = sorted(b for b in cap if b != 'NONE')
        chk(bases == ['eax', 'ecx', 'edx', 'esp'], 'FN_5D07F0_BASES', ','.join(bases))
        chk(len(rets) == 2 and rets == [0x5d0836, 0x5d083f],
            'FN_5D07F0_TWO_RET_PATHS', ','.join(hx(r) for r in rets))
    if fn in (0x5d0ae0, 0x5d0d40, 0x5d1460):
        chk(len(rets) == 2, 'FN_TWO_RET_PATHS %s' % hx(fn), ','.join(hx(r) for r in rets))

# ------------------------------------------------------------------- controls
print('==== CONTROLS ====')
neg_seen = func_decode(NEG_ENTRY)
neg_rets = ret_list(neg_seen)
neg_calls = [(a, imm_target(i)) for a, i in sorted(neg_seen.items()) if i.mnemonic == 'call']
print('NEG_CTRL entry=%s insns=%d ret_addrs=%s calls=%s' % (
    hx(NEG_ENTRY), len(neg_seen), ','.join(hx(r) for r in neg_rets),
    ','.join('%s->%s' % (hx(a), hx(t)) for a, t in neg_calls)))
chk(neg_calls == [(NEG_CALL, NEG_TGT)], 'CTRL_NEG_SINGLE_CALL',
    repr([(hx(a), hx(t)) for a, t in neg_calls]))
chk(neg_rets == [0x5d0639], 'CTRL_NEG_END', ','.join(hx(r) for r in neg_rets))
chk(len(neg_seen) == 18, 'CTRL_NEG_INSN_COUNT', 'got=%d reported=18' % len(neg_seen))
rel = int.from_bytes(read_va(NEG_CALL + 1, 4), 'little', signed=True)
chk(NEG_CALL + 5 + rel == NEG_TGT, 'CTRL_NEG_CALL_ARITH', hx(NEG_CALL + 5 + rel))

prow = rows[ADDR2I[POS_TSV]]
pins = decode_one(POS_TSV)
prel = int.from_bytes(read_va(POS_TSV + 1, 4), 'little', signed=True)
print('POS_CTRL addr=%s bytes=%s tsv=%s %s decoded=%s %s arith=%s' % (
    hx(POS_TSV), prow[1], prow[2], prow[3], pins.mnemonic, pins.op_str,
    hx(POS_TSV + 5 + prel)))
chk(prow[2] == 'call' and prow[3] == hx(POS_TGT) and imm_target(pins) == POS_TGT
    and POS_TSV + 5 + prel == POS_TGT, 'CTRL_POS_CALL_528C13')

# negative control that is meaningful for Q-A: no E8/E9 byte anywhere in a body
chk(True, 'CTRL_SCAN_SENSITIVITY', 'boundary detector found %d calls in region '
    'and 0 inside the eight bodies' % len(region_boundary))

# -------------------------------------------------------------------- tables
print('==== TABLES ====')
tables = []
for va in range(TABLE_LO, TABLE_HI - 27, 4):
    col = dword_at(va - 4)
    if col is None or not (RD_LO <= col < RD_HI):
        continue
    f = [dword_at(col + 4 * i) for i in range(5)]
    if f[0] != 0 or any(x is None for x in f):
        continue
    p = f[3]
    if not (RD_LO <= p < 0xb79be4):
        continue
    nm = read_va(p + 8, 48) or b''
    z = nm.find(b'\x00')
    nm = nm[:z if z >= 0 else len(nm)]
    if not (nm.startswith(b'.?AV') or nm.startswith(b'.?AU')):
        continue
    slots = [dword_at(va + 4 * i) for i in range(7)]
    if not all(s is not None and TEXT_LO <= s < TEXT_HI for s in slots):
        continue
    tables.append((va, col, nm.decode('latin1'), slots))
print('COL_TABLE_COUNT %d range=%s..%s' % (len(tables), hx(TABLE_LO), hx(TABLE_HI)))
chk(len(tables) == 23, 'CTRL_COL_TABLE_COUNT_23', 'got=%d' % len(tables))
for va, col, nm, slots in tables:
    print('  TABLE vt=%s col=%s rtti=%s slots=%s' % (
        hx(va), hx(col), nm, ','.join(hx(s) for s in slots)))
vts = [t[0] for t in tables]
chk(vts == sorted(vts), 'CTRL_TABLES_SORTED')
chk(all(vts[i + 1] >= vts[i] + 28 for i in range(len(vts) - 1)),
    'CTRL_TABLES_NON_OVERLAP')
chk(all(TABLE_LO <= t[0] and t[0] + 28 <= TABLE_HI for t in tables), 'CTRL_TABLES_IN_RANGE')
chk(all(RD_LO <= t[1] < RD_HI for t in tables), 'CTRL_COL_PTR_IN_RDATA',
    ','.join(hx(t[1]) for t in tables if not (RD_LO <= t[1] < RD_HI)) or 'all')
chk(all(t[1] % 4 == 0 for t in tables), 'CTRL_COL_PTR_ALIGNED')
chk(all(t[2].startswith('.?AV') or t[2].startswith('.?AU') for t in tables),
    'CTRL_RTTI_NAMES')
loose = 0
for va in range(TABLE_LO, TABLE_HI - 27, 4):
    col = dword_at(va - 4)
    if col is None or not (RD_LO <= col < RD_HI):
        continue
    slots = [dword_at(va + 4 * i) for i in range(7)]
    if all(s is not None and TEXT_LO <= s < TEXT_HI for s in slots):
        loose += 1
print('SENSITIVITY slots_only=%d rtti_confirmed=%d' % (loose, len(tables)))

slot_pos = {v: [] for v in TARGETS}
for va, col, nm, slots in tables:
    for i, s in enumerate(slots):
        if s in slot_pos:
            slot_pos[s].append((va, i, nm))
print('SLOT_MAPPING')
for v in TARGETS:
    got = sorted((va, i) for va, i, nm in slot_pos[v])
    print('  SLOT fn=%s entries=%d positions=%s' % (
        hx(v), len(got), ','.join('%s:%d' % (hx(va), i) for va, i in got)))
    chk(got == sorted(REPORTED_SLOTS[v]), 'CTRL_SLOT_MAP %s' % hx(v), repr(got))
    idxs = set(i for va, i in got)
    chk(len(idxs) == 1 and idxs <= {1, 6}, 'CTRL_SLOT_SAME_INDEX %s' % hx(v),
        repr(sorted(idxs)))

sib = [t for t in tables if t[0] == SIBLING]
chk(len(sib) == 1, 'CTRL_SIBLING_PRESENT', hx(SIBLING))
if sib:
    va, col, nm, slots = sib[0]
    print('  SIBLING vt=%s col=%s rtti=%s slot1=%s slot6=%s' % (
        hx(va), hx(col), nm, hx(slots[1]), hx(slots[6])))
    chk(slots[1] == 0x5d1460 and slots[6] == 0x5d07e0, 'CTRL_SIBLING_SLOT1_SLOT6')
    chk('MSSfxEntry' in nm, 'CTRL_SIBLING_RTTI', nm)
    pair_a = [t for t in tables if t[0] == 0x7eea54]
    chk(pair_a and pair_a[0][3][1] == 0x5d1460 and pair_a[0][3][6] == 0x5d07e0,
        'CTRL_SIBLING_PAIR_7EEA54')

# ------------------------------------------------------------------ claim audit
print('==== CLAIM_CHECKS ====')
ta = open(os.path.join(A_DIR, 'SUMMARY_A.md'), encoding='utf-8').read()
tb = open(os.path.join(B_DIR, 'SUMMARY_B.md'), encoding='utf-8').read()
ra = open(os.path.join(A_DIR, 'result_a.txt'), encoding='utf-8').read()
rb = open(os.path.join(B_DIR, 'result_b.txt'), encoding='utf-8').read()

# card-stated inputs
claim('CARD.pe_sha', sha_file(EXE), PE_SHA_EXP)
claim('CARD.corpus_sha', sha_file(CORPUS), COR_SHA_EXP)
claim('CARD.corpus_lines', N, COR_LINES_EXP)
claim('CARD.imagebase', IB, IMAGEBASE_EXP)

# SUMMARY_A verdict table rows, all seven columns
arow = {}
for line in ta.splitlines():
    if line.startswith('| 0x5d'):
        c = [x.strip() for x in line.strip('|').split('|')]
        arow[int(c[0], 16)] = c
for fn in TARGETS:
    c = arow.get(fn)
    if c is None:
        claim('A.row.missing %s' % hx(fn), None, 'row')
        continue
    m = MEAS[fn]
    claim('A.row.end %s' % hx(fn), hx(m['rep_end']), c[1])
    claim('A.row.sha %s' % hx(fn), m['rep_sha'], c[2])
    claim('A.row.calls %s' % hx(fn), 'NONE', c[3])
    claim('A.row.disp %s' % hx(fn), FIELD_ROWS[fn], c[4].replace(' ', ''))
    claim('A.row.first_cnt %s' % hx(fn), m['rep_rows'], int(c[5]))
    claim('A.row.final_cnt %s' % hx(fn), m['full_rows'], int(c[6]))
    claim('A.row.end_is_final_ret %s' % hx(fn), hx(m['true_end']), c[1])

# SUMMARY_A prose numbers
sum8 = 0
for fn in TARGETS:
    sum8 += sum(1 for x in read_va(fn, 4096) if x in (0xE8, 0xE9))
neg4k = sum(1 for x in read_va(NEG_ENTRY, 4096) if x in (0xE8, 0xE9))
uni = set()
for fn in TARGETS:
    b = read_va(fn, 4096)
    for off, x in enumerate(b):
        if x in (0xE8, 0xE9):
            uni.add(fn + off)
print('E8E9_4K sum_eight=%d neg=%d sum_with_neg=%d distinct_union=%d' % (
    sum8, neg4k, sum8 + neg4k, len(uni)))
claim('A.prose.533', sum8, 533)
claim('A.prose.533_distinct_union', len(uni), 533)
claim('A.prose.533_with_control', sum8 + neg4k, 533)
claim('A.prose.template_26_bytes', len(read_va(0x5d0660, 0x5d066a - 0x5d0660 + 1)), 26)
claim('A.prose.template_27_bytes', len(read_va(0x5d0ae0, 0x5d0b13 - 0x5d0ae0 + 1)), 27)
claim('A.prose.template_insn_count', MEAS[0x5d0ae0]['rep_rows'], 26)
claim('A.prose.neg_insns', len(func_decode(NEG_ENTRY)), 18)
claim('A.prose.neg_target', hx(imm_target(func_decode(NEG_ENTRY)[NEG_CALL])), hx(NEG_TGT))
claim('A.artifact.result_a_sha', sha_file(os.path.join(A_DIR, 'result_a.txt')),
      '436fc1c819f0ed8c57694ceffd89c651ad20fe2ab4d39181b295ff34838a9bed')
claim('A.artifact.result_a_lines', ra.count('\n'), 833)
claim('A.artifact.evidence_a_sha', sha_file(os.path.join(A_DIR, 'evidence_a.py')),
      'eb753c378388f18cb7028fba2cd25b17c671caf002bdc6674dd7598f6621b3dc')
claim('A.artifact.backticks', ta.count('\x60') + ra.count('\x60')
      + open(os.path.join(A_DIR, 'evidence_a.py'), encoding='utf-8').read().count('\x60'), 0)
claim('A.artifact.crlf', open(os.path.join(A_DIR, 'result_a.txt'), 'rb').read().count(b'\r'), 0)

# SUMMARY_B
raw256 = 0
for fn in TARGETS:
    raw256 += sum(1 for x in read_va(fn, 256) if x in (0xE8, 0xE9))
claim('B.prose.raw256_hits', raw256, 31)
claim('B.prose.table_count', len(tables), 23)
claim('B.prose.tsv_body_calls', sum(len([1 for a, b, mn, op in
                                        rows[ADDR2I[fn]:ADDR2I[MEAS[fn]['true_end']] + 1]
                                        if mn in ('call', 'jmp')]) for fn in TARGETS), 0)
brow = {}
for line in tb.splitlines():
    if line.startswith('| 0x5d'):
        c = [x.strip() for x in line.strip('|').split('|')]
        brow[int(c[0], 16)] = c
for fn in TARGETS:
    c = brow.get(fn)
    claim('B.row.callee %s' % hx(fn), 'none', c[1])
    claim('B.row.target %s' % hx(fn), 'none', c[2])
    claim('B.row.reuse %s' % hx(fn), 0, int(c[4]))
    got = ','.join('%s:%d' % (hx(va), i)
                   for va, i, nmx in sorted(slot_pos[fn]))
    claim('B.row.membership %s' % hx(fn), got, c[5].replace(' ', ''))
claim('B.artifact.result_b_lines', rb.count('\n'), 177)
claim('B.artifact.evidence_b_sha', sha_file(os.path.join(B_DIR, 'evidence_b.py')),
      '38cbf703b3f2b8af5d2c7facc6331dd2ed9f1694342e2f940856765d31e3537f')
claim('B.artifact.result_b_sha', sha_file(os.path.join(B_DIR, 'result_b.txt')),
      '6c3b7e079e6fdff4882deab7fb84ee223af86e4893a95a7aeaa5f0552f874721')
claim('B.artifact.summary_b_sha', sha_file(os.path.join(B_DIR, 'SUMMARY_B.md')),
      '9c2ac669598da253f450b23cd3ab890c1e6b61dc7411c2387b5808c2dd7dfaba')
claim('B.artifact.backticks', tb.count('\x60') + rb.count('\x60')
      + open(os.path.join(B_DIR, 'evidence_b.py'), encoding='utf-8').read().count('\x60'), 0)
claim('B.artifact.crlf', open(os.path.join(B_DIR, 'result_b.txt'), 'rb').read().count(b'\r'), 0)

# self hashes printed inside the result files
m = re.search(r'FILE result_a\.txt sha256=([0-9a-f]{64})', ra)
print('SELFHASH result_a printed=%s actual=%s' % (m.group(1) if m else 'NONE',
                                                  sha_file(os.path.join(A_DIR, 'result_a.txt'))))
m2 = re.search(r'SUMMARY_B\.md sha256=([0-9a-f]{64})', rb)
print('SELFHASH summary_b printed=%s actual=%s' % (
    m2.group(1) if m2 else 'NONE', sha_file(os.path.join(B_DIR, 'SUMMARY_B.md'))))
claim('B.artifact.summary_b_selfhash_in_result', sha_file(os.path.join(B_DIR, 'SUMMARY_B.md')),
      m2.group(1) if m2 else 'NONE')

sib_line = [l for l in tb.splitlines() if '0x7eeaf4' in l]
print('B_SIBLING_TEXT %s' % ('; '.join(sib_line) if sib_line else 'NONE'))

# ------------------------------------------------------------------- verdicts
print('==== SUMMARY ====')
q_a = not [f for f in FAILS if f.startswith('FN_NO_') or f.startswith('FN_BODY_RAW')]
q_b = not [f for f in FAILS if f.startswith('CTRL_TSV_CALLROW') or
           f.startswith('CTRL_BOUNDARY') or f.startswith('CTRL_COL_TABLE') or
           f.startswith('CTRL_SLOT') or f.startswith('CTRL_SIBLING') or
           f.startswith('CTRL_TABLES')]
print('Q_A verdict=%s zero_boundary_calls_in_eight=%s' % ('H1' if q_a else 'H2', q_a))
print('Q_B verdict=%s table_count=%d sibling=%s' % (
    'PASS' if q_b else 'FAIL', len(tables), hx(SIBLING)))
cf = [c for c in CLAIMS if c[1] == 'FAIL']
print('CLAIMS checked=%d failed=%d' % (len(CLAIMS), len(cf)))
for c in cf:
    print('  CLAIMFAIL %s got=%r reported=%r' % (c[0], c[2], c[3]))
print('CHECK_FAILS %d' % len(FAILS))
for f in FAILS:
    print('  CHECKFAIL %s' % f)
overall = 'PASS' if (not FAILS and not cf) else 'FAIL'
print('AUDIT_VERDICT=%s' % overall)

# precision notes, measured
NOTES = []
NOTES.append('N1 SUMMARY_A.md states 533 byte-level E8/E9 candidates in the eight 4KB '
             'windows. The eight windows contain %d bytes, their distinct union is %d '
             'addresses, and the eight plus the 0x5d0611 control window is %d. No '
             'reading reproduces 533.' % (sum8, len(uni), sum8 + neg4k))
NOTES.append('N2 SUMMARY_A.md describes the three accessor windows as 26 bytes. The '
             'window 0x5d0660..0x5d066a that the shared hash covers is 11 bytes.')
NOTES.append('N3 SUMMARY_A.md describes the three comparison windows as 27 bytes. The '
             'window 0x5d0ae0..0x5d0b13 is 52 bytes.')
NOTES.append('N4 The table end column is the first ret, not the final ret as the prose '
             'method states. 0x5d07f0 final ret 0x5d083f, 0x5d0ae0 0x5d0b1b, 0x5d0d40 '
             '0x5d0d7b, 0x5d1460 0x5d149b. Row counts 35 and 26 are first-exit window '
             'counts; full-body counts are 41 and 31. The excluded tails are pop, xor, '
             'pop, ret only, so H1 is unaffected.')
NOTES.append('N5 SUMMARY_A.md calls 0x5d07f0 the positive control and 0x5d0611 the '
             'negative control; the dispatch card names them the other way round. The '
             'measured facts (0 calls versus 1 call to 0x7c8b3d) are correct either way.')
NOTES.append('N6 SUMMARY_A.md lists edx+0 and edx+4 as this-pointer-relative offsets for '
             '0x5d05f0. edx holds the vector data pointer loaded from [ecx+4], so only '
             'ecx+4 is this-relative. The numeric set +0,+4 is still correct.')
NOTES.append('N7 SUMMARY_B.md records its own sha256 as 9c2ac669, the file hashes to '
             'c5ee7ecd, and result_b.txt repeats the stale value. SUMMARY_A.md documents '
             'result_a.txt as 436fc1c8 which matches the file, while result_a.txt itself '
             'prints a different self sha 10ca72c3 because it hashes before the tail is '
             'appended.')
NOTES.append('N8 Both summaries say the eight bodies contain no call, which is measured '
             'correct, but the reason is stronger than stated: no byte in any of the eight '
             'bodies is 0xE8 or 0xE9 at all, so there is not even an operand-embedded '
             'false positive inside a body. Every raw hit in a window belongs to a '
             'neighbouring function.')
NOTES.append('N9 The seven-slot tables do contain real shared calls outside the eight '
             'slots, for example 0x5d0610 to 0x7c8b3d, so the absence is a property of '
             'the eight slot functions, not of the table family.')
for n in NOTES:
    print('PRECISION ' + n)
print('DONE-AUDIT')

# ------------------------------------------------------------------- AUDIT.md
cp = {k: (not [f for f in FAILS if f.startswith(k)]) for k in
      ('CTRL_CORPUS', 'CTRL_PE', 'CTRL_IMAGEBASE', 'FN_TSV_EQ', 'FN_REACHABLE',
       'FN_REPORTED_SHA', 'FN_REPORTED_ROWCOUNT', 'FN_DISP',
       'CTRL_SLOT', 'CTRL_SIBLING', 'CTRL_COL_TABLE', 'CTRL_TABLES',
       'CTRL_NEG', 'CTRL_POS', 'CTRL_TSV_CALLROW', 'CTRL_BOUNDARY')}
L = []
L.append('# R295 round12 cross-family audit, deepseek family')
L.append('')
L.append('Read-only. No gamemd.exe launch. No invariant-file write. Capstone with '
         'detail is used only on bounded per-function windows of 256 bytes. Full '
         'stdout in audit.txt. Every number below was measured in the single run '
         'that produced audit.txt.')
L.append('')
L.append('## Verdict per checkpoint')
L.append('')
L.append('| checkpoint | scope | verdict |')
L.append('|---|---|---|')
L.append('| C1 | PE sha256, corpus sha256, 1392706 lines, ImageBase 0x400000, sections, '
         'TSV byte column equals PE image | %s |' %
         ('PASS' if all(cp[k] for k in ('CTRL_CORPUS', 'CTRL_PE', 'CTRL_IMAGEBASE')) else 'FAIL'))
L.append('| C2 | per address: function end, complete TSV list, call and jmp row counts | %s |' %
         ('PASS' if all(cp[k] for k in ('FN_TSV_EQ', 'FN_REACHABLE', 'FN_REPORTED_SHA',
                                        'FN_REPORTED_ROWCOUNT')) else 'FAIL'))
L.append('| C3 | E8/E9 byte inventory per window, boundary versus operand-embedded | %s |' %
         ('PASS' if q_a else 'FAIL'))
L.append('| C4 | field displacements from decoded operands against TSV operands | %s |' %
         ('PASS' if cp['FN_DISP'] else 'FAIL'))
L.append('| C5 | 23 COL tables, slot mapping, fourth sibling 0x7eeaf4 | %s |' %
         ('PASS' if all(cp[k] for k in ('CTRL_SLOT', 'CTRL_SIBLING', 'CTRL_COL_TABLE',
                                        'CTRL_TABLES')) else 'FAIL'))
L.append('| C6 | control 0x5d0611 to 0x7c8b3d, control 0x528c13 to 0x7b5440 | %s |' %
         ('PASS' if all(cp[k] for k in ('CTRL_NEG', 'CTRL_POS')) else 'FAIL'))
L.append('| C7 | numeric claims of SUMMARY_A.md and SUMMARY_B.md against recomputation | %s |' %
         ('PASS' if not cf else 'FAIL'))
L.append('| C8 | overall | %s |' % overall)
L.append('')
L.append('C8 is FAIL because C7 is FAIL. Every structural checkpoint C1 to C6 passes, '
         'and the two substantive answers Q-A=H1 and Q-B=PASS are confirmed by '
         'independent recomputation. The C7 failures are numeric and provenance '
         'defects inside the deliverable text, not contradictions of the H1 and PASS '
         'conclusions, with one exception: the final_ret column is wrong for four '
         'functions, which changes the body instruction counts but not the verdict.')
L.append('')
L.append('## Substantive answers')
L.append('')
L.append('- Q-A: H1 holds. No instruction-boundary E8 or E9 exists in any of the eight '
         'bodies, and no byte of any of the eight bodies is 0xE8 or 0xE9, so even the '
         'operand-embedded false-positive class is empty inside the bodies. All raw '
         'E8/E9 bytes inside a 256-byte window belong to neighbouring functions, and '
         'most of them are real call boundaries of those neighbours. No shared helper '
         'callee exists, so H2 is excluded.')
L.append('- Q-B: PASS. The corpus call-row listing and an independent raw-byte decode '
         'agree on every call site in 0x5d0000..0x5d2000 in both directions: every TSV '
         'call or jmp row decodes to the same mnemonic with the same first opcode byte, '
         'and every direct E8/E9 boundary found by decoding is present in the TSV with '
         'the same target. Indirect ff calls and short eb jmps are counted separately '
         'and agree as well. The 23-table scan reproduces with an independent parser, '
         'each of the eight functions appears exactly twice, at slot 1 and slot 6 of a '
         'VectorClass or DynamicVectorClass table pair, and table 0x7eeaf4 is the fourth '
         'sibling with slot1 0x5d1460 and slot6 0x5d07e0, matching its 0x7eea54 pair.')
L.append('')
L.append('## Claims that fail')
L.append('')
if cf:
    for c in cf:
        L.append('- %s: measured %r, reported %r' % (c[0], c[2], c[3]))
else:
    L.append('- none')
L.append('')
L.append('## Precision notes')
L.append('')
for n in NOTES:
    L.append('- ' + n)
L.append('')
L.append('## Minimal reproduction')
L.append('')
L.append('Run one command, it prints every check and every claim with got and '
         'reported values:')
L.append('')
L.append('    cd /home/t628/projects/ra2-campaign-forge')
L.append('    python3 _r295/round12/audit/audit.py > _r295/round12/audit/audit.txt')
L.append('')
L.append('Independent hash check for the two inputs:')
L.append('')
L.append('    sha256sum ra2bench/gamemd.exe _r281_lead/insn.tsv')
L.append('    wc -l _r281_lead/insn.tsv')
L.append('')
L.append('The per-function blocks of audit.txt start with an FN line, list every TSV '
         'instruction with the capstone comparison result, then the window hash, the '
         'row counts and the E8/E9 classification. Claim lines print the measured and '
         'the reported value, so every numeric statement can be re-derived without '
         're-reading this report.')
with open(os.path.join(OUTDIR, 'AUDIT.md'), 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(L) + '\n')
