#!/usr/bin/env python3
"""R295 round15 card B: register-indirect in-place slot mutation scan.
Static only. One invocation. No gamemd.exe launch. No whole-text detail
disassembly. No invariant-file writes. No backticks in any output.
"""
import bisect, collections, hashlib, os, re, struct, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_MEM, CS_OP_IMM

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
CORPUS = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
RESULT = os.path.join(HERE, 'result_b.txt')
SUMMARY = os.path.join(HERE, 'SUMMARY_B.md')
PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
COR_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
COR_LINES = 1392706
LO, HI = 0x7ee800, 0x7eec00
TEXT_LO, TEXT_HI = 0x401000, 0x7e1000
OFFS = tuple(range(0, 28, 4))
FAKE = 0x7eeb00
POS_W, POS_T = 0x5cbd8d, 0x7ee938
POS_C, POS_CT = 0x5d0626, 0x7c8b3d
REGSET = {'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp'}
WRITE_MN = {'mov', 'add', 'sub', 'and', 'or', 'xor', 'adc', 'sbb'}
CHECKS = []
LOG = []


def emit(s=''):
    print(s)
    LOG.append(str(s))


def ck(label, cond, detail=''):
    CHECKS.append((label, bool(cond)))
    emit(('%s %s %s' % ('PASS' if cond else 'FAIL', label, detail)).rstrip())


def hx(v):
    return 'NONE' if v is None else '0x%x' % v


def shaf(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


DATA = open(EXE, 'rb').read()
emit('INPUT PE_SHA256 %s' % hashlib.sha256(DATA).hexdigest())
emit('INPUT CORPUS_SHA256 %s' % shaf(CORPUS))
NL = sum(1 for _ in open(CORPUS, 'rb'))
emit('INPUT CORPUS_LINES %d' % NL)
ck('CTRL_PE_SHA256', hashlib.sha256(DATA).hexdigest() == PE_SHA)
ck('CTRL_CORPUS_SHA256', shaf(CORPUS) == COR_SHA)
ck('CTRL_CORPUS_LINES', NL == COR_LINES)

PE = pefile.PE(EXE, fast_load=True)
IB = PE.OPTIONAL_HEADER.ImageBase
SECS = []
for s in PE.sections:
    nm = s.Name.rstrip(b'\x00').decode('ascii', 'replace')
    va = IB + s.VirtualAddress
    SECS.append((nm, va, va + s.Misc_VirtualSize,
                 s.PointerToRawData, s.PointerToRawData + s.SizeOfRawData))


def section_of(va):
    for nm, v0, v1, p0, p1 in SECS:
        if v0 <= va < v1:
            return nm
    return 'NONE'


def rd(va, n):
    for nm, v0, v1, p0, p1 in SECS:
        if v0 <= va < v1:
            off = p0 + (va - v0)
            if off >= p0 and off + n <= p1:
                return DATA[off:off + n]
    return None


def dw(va):
    b = rd(va, 4)
    return struct.unpack('<I', b)[0] if b is not None and len(b) == 4 else None


def td_name(td):
    b = rd(td + 8, 180)
    return b.split(b'\x00')[0].decode('latin1', 'replace') if b else ''


def rtti_result(va):
    slots = [dw(va + 4 * i) for i in range(7)]
    col = dw(va - 4)
    sig = dw(col) if col is not None else None
    cdoff = dw(col + 8) if col is not None else None
    ptd = dw(col + 12) if col is not None else None
    pchd = dw(col + 16) if col is not None else None
    chdsig = dw(pchd) if pchd is not None else None
    name = td_name(ptd) if ptd is not None else ''
    ok = (section_of(col) in ('.rdata', '.data') and sig == 0 and cdoff == 0
          and section_of(ptd) in ('.rdata', '.data')
          and name.startswith(('.?AV', '.?AU')) and name.endswith('@@')
          and section_of(pchd) == '.rdata' and chdsig == 0
          and all(v is not None and TEXT_LO <= v < TEXT_HI for v in slots))
    return slots, col, sig, cdoff, ptd, pchd, chdsig, name, ok


emit('=== STEP1 STRICT TABLE SET ===')
TABLES = []
for va in range(LO, HI, 4):
    r = rtti_result(va)
    if r[8]:
        TABLES.append({'vt': va, 'name': r[7]})
BASES = sorted(t['vt'] for t in TABLES)
for t in TABLES:
    emit('TABLE vt=%s name=%s' % (hx(t['vt']), t['name']))
emit('TABLE_COUNT %d' % len(TABLES))
emit('TABLE_LIST_SHA256 %s' % hashlib.sha256(','.join('%x' % v for v in BASES).encode()).hexdigest())
ck('CTRL_TABLE_COUNT_23', len(TABLES) == 23, str(len(TABLES)))
TARGETS = {t['vt'] + off for t in TABLES for off in OFFS}
emit('SLOT_TARGET_COUNT %d' % len(TARGETS))

BRKT = re.compile(r'\[([^\]]+)\]')
IMM = re.compile(r'^(0x[0-9a-fA-F]+|\-?\d+)$')


def parse_dest(op):
    lhs = op.rsplit(',', 1)[0].strip() if ',' in op else op.strip()
    m = BRKT.search(lhs)
    if not m:
        return None
    inner = m.group(1).strip()
    if re.fullmatch(r'0x[0-9a-fA-F]+', inner):
        return ('abs', int(inner, 16), 0, inner)
    toks = inner.replace('+', ' + ').replace('-', ' - ').split()
    base, disp, sign, idx = None, 0, 1, None
    for tok in toks:
        t = tok.lower()
        if t == '+':
            sign = 1
            continue
        if t == '-':
            sign = -1
            continue
        if '*' in t:
            idx = t
            sign = 1
            continue
        if t in REGSET:
            if base is None:
                base = t
            sign = 1
            continue
        if t.startswith('0x') and re.fullmatch(r'0x[0-9a-fA-F]+', t):
            disp += sign * int(t, 16)
            sign = 1
            continue
        if re.fullmatch(r'\d+', t):
            disp += sign * int(t)
            sign = 1
    if base is None:
        return None
    return ('reg', base, disp, inner)


def rhs_imm(op):
    if ',' not in op:
        return None
    rhs = op.rsplit(',', 1)[1].strip()
    if not IMM.match(rhs):
        return None
    return int(rhs, 16) if rhs.startswith('0x') else int(rhs)


def reg_load(op):
    if ',' not in op:
        return None
    lhs, rhs = [x.strip() for x in op.rsplit(',', 1)]
    if lhs not in REGSET:
        return None
    if re.fullmatch(r'0x[0-9a-fA-F]+', rhs):
        return (lhs, int(rhs, 16))
    m = re.fullmatch(r'\[(0x[0-9a-fA-F]+)\]', rhs)
    if m:
        return (lhs, int(m.group(1), 16))
    return None


emit('=== STEP2/3 SINGLE CORPUS STREAM ===')
rows = {}
addrs = []
ret_addrs = []
callers = collections.defaultdict(list)
step2 = []
writes = []
loads = []
with open(CORPUS, 'r', encoding='utf-8', errors='replace') as fh:
    for line in fh:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        a = int(p[0], 16)
        bs, mn, op = p[1], p[2], p[3].strip()
        rows[a] = (bs, mn, op)
        addrs.append(a)
        if mn.startswith('ret') or mn == 'int3':
            ret_addrs.append(a)
        if mn in ('call', 'jmp') and bs[:2] in ('e8', 'e9'):
            m = IMM.match(op)
            if m:
                callers[int(op, 16)].append(a)
        d = parse_dest(op)
        ri = rhs_imm(op)
        if mn in WRITE_MN and d is not None and d[0] == 'reg' and ri in TARGETS:
            step2.append((a, bs, mn, op, ri, d[1], d[2]))
        if mn in WRITE_MN and d is not None and d[0] == 'reg':
            writes.append((a, d[1], d[2], ri, mn, bs, op))
        if mn in ('mov', 'lea'):
            rl = reg_load(op)
            if rl is not None and rl[1] in TARGETS:
                loads.append((a, rl[0], rl[1], mn, bs, op))
addrs.sort()
emit('CORPUS_ROWS %d RET_BOUNDARIES %d' % (len(rows), len(ret_addrs)))
ck('CTRL_ROWS_LOADED', len(rows) == NL, str(len(rows)))
emit('STEP2_PROVENANCE_CANDIDATES %d' % len(step2))
emit('PROVENANCE_LOADS_IN_TARGETS %d' % len(loads))
for a, bs, mn, op, ri, br, disp in step2:
    emit('CAND addr=%s bytes=%s mnemonic=%s operands=%s imm=%s base=%s disp=%d' % (
        hx(a), bs, mn, op, hx(ri), br, disp))
for a, r, v, mn, bs, op in loads:
    emit('LOAD addr=%s bytes=%s mnemonic=%s operands=%s reg=%s imm=%s' % (
        hx(a), bs, mn, op, r, hx(v)))

starts = set(callers)
for i in range(len(addrs) - 1):
    a = addrs[i]
    if (rows[a][1].startswith('ret') or rows[a][1] == 'int3') and addrs[i + 1] != a + 1:
        starts.add(addrs[i + 1])
starts = sorted(s for s in starts if s in rows)
emit('FN_STARTS_DERIVED %d' % len(starts))


def semantic_body(site):
    si = bisect.bisect_right(starts, site) - 1
    s = starts[si] if si >= 0 else addrs[0]
    j = bisect.bisect_left(addrs, site)
    e = addrs[-1]
    for b in addrs[j:]:
        if b - site > 8192:
            break
        if rows[b][1].startswith('ret') or rows[b][1] == 'int3' or (b > s and b in callers):
            e = b
            break
    return s, e


def chain_scan(load_list, write_list, s, e, targets):
    out = []
    for aL, R, I, mnL, bsL, opL in load_list:
        for aW, Rw, disp, ri, mnW, bsW, opW in write_list:
            if not (aL < aW <= e) or Rw != R:
                continue
            if I + disp in targets:
                out.append((aL, R, I, mnL, bsL, opL, aW, disp, ri, mnW, bsW, opW))
    return out


mutations = []
for aL, R, I, mnL, bsL, opL in loads:
    s, e = semantic_body(aL)
    mutations.extend(chain_scan([(aL, R, I, mnL, bsL, opL)], writes, s, e, TARGETS))
emit('QUALIFYING_MUTATIONS %d' % len(mutations))
for m in mutations:
    aL, R, I, mnL, bsL, opL, aW, disp, ri, mnW, bsW, opW = m
    s, e = semantic_body(aL)
    emit('MUT load=%s %s %s reg=%s base=%s write=%s %s %s eff=%s body=%s..%s' % (
        hx(aL), bsL, mnL, hx(I), R, hx(aW), bsW, opW, hx(I + disp), hx(s), hx(e)))
step2_set = {x[0] for x in step2}
mut_write_set = {m[6] for m in mutations}
emit('MUTATIONS_OUTSIDE_STEP2 %d' % sum(1 for a in mut_write_set if a not in step2_set))

emit('=== STEP4 BOUNDED DETAIL CONFIRMATION ===')
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
detail_addrs = sorted({m[0] for m in mutations} | mut_write_set | {x[0] for x in loads} |
                      {x[0] for x in step2})[:64]
emit('DETAIL_CANDIDATE_ADDRS %d (cap 64, window 16 bytes, detail True only here)' % len(detail_addrs))
detail_info = {}
for a in detail_addrs:
    b = rd(a, 16)
    if b is None:
        continue
    for ins in md.disasm(b, a, 1):
        mem_base = None
        imm = None
        for op in ins.operands:
            if op.type == CS_OP_MEM and op.mem.base:
                mem_base = ins.reg_name(op.mem.base)
            elif op.type == CS_OP_IMM:
                imm = op.imm
        detail_info[a] = (ins.mnemonic, ins.op_str, mem_base, imm, ins.bytes.hex())
detail_ok = True
for m in mutations:
    aL, R, I, mnL, bsL, opL, aW, disp, ri, mnW, bsW, opW = m
    dw_ = detail_info.get(aW)
    ok = dw_ is not None and dw_[2] == R
    detail_ok = detail_ok and ok
    emit('DETAIL_CONFIRM write=%s decoded=%s %s mem_base=%s expect=%s status=%s' % (
        hx(aW), dw_[0] if dw_ else 'NONE', dw_[1] if dw_ else 'NONE',
        dw_[2] if dw_ else 'NONE', R, 'PASS' if ok else 'FAIL'))
ck('CTRL_BOUNDED_DETAIL_REGISTER_MATCH', detail_ok, '%d mutations' % len(mutations))

emit('=== STEP5 RAW BYTE CROSS-CHECK ===')
text_sec = [s for s in SECS if s[0] == '.text']
text_va0, text_raw = text_sec[0][1], DATA[text_sec[0][3]:text_sec[0][4]]
imm_hits = disp_hits = other_hits = total_hits = 0
for T in BASES:
    pat = struct.pack('<I', T)
    idx = text_raw.find(pat)
    while idx >= 0:
        total_hits += 1
        va = text_va0 + idx
        j = bisect.bisect_right(addrs, va) - 1
        cls = 'other'
        if j >= 0:
            a = addrs[j]
            bs, mn, op = rows[a]
            if a <= va < a + len(bytes.fromhex(bs)) and mn in ('mov', 'lea'):
                if re.search(r',\s*0x%x$' % T, op):
                    cls = 'immediate'
                elif re.search(r'\[[^\]]*0x%x' % T, op):
                    cls = 'displacement'
        if cls == 'immediate':
            imm_hits += 1
        elif cls == 'displacement':
            disp_hits += 1
        else:
            other_hits += 1
        idx = text_raw.find(pat, idx + 1)
emit('RAW_LE_TOTAL %d IMMEDIATE_FIELD %d DISPLACEMENT %d OTHER %d' % (
    total_hits, imm_hits, disp_hits, other_hits))

emit('=== STEP6 ROUND13 OVERLAP ===')
r13 = [x for x in step2 if x[4] in set(BASES)]
emit('ROUND13_VALUE_STORES %d' % len(r13))
ck('CTRL_ROUND13_89_REPRODUCED', len(r13) == 89, str(len(r13)))
overlap = sum(1 for x in r13 if x[0] in mut_write_set)
emit('ROUND13_OVERLAP_WITH_MUTATIONS %d' % overlap)

emit('=== STEP7 CONTROLS ===')
pw = rows.get(POS_W)
pw_ok = (pw is not None and pw[1] == 'mov' and parse_dest(pw[2]) is not None
         and parse_dest(pw[2])[0] == 'reg' and rhs_imm(pw[2]) == POS_T)
emit('POS_WRITE addr=%s bytes=%s mnemonic=%s operands=%s reg_dest_detected=%s' % (
    hx(POS_W), pw[0] if pw else 'NONE', pw[1] if pw else 'NONE',
    pw[2] if pw else 'NONE', 'YES' if pw_ok else 'NO'))
ck('CTRL_POS_WRITE_5CBD8D_REG_INDIRECT', pw_ok)
pd = detail_info.get(POS_W)
if pd is None and rd(POS_W, 16):
    for ins in md.disasm(rd(POS_W, 16), POS_W, 1):
        pd = (ins.mnemonic, ins.op_str,
              ins.reg_name(ins.operands[0].mem.base) if ins.operands[0].type == CS_OP_MEM and ins.operands[0].mem.base else None,
              None, ins.bytes.hex())
emit('POS_WRITE_DETAIL %s' % ('%s %s mem_base=%s' % (pd[0], pd[1], pd[2]) if pd else 'NONE'))

syn_loads = [(0x1000, 'eax', POS_T, 'mov', 'b838e97e00', 'mov eax, 0x7ee938')]
syn_writes = [(0x1005, 'eax', 4, POS_T + 4, 'mov', 'c740043ce97e00',
               'mov dword ptr [eax + 4], 0x7ee93c')]
syn = chain_scan(syn_loads, syn_writes, 0x1000, 0x100c, TARGETS)
syn_ok = len(syn) == 1 and syn[0][7] == 4 and syn[0][2] + syn[0][7] == POS_T + 4
emit('POS_SYNTH_CHAIN synthetic_load=mov eax,%s write=mov [eax+4],imm recovered=%d status=%s' % (
    hx(POS_T), len(syn), 'PASS' if syn_ok else 'FAIL'))
ck('CTRL_POS_SYNTHETIC_TABLE_BASE_CHAIN', syn_ok)

pc = rows.get(POS_C)
pc_ok = pc is not None and pc[1] == 'call' and pc[0][:2] == 'e8' and pc[2] == hx(POS_CT)
emit('POS_CALL addr=%s bytes=%s mnemonic=%s operands=%s' % (
    hx(POS_C), pc[0] if pc else 'NONE', pc[1] if pc else 'NONE', pc[2] if pc else 'NONE'))
ck('CTRL_POS_CALL_5D0626_TO_7C8B3D', pc_ok)

fr = rtti_result(FAKE)
fake_cands = sum(1 for x in step2 if x[4] == FAKE)
emit('NEG addr=%s structural=%s tables=%d base_candidates=%d' % (
    hx(FAKE), 'PASS' if fr[8] else 'FAIL', sum(1 for t in TABLES if t['vt'] == FAKE),
    fake_cands))
ck('CTRL_NEG_FAKE_RTTI_FAILS', not fr[8])
ck('CTRL_NEG_FAKE_ZERO_CANDIDATES', fake_cands == 0, str(fake_cands))

emit('=== STEP8 VERDICT ===')
emit('CANDIDATE_SITES %d QUALIFYING_MUTATIONS %d' % (len(step2), len(mutations)))
emit('H1 at least one register-indirect in-place slot mutation with table base provenance in one ret-bounded body')
emit('H2 no instruction qualifies and controls pass')
emit('H3 ambiguous or a control fails')
ok_all = all(ok for _, ok in CHECKS)
verdict = 'H1' if (ok_all and len(mutations) > 0) else ('H2' if ok_all else 'H3')
emit('MUTATE_VERDICT %s' % verdict)
emit('FAILED_CHECKS %d' % sum(1 for _, ok in CHECKS if not ok))

open(RESULT, 'w', encoding='utf-8', newline='\n').write('\n'.join(LOG) + '\n')
S = []
P = S.append
P('# R295 round15 card B summary: register-indirect in-place slot mutation scan')
P('')
P('MUTATE_VERDICT=%s' % verdict)
P('')
P('Static only. One run. No gamemd.exe launch, no whole-text detail disassembly,')
P('no invariant-file writes, no backticks. Reproduce: python3 _r295/round15/b/evidence_b.py')
P('')
P('## Measured numbers')
P('')
P('- PE sha256 %s' % hashlib.sha256(DATA).hexdigest())
P('- Corpus sha256 %s, lines %d' % (shaf(CORPUS), NL))
P('- Strict tables %d; table-list sha256 %s' % (
    len(TABLES), hashlib.sha256(','.join('%x' % v for v in BASES).encode()).hexdigest()))
P('- Slot targets %d' % len(TARGETS))
P('- Step2 provenance candidate sites %d' % len(step2))
P('- Provenance loads into targets %d' % len(loads))
P('- Qualifying mutations %d' % len(mutations))
P('- Mutations outside step2 set %d' % sum(1 for a in mut_write_set if a not in step2_set))
P('- Raw LE table bytes in .text %d: immediate %d, displacement %d, other %d' % (
    total_hits, imm_hits, disp_hits, other_hits))
P('- Round13 value stores %d; overlap with mutations %d' % (len(r13), overlap))
P('- Failed checks %d' % sum(1 for _, ok in CHECKS if not ok))
P('')
P('## Candidate list (address, bytes, mnemonic, operands, immediate, base, disp)')
P('')
if step2:
    P('| addr | bytes | mnemonic | operands | imm | base | disp |')
    P('|---|---|---|---|---|---|---|')
    for a, bs, mn, op, ri, br, disp in sorted(step2):
        P('| %s | %s | %s | %s | %s | %s | %d |' % (
            hx(a), bs, mn, op, hx(ri), br, disp))
else:
    P('No write instruction has a bracketed register destination with an immediate value equal to a table address or slot target.')
P('')
P('## Bounded detail confirmation')
P('')
P('%d candidate addresses decoded with detail True in 16-byte windows.' % len(detail_addrs))
for m in mutations:
    aL, R, I, mnL, bsL, opL, aW, disp, ri, mnW, bsW, opW = m
    d = detail_info.get(aW)
    P('write %s bytes %s %s %s mem_base=%s expect=%s' % (
        hx(aW), bsW, mnW, opW, d[2] if d else 'NONE', R))
if not mutations:
    P('No mutation chain exists, so no write register required confirmation.')
P('')
P('## Controls')
P('')
P('Positive write 0x5cbd8d: %s (%s).' % (
    'PASS' if pw_ok else 'FAIL', '%s %s' % (pw[1], pw[2]) if pw else 'NONE'))
P('Synthetic table-base chain 0x7ee938 plus mov [eax+4]: %s.' % ('PASS' if syn_ok else 'FAIL'))
P('Positive call 0x5d0626 to 0x7c8b3d: %s.' % ('PASS' if pc_ok else 'FAIL'))
P('Negative 0x7eeb00: RTTI %s, base candidates %d.' % ('FAIL as expected' if not fr[8] else 'UNEXPECTED PASS', fake_cands))
P('')
P('## Interpretation')
P('')
if verdict == 'H2':
    P('H2: no decoded instruction writes into a table slot through a register-indirect destination whose base register carries table base provenance in the same ret-bounded body. The 89 round13 stores remain out-of-line vt pointer stores into object fields; overlap with mutations is 0.')
elif verdict == 'H1':
    P('H1: at least one register-indirect in-place slot mutation with table base provenance was confirmed.')
else:
    P('H3: one or more controls failed or evidence was ambiguous.')
P('')
P('## Artifacts')
P('')
P('- evidence_b.py one-shot script; result_b.txt full stdout; SUMMARY_B.md this file.')
open(SUMMARY, 'w', encoding='utf-8', newline='\n').write('\n'.join(S) + '\n')
print('SHA256 evidence_b.py %s' % shaf(os.path.abspath(__file__)))
print('SHA256 result_b.txt %s' % shaf(RESULT))
print('SHA256 SUMMARY_B.md %s' % shaf(SUMMARY))
print('FINAL_CHECKS %d FAILED_CHECKS %d' % (
    len(CHECKS), sum(1 for _, ok in CHECKS if not ok)))
print('EVIDENCE_B_DONE')
sys.exit(0 if ok_all else 1)
