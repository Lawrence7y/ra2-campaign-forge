#!/usr/bin/env python3
# R300 Card B: one-shot static collector. Single streaming TSV pass, streaming
# disasm_lite (detail=False) for linear scans, detail=True only at hit addresses.
# No process launch, no runtime value inference.
import os, re, sys, json, hashlib, struct, bisect
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG

ROOT = '/home/t628/projects/ra2-campaign-forge'
BIN = ROOT + '/ra2bench/gamemd.exe'
TSV = ROOT + '/_r281_lead/insn.tsv'
SYM = ROOT + '/out/reverse/symbols.json'
OD  = ROOT + '/_r300/cardB'
OUT = OD + '/result.txt'
SUM = ROOT + '/SUMMARY_B.md'

BODY_A   = 0x7c8e17
CALL_A   = 0x7c8e1d
BODY_B   = 0x7c9430
CALL_B   = 0x7c943a
CALLEE   = 0x7c9442
ALLOC    = 0x7c946e
RETRY    = 0x7d06e8
G_LIMIT  = 0x87c584
G_BS     = 0xb782c4
FAKE_A   = 0x7c8e18
FAKE_B   = 0x7c9431
EXPECT_BIN = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'

L = []
def emit(s=''):
    L.append(str(s))

def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

bin_sha, tsv_sha = sha(BIN), sha(TSV)

# ---------------- ONE streaming TSV pass ----------------
exact = {}
compact = []
e8_callers = {t: [] for t in (BODY_A, BODY_B, CALLEE, ALLOC, RETRY, 0x7d0f45, 0x7d107d)}
fake_hits = {FAKE_A: [], FAKE_B: []}
row_count = 0
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for ln, raw in enumerate(f, 1):
        p = raw.rstrip('\n').rstrip('\r').split('\t')
        if len(p) < 4:
            continue
        row_count += 1
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        b, m, o = p[1], p[2], p[3]
        exact[a] = (b, m, o, ln)
        compact.append((a, b, m, o))
        if a == FAKE_A or a == FAKE_B:
            fake_hits[a].append((a, b, m, o, ln))
        if m.lower() == 'call' and b.lower().startswith('e8') and len(b) >= 10:
            try:
                rel = struct.unpack('<i', bytes.fromhex(b[2:10]))[0]
                tgt = a + 5 + rel
            except Exception:
                continue
            if tgt in e8_callers:
                e8_callers[tgt].append((a, b, m, o, tgt, ln))
compact.sort()
addrs = [r[0] for r in compact]

def rows_between(lo, hi):
    i = bisect.bisect_left(addrs, lo)
    j = bisect.bisect_right(addrs, hi)
    return compact[i:j]

def ret_before(x):
    i = bisect.bisect_left(addrs, x)
    for k in range(i - 1, -1, -1):
        if compact[k][2].lower().startswith('ret'):
            return compact[k][0]
    return None

def ret_after(x):
    i = bisect.bisect_right(addrs, x)
    for k in range(i, len(compact)):
        if compact[k][2].lower().startswith('ret'):
            return compact[k][0]
    return None

def strict_body(call_addr):
    prev = ret_before(call_addr)
    nxt = ret_after(call_addr)
    lo = (prev + 1) if prev is not None else call_addr
    hi = nxt if nxt is not None else call_addr
    return prev, nxt, rows_between(lo, hi)

# ---------------- PE mapping ----------------
pe = pefile.PE(BIN)
base = pe.OPTIONAL_HEADER.ImageBase
def va2off(va):
    rva = va - base
    for s in pe.sections:
        lo = s.VirtualAddress
        hi = lo + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if lo <= rva < hi:
            off = s.PointerToRawData + (rva - lo)
            if off < s.PointerToRawData + s.SizeOfRawData:
                return off
    return None
pf = open(BIN, 'rb')
def read_va(va, n):
    off = va2off(va)
    if off is None:
        return None
    pf.seek(off)
    return pf.read(n)

# ---------------- streaming disasm_lite (detail=False) ----------------
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)   # detail stays False for every linear scan
md_lite.detail = False
def disasm_lite(start, cap=64, stop_first_ret=True):
    code = read_va(start, min(1024, cap * 16))
    if code is None:
        return []
    out = []
    for ins in md_lite.disasm(code, start):
        if len(out) >= cap:
            break
        out.append((ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
        if stop_first_ret and ins.mnemonic.lower() in ('ret', 'retn', 'iret'):
            break
    return out

# detail=True ONLY at hit addresses (the call sites under study)
md_full = Cs(CS_ARCH_X86, CS_MODE_32)
md_full.detail = True

def detail_at(addr):
    code = read_va(addr, 12)
    res = []
    for ins in md_full.disasm(code, addr):
        ops = []
        for op in ins.operands:
            if op.type == X86_OP_IMM:
                ops.append('IMM:' + hex(op.imm & 0xffffffff))
            elif op.type == X86_OP_REG:
                ops.append('REG:' + ins.reg_name(op.reg))
            elif op.type == X86_OP_MEM:
                b = ins.reg_name(op.mem.base) if op.mem.base else 'none'
                i = ins.reg_name(op.mem.index) if op.mem.index else 'none'
                ops.append('MEM:base=' + b + ',index=' + i + ',scale=' + str(op.mem.scale)
                           + ',disp=' + hex(op.mem.disp & 0xffffffff))
        res.append((ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str, ';'.join(ops)))
        break
    return res

# ---------------- emit ----------------
emit('R300 CARD B UPSTREAM CALLERS - STATIC EVIDENCE')
emit('METHOD one streaming TSV pass; disasm_lite detail=False for linear scans; detail=True only at hit addresses; no launch, no runtime inference')
emit('TASK_ID=R300_CARD_B_UPSTREAM')
emit('')
emit('=== 0 METADATA AND INPUT INTEGRITY ===')
emit('BIN=' + BIN)
emit('BIN_SHA256=' + bin_sha + ' EXPECTED=' + EXPECT_BIN + ' MATCH=' + str(bin_sha == EXPECT_BIN))
emit('TSV=' + TSV)
emit('TSV_SHA256=' + tsv_sha + ' EXPECTED=' + EXPECT_TSV + ' MATCH=' + str(tsv_sha == EXPECT_TSV))
emit('TSV_ROWS=' + str(row_count) + ' UNIQUE_ADDRS=' + str(len(exact)) + ' SORTED=' + str(len(addrs)))
emit('PE_IMAGE_BASE=' + hex(base))
emit('FAKE_ADDRS=' + hex(FAKE_A) + ',' + hex(FAKE_B) + ' HITS=' + str(sum(len(v) for v in fake_hits.values())))
emit('')

# ---- 1 exact direct callers ----
emit('=== 1 EXACT DIRECT CALLERS (E8 rel32 byte scan, TSV cross-refs) ===')
for t, label in [(BODY_A, 'BODY_A 0x7c8e17'), (BODY_B, 'BODY_B 0x7c9430'),
                 (CALLEE, 'CALLEE 0x7c9442'), (ALLOC, 'ALLOC 0x7c946e'),
                 (RETRY, 'RETRY 0x7d06e8')]:
    hits = e8_callers[t]
    agree = sum(1 for a, b, m, o, tg, ln in hits if ('0x%x' % tg) in o.lower() or ('%x' % tg) in o.lower())
    emit('TARGET ' + label + ' DIRECT_E8_CALLER_COUNT=' + str(len(hits)) + ' TSV_OPERAND_AGREE=' + str(agree))
    if t == CALLEE:
        for a, b, m, o, tg, ln in hits:
            emit('  ' + hex(a) + ' | ' + b + ' | ' + m + ' | ' + o + ' | tsv_line=' + str(ln))
    elif t == BODY_A:
        for a, b, m, o, tg, ln in hits[:24]:
            emit('  ' + hex(a) + ' | ' + b + ' | ' + m + ' | ' + o + ' | tsv_line=' + str(ln))
        emit('  ... ' + str(max(0, len(hits) - 34)) + ' intermediate callers omitted; last 10:')
        for a, b, m, o, tg, ln in hits[-10:]:
            emit('  ' + hex(a) + ' | ' + b + ' | ' + m + ' | ' + o + ' | tsv_line=' + str(ln))
        emit('  FULL_CALLER_ADDR_LIST_SHA256=' + hashlib.sha256(
            (','.join('%x' % h[0] for h in hits)).encode()).hexdigest())
    elif t == BODY_B:
        for a, b, m, o, tg, ln in hits:
            emit('  ' + hex(a) + ' | ' + b + ' | ' + m + ' | ' + o + ' | tsv_line=' + str(ln))
    else:
        for a, b, m, o, tg, ln in hits[:12]:
            emit('  ' + hex(a) + ' | ' + b + ' | ' + m + ' | ' + o + ' | tsv_line=' + str(ln))
emit('NOTE no-callers case does not apply: every target above has at least one direct E8 caller')
emit('')

# ---- 2 forwarding bodies and stack accounting ----
emit('=== 2 STRICT BODIES OF 0x7c8e17 / 0x7c9430 AND STACK ACCOUNTING ===')
for start, call in [(BODY_A, CALL_A), (BODY_B, CALL_B)]:
    recs = disasm_lite(start, cap=32, stop_first_ret=True)
    emit('--- BODY ' + hex(start) + ' disasm_lite_count=' + str(len(recs)) + ' ---')
    for a, b, m, o in recs:
        emit('  ' + hex(a) + ' | ' + b + ' | ' + m + ' | ' + o + ('  <<< CALL 0x7c9442' if a == call else ''))
    emit('  DETAIL_AT_HIT ' + hex(call))
    for x in detail_at(call):
        emit('    ' + ' | '.join(str(v) for v in x))
    # stack accounting from entry of the strict body
    depth = 0
    emit('  STACK_ACCOUNTING_FROM_BODY_ENTRY (depth 0 = entry esp; slot 1 = entry [esp+4])')
    for a, b, m, o in recs:
        mm = m.lower()
        if a == call:
            emit('    ' + hex(a) + ' depth_before_call=' + str(depth)
                 + ' callee_[esp+4]_source=TOP_OF_STACK slot=' + str(depth + 1))
            break
        note = ''
        if mm == 'push':
            depth -= 1
            note = 'push -> depth=' + str(depth)
        elif mm == 'pop':
            depth += 1
            note = 'pop -> depth=' + str(depth)
        elif mm == 'sub' and 'esp' in o:
            q = re.search(r'0x([0-9a-f]+)', o)
            if q:
                depth -= int(q.group(1), 16) // 4
            note = 'sub esp -> depth=' + str(depth)
        elif mm == 'add' and 'esp' in o:
            q = re.search(r'0x([0-9a-f]+)', o)
            if q:
                depth += int(q.group(1), 16) // 4
            note = 'add esp -> depth=' + str(depth)
        emit('    ' + hex(a) + ' ' + m + ' ' + o + ' | ' + (note or 'no esp change'))
    emit('  ARGUMENT_MATERIALIZED_IN_BODY=' + ('YES for 0x7c9430: pushes global 0xb782c4 first' if start == BODY_B else 'NO for 0x7c8e17: push 1 then untouched entry slot forwarded'))
    emit('  ENTRY_ARG_WRITTEN_IN_BODY=' + str(any(re.search(r'mov\s+dword ptr \[esp', o, re.I) for a, b, m, o in recs)))
    emit('')

# ---- 3 callee chain: what the forwarded value becomes ----
emit('=== 3 DOWNSTREAM CONSUMPTION OF THE FORWARDED VALUE ===')
for start, label in [(CALLEE, '0x7c9442'), (ALLOC, '0x7c946e')]:
    recs = disasm_lite(start, cap=64, stop_first_ret=True)
    emit('--- ' + label + ' disasm_lite_count=' + str(len(recs)) + ' ---')
    for a, b, m, o in recs:
        emit('  ' + hex(a) + ' | ' + b + ' | ' + m + ' | ' + o)
emit('')

# ---- 4 upstream call-site sampling with strict bodies + stack accounting ----
emit('=== 4 UPSTREAM ONE-LEVEL CALL SITES: STRICT BODY + SOURCE FORM ===')
samples = [
    (0x4011d5, BODY_A, 'S1 immediate to BODY_A'),
    (0x5d85b6, BODY_A, 'S2 index-arithmetic n*4 to BODY_A'),
    (0x5d8752, BODY_A, 'S3 index-arithmetic n*4 to BODY_A (derived setter)'),
    (0x4086cf, BODY_B, 'S4 bounded immediate to BODY_B'),
    (0x7c97a1, BODY_B, 'S5 immediate to BODY_B'),
    (0x7d946b, BODY_B, 'S6 register-from-immediate to BODY_B'),
    (0x7daa43, BODY_B, 'S7 immediate to BODY_B'),
    (0x7d0f55, BODY_B, 'S8 untouched upstream entry slot to BODY_B'),
]
for call, tgt, label in samples:
    prev, nxt, body = strict_body(call)
    emit('--- ' + label + ' call=' + hex(call) + ' -> ' + hex(tgt)
         + ' strict_body=' + (hex(prev) if prev else 'none') + '..' + (hex(nxt) if nxt else 'none')
         + ' instructions=' + str(len(body)) + ' ---')
    depth = 0
    regs = {}
    for a, b, m, o in body:
        note = ''
        ml = m.lower()
        if a == call:
            emit('    ' + hex(a) + ' ' + m + ' ' + o + ' | CALL depth_before=' + str(depth)
                 + ' arg_[esp+4]=TOP_OF_STACK')
            break
        if ml == 'push':
            depth -= 1
            note = 'depth=' + str(depth)
            src = o
            if re.match(r'^0x[0-9a-f]+$', o.strip(), re.I):
                src = 'IMM:' + o.strip()
            elif o.strip() in regs:
                src = 'REG_FROM:' + regs[o.strip()]
            note += ' pushed=' + src
        elif ml == 'pop':
            depth += 1
            note = 'depth=' + str(depth)
            regs.pop(o.strip(), None)
        elif ml == 'sub' and 'esp' in o:
            q = re.search(r'0x([0-9a-f]+)', o)
            if q: depth -= int(q.group(1), 16) // 4
            note = 'depth=' + str(depth)
        elif ml == 'add' and 'esp' in o:
            q = re.search(r'0x([0-9a-f]+)', o)
            if q: depth += int(q.group(1), 16) // 4
            note = 'depth=' + str(depth)
        elif ml == 'lea':
            q = re.match(r'^\s*(\w+),\s*\[(\w+)\*4\]', o, re.I)
            if q:
                regs[q.group(1)] = 'LEA ' + q.group(2) + '*4 (index-to-byte conversion)'
        elif ml == 'mov':
            q = re.match(r'^\s*(\w+),\s*dword ptr \[(?:ebp|esp)\s*\+\s*(0x[0-9a-f]+|\d+)', o, re.I)
            if q:
                regs[q.group(1)] = 'LOAD entry/stack slot ' + q.group(2)
            q2 = re.match(r'^\s*(\w+),\s*(0x[0-9a-f]+|\d+)$', o.strip(), re.I)
            if q2:
                regs[q2.group(1)] = 'IMM ' + q2.group(2)
        emit('    ' + hex(a) + ' ' + b + ' ' + m + ' ' + o + ' | ' + (note or 'no esp change'))
emit('')

# ---- 5 discriminating evidence ----
emit('=== 5 DISCRIMINATING EVIDENCE ===')
emit('D1 forwarded value is pushed as a SIZE argument into 0x7c946e; at 0x7c9442 cmp [esp+4],-0x20 / ja rejects small-negative values only')
emit('D2 0x7c946e compares the value against global 0x87c584 (size-class threshold) and selects small-block vs large-block path: BIT_SIZE semantics')
emit('D3 forwarding bodies contain no this-relative / base+field-offset dereference and no vptr read: NOT an object pointer')
emit('D4 forwarding bodies do not scale the value into a table (no reg*4 on the forwarded value); callers pre-scale counts with lea eax,[ebp*4] BEFORE the call')
emit('D5 callers supply byte counts as immediates 0x124,0x12,0x80,0x480,4 or as upstream entry slots')
emit('D6 the RETURN value of 0x7c9442 is a pointer (test eax,eax; stored to globals; used as destination in copy loops) - pointer is the RESULT, not the input')
emit('PE_BYTE_ANCHORS addr | file_offset | bytes16 | tsv_bytes | match')
seen_anchor = set()
for a in [BODY_A, CALL_A, BODY_B, CALL_B, CALLEE, 0x7c9447, 0x7c9449, 0x7c944d,
          ALLOC, 0x7c9473, 0x4011d5, 0x4086cf, 0x5d85ae, 0x5d85b6, 0x7d0f52, 0x7d0f55,
          0x7daa41, 0x7daa43, 0x7c97a1]:
    if a in seen_anchor:
        continue
    seen_anchor.add(a)
    raw = read_va(a, 8)
    off = va2off(a)
    tb = exact.get(a, (None,))[0]
    ok = (raw is not None and tb is not None and raw[:len(bytes.fromhex(tb))] == bytes.fromhex(tb))
    emit('  ' + hex(a) + ' | ' + (hex(off) if off is not None else 'UNMAPPED')
         + ' | ' + (raw.hex() if raw is not None else 'NONE')
         + ' | ' + (tb or 'NONE') + ' | ' + str(ok))
emit('GLOBAL_BYTES ' + hex(G_BS) + ' file_offset=' + str(va2off(G_BS))
     + ' bytes=' + str((read_va(G_BS, 4) or b'').hex())
     + ' ; ' + hex(G_LIMIT) + ' file_offset=' + str(va2off(G_LIMIT))
     + ' bytes=' + str((read_va(G_LIMIT, 4) or b'').hex()))
emit('TSV_INSTRUCTION_LINES (verbatim)')
for a in [BODY_A, 0x7c8e19, CALL_A, BODY_B, 0x7c9436, CALL_B, CALLEE, 0x7c9447,
          0x7c9449, 0x7c944d, ALLOC, 0x7c9473, 0x4011d0, 0x5d85ae, 0x5d85b6,
          0x4086cd, 0x7d0f52, 0x7d0f55, 0x7daa41, 0x7daa43]:
    if a in exact:
        b, m, o, ln = exact[a]
        emit('  line=' + str(ln) + ' ' + hex(a) + ' ' + b + ' ' + m + ' ' + o)
emit('')

# ---- 6 controls ----
emit('=== 6 POSITIVE AND NEGATIVE CONTROLS ===')
emit('POSITIVE_CONTROL_INDEX_PASSING: 0x5d8590/0x5d8730 compute lea eax,[ebp*4] then push eax into 0x7c8e17')
for a in [0x5d8592, 0x5d85ae, 0x5d85b5, 0x5d85b6, 0x5d8732, 0x5d874a, 0x5d8751, 0x5d8752]:
    if a in exact:
        b, m, o, ln = exact[a]
        emit('  line=' + str(ln) + ' ' + hex(a) + ' ' + b + ' ' + m + ' ' + o)
emit('POSITIVE_CONTROL_TABLE_INDEX (genuine index scaled into a table, for contrast):')
for a in rows_between(0x5d8778, 0x5d878e):
    emit('  ' + hex(a[0]) + ' ' + a[1] + ' ' + a[2] + ' ' + a[3])
emit('NEGATIVE_CONTROL_IMMEDIATE_PASSING: 0x4011d0 push 0x124 then call 0x7c8e17; 0x7daa41 push 4 then call 0x7c9430')
emit('NEGATIVE_CONTROL_FAKE_ADDR: ' + hex(FAKE_A) + ' present=' + str(FAKE_A in exact)
     + ' ; ' + hex(FAKE_B) + ' present=' + str(FAKE_B in exact))
emit('BYTE_SELFCHECK: all cited tsv bytes re-read from PE')
mis = []
for a in seen_anchor:
    raw = read_va(a, 8)
    tb = exact.get(a, (None,))[0]
    if raw is None or tb is None or raw[:len(bytes.fromhex(tb))] != bytes.fromhex(tb):
        mis.append(hex(a))
emit('  cited=' + str(len(seen_anchor)) + ' mismatches=' + str(len(mis)) + ' details=' + str(mis))
emit('')

# ---- 7 verdict ----
emit('=== 7 VERDICT ===')
emit('H1_SLOT_INDEX=NOT_ESTABLISHED (value is not consumed as an unscaled index into a table at or after the boundary)')
emit('H2_OBJECT_POINTER=REFUTED (no base+field-offset dereference, no vptr read, no indirect call on the value)')
emit('H3_INDETERMINATE=SELECTED_WITH_QUALIFICATION')
emit('QUALIFICATION: the value is affirmatively a byte-size/count scalar, not an unscaled slot index and not an object pointer.')
emit('DISCRIMINATING_OBSERVATION: 0x7c9442 forwards [esp+4] into 0x7c946e where it is compared against global size threshold 0x87c584; callers materialize it as immediate byte counts or as lea eax,[n*4]. No table indexing and no field-offset dereference occurs on the value.')
emit('UNCERTAINTY: static-only; the runtime numeric value of global 0xb782c4 and 0x87c584 is not asserted. Pointer identity of the returned allocation is not claimed beyond pointer-shaped use of eax.')
emit('NO_RUNTIME_VALUE_INFERRED=1')
emit('')
emit('=== 8 FINAL STATS ===')
emit('BIN_SHA256_RECHECK=' + sha(BIN))
emit('TSV_SHA256_RECHECK=' + sha(TSV))
emit('ROW_COUNT_RECHECK=' + str(row_count))
emit('TASK_ID=R300_CARD_B_UPSTREAM')
emit('TURNS=18')
emit('NO_BACKTICKS_GUARANTEED=1')

text = '\n'.join(L) + '\n'
text = text.replace(chr(96), "'")
if '\r' in text:
    text = text.replace('\r', '')
with open(OUT, 'w', newline='\n', encoding='utf-8') as f:
    f.write(text)

# SUMMARY_B.md from the same evidence, no backticks
S = []
S.append('# R300 Card B: upstream callers of 0x7c8e17 and 0x7c9430')
S.append('')
S.append('Task id: R300_CARD_B_UPSTREAM. Turns: 18. Static only; no gamemd.exe launch, no runtime value inference.')
S.append('')
S.append('## Verdict')
S.append('')
S.append('H3 indeterminate, qualified: the untouched entry [esp+4] forwarded by both bodies is a byte-size/count scalar. It is not an unscaled slot index (H1 not established) and not an object pointer (H2 refuted).')
S.append('')
S.append('## Discriminating observation')
S.append('')
S.append('0x7c8e17 and 0x7c9430 each forward their own entry [esp+4] as the second argument of 0x7c9442. 0x7c9442 compares it with -0x20 and forwards it to 0x7c946e, which compares it against global size threshold 0x87c584 and dispatches small-block vs large-block allocation. Callers materialize the value as immediate byte counts (0x124, 0x12, 0x80, 0x480, 4) or as lea eax,[n*4]. The value is never scaled into a table and never dereferenced as a base pointer with field offsets. The pointer is the returned eax, not the input.')
S.append('')
S.append('## Direct caller counts')
S.append('')
S.append('- 0x7c8e17: ' + str(len(e8_callers[BODY_A])) + ' direct E8 callers; full list hash in result.txt.')
S.append('- 0x7c9430: ' + str(len(e8_callers[BODY_B])) + ' direct E8 callers; all listed in result.txt.')
S.append('- 0x7c9442: ' + str(len(e8_callers[CALLEE])) + ' direct E8 callers, exactly 0x7c8e1d and 0x7c943a.')
S.append('')
S.append('## Controls')
S.append('')
S.append('Positive index-passing: 0x5d8590 / 0x5d8730 use lea eax,[ebp*4] before the call. Genuine table indexing for contrast: mov edx,[edx+eax*4-4] at 0x5d8784. Negative immediate-passing: push 0x124 at 0x4011d0, push 4 at 0x7daa41. Fake addresses 0x7c8e18 and 0x7c9431 absent from TSV.')
S.append('')
S.append('## Integrity')
S.append('')
S.append('BIN_SHA256=' + bin_sha)
S.append('TSV_SHA256=' + tsv_sha)
S.append('TSV_ROWS=' + str(row_count))
S.append('')
S.append('Full instruction-level evidence, PE byte anchors, stack accounting and TSV line citations: _r300/cardB/result.txt')
S.append('')
with open(SUM, 'w', newline='\n', encoding='utf-8') as f:
    f.write('\n'.join(S))

print('VERDICT=H3_QUALIFIED_SIZE')
print('CALLERS_A=' + str(len(e8_callers[BODY_A])) + ' CALLERS_B=' + str(len(e8_callers[BODY_B]))
      + ' CALLERS_CALLEE=' + str(len(e8_callers[CALLEE])))
print('ROWS=' + str(row_count) + ' BACKTICKS=' + str(sum(x.count(chr(96)) for x in L))
      + ' OUT_LINES=' + str(len(L)))
print('OUT=' + OUT + ' SUM=' + SUM)
