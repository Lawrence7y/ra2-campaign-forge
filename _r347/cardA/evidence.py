#!/usr/bin/env python3
# S347 R347 Card A evidence collector: one bounded TSV streaming pass, one bounded PE pass.
import hashlib, os, re, sys

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
PE  = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
OUT = '/home/t628/projects/ra2-campaign-forge/_r347/cardA/result.txt'
EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE  = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_ROWS = 1392706
CALLERS = [0x7c947e, 0x7c9484, 0x7c948d]
BODY_CTX = [0x7c946e, 0x7c94bb]
TARGETS = [0x7cd9f5, 0x7cda56]
FAKE_TARGETS = [t + 1 for t in TARGETS]
TRACKED = [0xb78b88, 0xb78b90, 0xb78b98]
# Prior-round known vtable-like pointer ranges (from docs/RE_COORDINATION.md etc.).
# Also accept generic .rdata-resident pointer-like dwords 0x400000..0x7fffff conservatively
# and report both strict-prior-range hits and generic-imm hits separately.
PRIOR_VTABLES = [
    (0x7F3FBC, 0x7F3FF0, 'SuperClass vtables / docs RE_COORDINATION'),
    (0x7E5000, 0x7EA000, 'docs L1_RENDER_ARCHITECTURE vtable cluster'),
]

lines = []
def emit(s=''):
    lines.append(str(s))

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            b = f.read(1 << 20)
            if not b: break
            h.update(b)
    return h.hexdigest()

def disasm_one(rva, size, data):
    """Decode one instruction from PE raw bytes; return (asm_str, bytes_hex)."""
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    # Always decode at absolute VA so relative operands resolve; base 0x400000.
    for insn in md.disasm(data, 0x400000 + rva):
        return '%s %s' % (insn.mnemonic, insn.op_str), bytes(insn.bytes).hex()
    return '<UNDECODED>', data[:1].hex()

# ---- hashes (hash pass is separate from TSV/PE structural passes, bounded) ----
tsv_hash = sha256(TSV)
pe_hash  = sha256(PE)
emit('=== SECTION 1: HASHES AND CORPUS META ===')
emit('TSV_PATH %s' % TSV)
emit('TSV_SHA256 %s EXPECTED %s MATCH %s' % (tsv_hash, EXPECT_TSV, tsv_hash == EXPECT_TSV))
emit('PE_PATH %s' % PE)
emit('PE_SHA256 %s EXPECTED %s MATCH %s' % (pe_hash, EXPECT_PE, pe_hash == EXPECT_PE))

# ---- PE pass (once) ----
import pefile
pe = pefile.PE(PE, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase
emit('PE_IMAGE_BASE 0x%x' % IMAGE_BASE)
for sec in pe.sections:
    emit('PE_SECTION %s VA 0x%x VIRT 0x%x RAWPTR 0x%x RAWSZ 0x%x' % (
        sec.Name.decode('latin1').rstrip('\x00'), sec.VirtualAddress,
        sec.Misc_VirtualSize, sec.PointerToRawData, sec.SizeOfRawData))

IAT = {}  # va -> (dll, func, hint)
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode('latin1')
    for imp in entry.imports:
        name = imp.name.decode('latin1') if imp.name else '<ORDINAL_%d>' % imp.ordinal
        IAT[imp.address] = (dll, name, imp.hint)
emit('PE_IMPORT_SLOTS %d' % len(IAT))

def pe_bytes(va, size):
    rva = va - IMAGE_BASE
    return pe.get_data(rva, size)

def pe_disasm(va, max_bytes=32):
    rva = va - IMAGE_BASE
    raw = pe_bytes(va, max_bytes)
    if raw is None or len(raw) == 0:
        return '<NO_BYTES>', ''
    asm, bh = disasm_one(rva, len(raw), raw)
    return asm, bh

# ---- TSV streaming pass (once): collect exact rows for callers/targets/bodies and E8 edges ----
emit('')
emit('=== SECTION 2: CALLER ROWS AND E8 DECODE ===')
# Map bodies by ret bounds established from contiguous TSV addresses.
# We first collect only needed rows in one pass and derive bounds from them.
WANT_ADDRS = set(CALLERS + BODY_CTX + TARGETS)
# Body windows (wide enough; ret bounds verified by streamed ret rows).
WIN_LO, WIN_HI = 0x7cd900, 0x7cda70
CAPTURE = set()
for a in range(WIN_LO, WIN_HI + 1):
    CAPTURE.add(a)
for a in [0x7c9460, 0x7c946e, 0x7c9470, 0x7c947e, 0x7c9484, 0x7c948d, 0x7c94bb, 0x7c94bc]:
    CAPTURE.add(a)

captured = {}
caller_hits = {a: [] for a in CALLERS + BODY_CTX}
e8_edges = {t: [] for t in TARGETS + FAKE_TARGETS}
physical_lines = 0
parse_failures = 0
row_count = 0

with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for line in f:
        physical_lines += 1
        raw = line.rstrip('\n')
        parts = raw.split('\t')
        if len(parts) < 4:
            parse_failures += 1
            continue
        try:
            a = int(parts[0], 16)
        except ValueError:
            parse_failures += 1
            continue
        row_count += 1
        rec = (parts[1], parts[2], parts[3])  # bytes, mnemonic, operands
        if a in CAPTURE:
            captured.setdefault(a, []).append(rec)
        if a in caller_hits:
            caller_hits[a].append(rec)
        b = parts[1]
        mn = parts[2]
        op = parts[3]
        if mn == 'call' and len(b) >= 10 and b.startswith('e8') and re.fullmatch(r'[0-9a-fA-F]+', b):
            try:
                rel = int.from_bytes(bytes.fromhex(b[2:10]), 'little', signed=False)
                if rel & 0x80000000: rel -= 0x100000000
                tgt = (a + 5 + rel) & 0xffffffff
            except ValueError:
                continue
            for key in e8_edges:
                if tgt == key:
                    e8_edges[key].append((a, b, mn, op, tgt))

emit('TSV_PHYSICAL_LINES %d' % physical_lines)
emit('TSV_PARSED_ROWS %d EXPECTED %d MATCH %s' % (row_count, EXPECT_ROWS, row_count == EXPECT_ROWS))
emit('TSV_PARSE_FAILURES %d' % parse_failures)

# Helper: get one row (must be unique) or report duplicate/missing.
def one_row(a):
    rs = captured.get(a, [])
    if len(rs) != 1:
        return None, len(rs)
    return rs[0], 1

emit('')
emit('=== CALLER AND CONTEXT ROWS ===')
caller_ok = True
for a in CALLERS + BODY_CTX:
    rs = caller_hits.get(a, [])
    emit('ROW 0x%x COUNT %d' % (a, len(rs)))
    for b, mn, op in rs:
        emit('  BYTES %s MNEMONIC %s OPERANDS %s' % (b, mn, op))
        if len(rs) != 1:
            caller_ok = False
# Assert caller bytes equal PE bytes, and decode E8 targets.
emit('')
emit('CALLER_E8_DECODE_AND_PE_CROSSCHECK')
for a in CALLERS + BODY_CTX:
    rs = caller_hits.get(a, [])
    if len(rs) != 1:
        emit('  0x%x COUNT %d => CONTROL FAIL' % (a, len(rs)))
        caller_ok = False
        continue
    b, mn, op = rs[0]
    pe_asm, pe_b = pe_disasm(a, max(10, len(b) // 2))
    pe_match = pe_b.startswith(b) or b.startswith(pe_b)
    if not pe_match:
        caller_ok = False
    emit('  0x%x TSV_BYTES %s PE_BYTES_PREFIX %s PE_ASM %s BYTE_MATCH %s' % (a, b, pe_b, pe_asm, pe_match))
    if mn == 'call' and b.startswith('e8') and len(b) >= 10:
        rel = int.from_bytes(bytes.fromhex(b[2:10]), 'little', signed=False)
        if rel & 0x80000000: rel -= 0x100000000
        tgt = (a + 5 + rel) & 0xffffffff
        emit('  0x%x DECODED_E8_TARGET 0x%x EXPECTED_CONTEXT %s' % (
            a, tgt, tgt in (TARGETS + [0x7cfb13, 0x7c9430])))
    else:
        emit('  0x%x NOT_E8' % a)
emit('CONTROL_CALLER_ROWS_UNIQUE %s' % caller_ok)

# ---- Derive ret-bounded bodies from captured rows ----
def body_rows(entry):
    lo = None
    for a in range(entry, WIN_LO - 1, -1):
        rs = captured.get(a, [])
        if rs and rs[0][1] == 'ret':
            lo = a + 1
            break
    hi = None
    for a in range(entry, WIN_HI + 1):
        rs = captured.get(a, [])
        if rs and rs[0][1] == 'ret':
            hi = a
            break
    if lo is None or hi is None or lo > entry or hi < entry:
        return None, None, None
    out = [(a, captured[a][0]) for a in range(lo, hi + 1) if a in captured and len(captured[a]) == 1]
    return lo, hi, out

bodies = {}
for t in TARGETS:
    lo, hi, rows = body_rows(t)
    bodies[t] = (lo, hi, rows)

emit('')
emit('=== SECTION 3: RET-BOUNDED BODIES ===')
for t in TARGETS:
    lo, hi, rows = bodies[t]
    if rows is None:
        emit('BODY 0x%x UNRESOLVED' % t)
        continue
    emit('BODY 0x%x START 0x%x END 0x%x ROW_COUNT %d FIRST_IS_ENTRY %s LAST_IS_RET %s' % (
        t, lo, hi, len(rows), rows[0][0] == t, rows[-1][1][1] == 'ret'))
    emit('BODY_PRECEDING_RET 0x%x' % (lo - 1))
    for a, (b, mn, op) in rows:
        emit('  INS 0x%x %s %s %s' % (a, b, mn, op))
    emit('BODY_FINAL_RET 0x%x %s %s' % (rows[-1][0], rows[-1][1][0], rows[-1][1][1]))

# ---- IAT calls, tracked globals, vtable immediates, PE crosscheck ----
emit('')
emit('=== SECTION 4: IAT CALLS / TRACKED GLOBALS / VTABLE IMMEDIATES ===')
for t in TARGETS:
    lo, hi, rows = bodies[t]
    if rows is None: continue
    emit('BODY 0x%x IAT_CALLS' % t)
    iat_calls = []
    for a, (b, mn, op) in rows:
        if mn == 'call':
            m = re.search(r'\[(0x[0-9a-fA-F]+)\]', op)
            if m and 'ptr' in op:
                slot = int(m.group(1), 16)
                info = IAT.get(slot)
                if info:
                    iat_calls.append((a, b, slot, info))
                    emit('  IAT_CALL 0x%x BYTES %s SLOT 0x%x DLL %s FUNC %s HINT %d' % (
                        a, b, slot, info[0], info[1], info[2]))
                else:
                    emit('  IAT_CALL 0x%x BYTES %s SLOT 0x%x NOT_IN_IMPORT_TABLE' % (a, b, slot))
    if not iat_calls:
        emit('  ZERO')
    emit('BODY 0x%x IAT_COUNT %d' % (t, len(iat_calls)))

    emit('BODY 0x%x TRACKED_GLOBALS' % t)
    tcount = 0
    for a, (b, mn, op) in rows:
        for g in TRACKED:
            if re.search(r'0x%08x' % g, op) or re.search(r'0x%x' % g, op):
                # classify by mnemonic and operand order
                write = False
                if mn in ('mov', 'movzx', 'movsx', 'add', 'sub', 'and', 'or', 'xor', 'inc', 'dec', 'cmp', 'test'):
                    first = op.split(',')[0]
                    if re.search(r'\[[^]]*0x%x' % g, first) and mn not in ('cmp', 'test'):
                        write = True
                emit('  GLOBAL 0x%x REF 0x%x %s %s BYTES %s CLASS %s' % (
                    t, a, mn, op, b, 'WRITE' if write else 'READ'))
                tcount += 1
    emit('  COUNT %d' % tcount)

    emit('BODY 0x%x VTABLE_IMMEDIATES' % t)
    imm_hits = 0
    imm_writes = 0
    for a, (b, mn, op) in rows:
        for m in re.finditer(r'0x([0-9a-fA-F]{6,8})', op):
            v = int(m.group(1), 16)
            prior = [tag for s, e, tag in PRIOR_VTABLES if s <= v <= e]
            if prior:
                imm_hits += 1
                first = op.split(',')[0]
                is_write = mn in ('mov', 'movabs') and re.search(r'\[[^]]+\]', first)
                if is_write: imm_writes += 1
                emit('  IMM 0x%x VALUE 0x%x PRIOR %s WRITE %s MNEMONIC %s OPERANDS %s' % (
                    a, v, ','.join(prior), is_write, mn, op))
    emit('  COUNT %d WRITES %d' % (imm_hits, imm_writes))

# PE byte agreement at body entries and final rets
emit('')
emit('=== PE/TSV BYTE CROSSCHECK AT BODY ENTRIES AND RETS ===')
for t in TARGETS:
    lo, hi, rows = bodies[t]
    for a in [t, hi]:
        rs = captured.get(a, [])
        if not rs:
            emit('  0x%x MISSING' % a); continue
        tsv_b = rs[0][0]
        pe_asm, pe_b = pe_disasm(a, max(10, len(tsv_b) // 2))
        ok = pe_b.startswith(tsv_b) or tsv_b.startswith(pe_b)
        emit('  0x%x TSV %s PE %s MATCH %s PE_ASM %s' % (a, tsv_b, pe_b, ok, pe_asm))

# ---- E8 entry edges ----
emit('')
emit('=== SECTION 5: E8 ENTRY EDGES ===')
for t in TARGETS:
    eds = e8_edges[t]
    emit('ENTRY 0x%x EDGE_COUNT %d' % (t, len(eds)))
    for a, b, mn, op, tgt in eds:
        emit('  EDGE SRC 0x%x BYTES %s TARGET 0x%x' % (a, b, tgt))
    if not eds: emit('  ZERO')
for t in FAKE_TARGETS:
    eds = e8_edges[t]
    emit('FAKE_ENTRY 0x%x EDGE_COUNT %d' % (t, len(eds)))
    for a, b, mn, op, tgt in eds:
        emit('  EDGE SRC 0x%x BYTES %s TARGET 0x%x' % (a, b, tgt))
    if not eds: emit('  ZERO')

# ---- controls ----
emit('')
emit('=== SECTION 6: CONTROLS ===')
emit('CTRL_HASH_TSV %s' % (tsv_hash == EXPECT_TSV))
emit('CTRL_HASH_PE %s' % (pe_hash == EXPECT_PE))
emit('CTRL_ROWS %s' % (row_count == EXPECT_ROWS))
emit('CTRL_CALLER_ROWS_UNIQUE %s' % caller_ok)
emit('CTRL_IMAGE_BASE_0x400000 %s' % (IMAGE_BASE == 0x400000))
emit('CTRL_FAKE_TARGET_ZERO %s' % all(len(e8_edges[f]) == 0 for f in FAKE_TARGETS))
emit('CTRL_BODY_ENTRIES_ARE_PUSH_EBP %s' % all(captured.get(t, [('', '', '')])[0][0] == '55' for t in TARGETS))
emit('CTRL_END')
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(lines) + '\n')
print('WROTE %s lines=%d' % (OUT, len(lines)))
