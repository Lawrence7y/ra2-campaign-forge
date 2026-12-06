#!/usr/bin/env python3
"""R300a lead rule-D recompute. Single streaming pass over insn.tsv; small PE seeks only.
No whole-.text detail disassembly, no dynamic sampling. Positive and negative controls included.
"""
import hashlib, re, struct, collections, sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = ROOT + '/_r281_lead/insn.tsv'
PE = ROOT + '/ra2bench/gamemd.exe'
EXP_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXP_ROWS = 1392706
IMAGE_BASE = 0x400000

def sha_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

out = []
def emit(s=''):
    out.append(str(s))

def hx(v):
    return '0x%x' % v

# --- PE small reads ---
def pe_bytes(va, n):
    off = va - IMAGE_BASE
    with open(PE, 'rb') as f:
        f.seek(off)
        return f.read(n)

def slots(va, n):
    b = pe_bytes(va, n * 4)
    return [struct.unpack_from('<I', b, i * 4)[0] for i in range(n)]

tsv_sha = sha_file(TSV)
pe_sha = sha_file(PE)
emit('TSV_SHA256 ' + tsv_sha)
emit('TSV_SHA256_EXPECTED ' + EXP_TSV)
emit('TSV_SHA256_OK ' + str(tsv_sha == EXP_TSV).lower())
emit('PE_SHA256 ' + pe_sha)
emit('PE_SHA256_EXPECTED ' + EXP_PE)
emit('PE_SHA256_OK ' + str(pe_sha == EXP_PE).lower())

TARGETS = {0x499cc9: 'W_A', 0x499da9: 'W_B', 0x45eb78: 'W_C', 0x45eb9a: 'W_D',
           0x7bbaf0: 'DISPATCH_78', 0x535cf0: 'DISPATCH_10'}
VT_REFS = ('0x7e5b88', '0x7e5ba0', '0x7e2104', '0x7e2070')
DIRECT_TARGETS = {0x499cc0, 0x499da0}

rows_total = 0
prev_va = -1
monotonic = True
window = collections.deque(maxlen=200)
windows = {}
rows_by_addr = {}
writer_rows = {}
vt_ref_counts = collections.Counter()
vt_ref_rows = collections.defaultdict(list)
direct_refs = collections.defaultdict(list)
call_78_count = 0
jmp_10_count = 0
call_78_rows = []
jmp_10_rows = []
ret_before_C = None
ret_between_CD = []
ret_after_D = None
global_store_rows = []

op_direct_call = re.compile(r'^call\s+0x([0-9a-f]+)$', re.I)
op_direct_jmp = re.compile(r'^jmp\s+0x([0-9a-f]+)$', re.I)

with open(TSV, errors='replace') as f:
    for line in f:
        raw = line.rstrip('\n')
        parts = raw.split('\t', 3)
        if len(parts) < 4:
            continue
        va = int(parts[0], 16)
        byt = parts[1]
        mn = parts[2]
        op = parts[3]
        rows_total += 1
        if va < prev_va:
            monotonic = False
        prev_va = va
        entry = (va, raw, byt, mn, op)
        window.append(entry)
        if va in TARGETS:
            windows[va] = list(window)
        if va in TARGETS or va in DIRECT_TARGETS or va in (0x499cc0, 0x499da0, 0x7e5b88, 0x7e5ba0):
            rows_by_addr[va] = entry
        if va in (0x499cc9, 0x499da9, 0x45eb78, 0x45eb9a):
            writer_rows[va] = entry
        low = op.lower()
        for vt in VT_REFS:
            if vt in low:
                vt_ref_counts[vt] += 1
                if len(vt_ref_rows[vt]) < 20:
                    vt_ref_rows[vt].append((raw, mn))
        m = op_direct_call.match(op.strip()) or op_direct_jmp.match(op.strip())
        if m:
            t = int(m.group(1), 16)
            if t in DIRECT_TARGETS:
                direct_refs[t].append(raw)
        if mn.lower() == 'call' and low == 'dword ptr [eax + 0x78]':
            call_78_count += 1
            call_78_rows.append(raw)
        if mn.lower() == 'jmp' and low == 'dword ptr [eax + 0x10]':
            jmp_10_count += 1
            jmp_10_rows.append(raw)
        if 0x45e900 <= va <= 0x45ec00 and mn.lower() == 'ret':
            if va < 0x45eb78:
                ret_before_C = va
            elif 0x45eb78 < va < 0x45eb9a:
                ret_between_CD.append(va)
            elif va > 0x45eb9a and ret_after_D is None:
                ret_after_D = va
        if 0x45e900 <= va <= 0x45ec00 and '0x89ddc0' in low:
            global_store_rows.append(raw)

emit('TSV_ROWS ' + str(rows_total))
emit('TSV_ROWS_EXPECTED ' + str(EXP_ROWS))
emit('TSV_ROWS_OK ' + str(rows_total == EXP_ROWS).lower())
emit('TSV_MONOTONIC ' + str(monotonic).lower())

# P1: writer rows and function-body ret boundaries
emit('')
emit('=== P1 writer rows ===')
for va in (0x499cc9, 0x499da9, 0x45eb78, 0x45eb9a):
    r = writer_rows.get(va)
    emit('WRITER ' + hx(va) + ' ' + (r[1] if r else 'NOT_FOUND'))
emit('W_A_EXPECTED_BYTES c706885b7e00 GOT ' + (writer_rows[0x499cc9][2] if 0x499cc9 in writer_rows else 'NA'))
emit('W_B_EXPECTED_BYTES c706a05b7e00 GOT ' + (writer_rows[0x499da9][2] if 0x499da9 in writer_rows else 'NA'))
emit('W_C_EXPECTED_BYTES c70604217e00 GOT ' + (writer_rows[0x45eb78][2] if 0x45eb78 in writer_rows else 'NA'))
emit('W_D_EXPECTED_BYTES c70670207e00 GOT ' + (writer_rows[0x45eb9a][2] if 0x45eb9a in writer_rows else 'NA'))
for va in sorted(windows):
    emit('--- CONTEXT ' + hx(va) + ' ' + TARGETS[va])
    for e in windows[va]:
        emit('  ' + e[1])

# P2/P3: vtable slots and self-referential initializer
emit('')
emit('=== P2/P3 vtable blocks ===')
for va in (0x7e5b88, 0x7e5ba0, 0x7e2104, 0x7e2070):
    b = pe_bytes(va, 16)
    s4 = slots(va, 4)
    emit('VT ' + hx(va) + ' BYTES ' + b.hex() + ' SLOTS4 ' + ' '.join(hx(x) for x in s4))
    emit('VT ' + hx(va) + ' NEG1 ' + pe_bytes(va + 1, 16).hex())
vt_a = slots(0x7e5b88, 4)
vt_b = slots(0x7e5ba0, 4)
vt_c = slots(0x7e2104, 8)
vt_d = slots(0x7e2070, 8)
emit('VT_A_B_DIFFER ' + str(b''.join(struct.pack('<I', x) for x in vt_a) != b''.join(struct.pack('<I', x) for x in vt_b)).lower())
emit('VT_C_D_DIFFER ' + str(b''.join(struct.pack('<I', x) for x in vt_c) != b''.join(struct.pack('<I', x) for x in vt_d)).lower())
emit('VT_A_SLOT0_EQ_499CC0 ' + str(vt_a[0] == 0x499cc0).lower())
emit('VT_B_SLOT0_EQ_499DA0 ' + str(vt_b[0] == 0x499da0).lower())
emit('VT_C_SLOT0_EQ_4115A0 ' + str(vt_c[0] == 0x4115a0).lower())
emit('VT_C_SLOT1_EQ_7BBAF0 ' + str(vt_c[1] == 0x7bbaf0).lower())
inst_a = rows_by_addr.get(0x499cc0)
inst_b = rows_by_addr.get(0x499da0)
inst_c = rows_by_addr.get(0x4115a0)
emit('SLOT0_A_BODY ' + (inst_a[1] if inst_a else 'NOT_COLLECTED'))
emit('SLOT0_B_BODY ' + (inst_b[1] if inst_b else 'NOT_COLLECTED'))
emit('SLOT0_C_BODY ' + (inst_c[1] if inst_c else 'NOT_COLLECTED'))

# P4: same function for C and D
emit('')
emit('=== P4 C/D function boundary ===')
emit('RET_BEFORE_C ' + (hx(ret_before_C) if ret_before_C else 'NONE'))
emit('RET_BETWEEN_C_D ' + (','.join(hx(x) for x in ret_between_CD) if ret_between_CD else 'NONE'))
emit('RET_AFTER_D ' + (hx(ret_after_D) if ret_after_D else 'NONE'))
emit('SAME_FUNCTION_C_D ' + str(ret_before_C is not None and not ret_between_CD and ret_after_D is not None).lower())
emit('GLOBAL_STORE_ROWS ' + str(len(global_store_rows)))
for r in global_store_rows:
    emit('  ' + r)

# P5/P6: vtable refs and dispatch counts
emit('')
emit('=== P5/P6 refs and dispatch ===')
for vt in VT_REFS:
    emit('REF ' + vt + ' COUNT ' + str(vt_ref_counts[vt]))
    for r, mn in vt_ref_rows[vt][:6]:
        emit('  ' + r)
for t in sorted(DIRECT_TARGETS):
    emit('DIRECT_REF ' + hx(t) + ' COUNT ' + str(len(direct_refs[t])))
    for r in direct_refs[t][:10]:
        emit('  ' + r)
emit('CALL_DWORD_PTR_EAX_78_COUNT ' + str(call_78_count))
for r in call_78_rows[:6]:
    emit('  ' + r)
emit('JMP_DWORD_PTR_EAX_10_COUNT ' + str(jmp_10_count))
for r in jmp_10_rows[:6]:
    emit('  ' + r)

# P7: PE anchors at writer rows
emit('')
emit('=== P7 PE writer anchors ===')
for va in (0x499cc9, 0x499da9, 0x45eb78, 0x45eb9a, 0x7bbaf0, 0x535cf0, 0x7e2104, 0x7e2070):
    b = pe_bytes(va, 16)
    row = writer_rows.get(va) or rows_by_addr.get(va)
    ok = bool(row and row[2].lower() == b[:len(row[2])].hex())
    emit('ANCHOR ' + hx(va) + ' PE ' + b.hex() + ' TSV ' + (row[2] if row else 'NA') + ' MATCH ' + str(ok).lower()
         + ' NEG_DIFF ' + str(b != pe_bytes(va + 1, 16)).lower())

# Positive/negative control summary
emit('')
emit('=== CONTROL SUMMARY ===')
exp_writers = {
    0x499cc9: 'c706885b7e00', 0x499da9: 'c706a05b7e00',
    0x45eb78: 'c70604217e00', 0x45eb9a: 'c70670207e00',
}
p_writer = all(writer_rows.get(a) and writer_rows[a][2].lower() == e for a, e in exp_writers.items())
p_slots = vt_a[0] == 0x499cc0 and vt_b[0] == 0x499da0 and vt_c[0] == 0x4115a0 and vt_c[1] == 0x7bbaf0
p_diff = vt_a != vt_b and vt_c != vt_d
p_func = ret_before_C is not None and not ret_between_CD and ret_after_D is not None
n_pe = all(pe_bytes(a, 16) != pe_bytes(a + 1, 16) for a in list(exp_writers) + [0x7e2104, 0x7e2070])
emit('POS_WRITERS_ALL_MATCH ' + str(p_writer).lower())
emit('POS_SLOT_VALUES_MATCH ' + str(p_slots).lower())
emit('POS_VTABLE_BLOCKS_DIFFER ' + str(p_diff).lower())
emit('POS_CD_ONE_FUNCTION ' + str(p_func).lower())
emit('NEG_PE_PLUS1_ALL_DIFFER ' + str(n_pe).lower())
emit('POS_HASHES_OK ' + str(tsv_sha == EXP_TSV and pe_sha == EXP_PE and rows_total == EXP_ROWS).lower())

result = '\n'.join(out) + '\n'
open(ROOT + '/_r300a/lead/lead_recompute_out.txt', 'w', newline='\n').write(result)
print('LEAD_RECOMPUTE_LINES', len(out))
print('LEAD_RECOMPUTE_SHA256', hashlib.sha256(result.encode()).hexdigest())
print(result)
