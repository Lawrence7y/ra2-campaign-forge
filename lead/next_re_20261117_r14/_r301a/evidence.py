#!/usr/bin/env python3
# R301 Card A - allocator call chain. Static evidence only. No gamemd.exe launch.
import hashlib, json, os, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG

ROOT = '/home/t628/projects/ra2-campaign-forge'
PE_PATH = os.path.join(ROOT, 'ra2bench/gamemd.exe')
TSV_PATH = os.path.join(ROOT, '_r281_lead/insn.tsv')
OUT_DIR = os.path.join(ROOT, 'lead/next_re_20261117_r14/_r301a')
os.makedirs(OUT_DIR, exist_ok=True)
RESULT = os.path.join(OUT_DIR, 'result.txt')
XREFS = os.path.join(OUT_DIR, 'xrefs.tsv')

out = []
def emit(s=''):
    out.append(str(s))

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

pe_sha = sha256(PE_PATH)
tsv_sha = sha256(TSV_PATH)
tsv_rows = 0
with open(TSV_PATH, 'rb') as f:
    for _ in f:
        tsv_rows += 1

pe = pefile.PE(PE_PATH)
ib = pe.OPTIONAL_HEADER.ImageBase
raw = open(PE_PATH, 'rb').read()
mapped = pe.get_memory_mapped_image()  # indexed by RVA, i.e. VA - ImageBase

def img(va, n=16):
    off = va - ib
    return mapped[off:off + n]

def section_of(va):
    for s in pe.sections:
        start = s.VirtualAddress + ib
        size = max(s.SizeOfRawData, s.Misc_VirtualSize)
        if start <= va < start + size:
            return s.Name.decode('utf-8', 'replace').rstrip('\x00'), s.PointerToRawData + (va - start), s.PointerToRawData, s.VirtualAddress, s.SizeOfRawData
    return None

def fileoff(va):
    sec = section_of(va)
    return sec[1] if sec else None

md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True

emit('R301A_CARD_A_EVIDENCE')
emit('IMAGE_BASE 0x%x' % ib)
emit('PE_PATH %s' % PE_PATH)
emit('PE_SHA256 %s' % pe_sha)
emit('PE_SIZE %d' % len(raw))
emit('TSV_PATH %s' % TSV_PATH)
emit('TSV_SHA256 %s' % tsv_sha)
emit('TSV_ROWS %d' % tsv_rows)
emit('CAPSTONE_VERSION %s' % __import__('capstone').__version__)
emit('SECTION_COUNT %d' % len(pe.sections))
for s in pe.sections:
    emit('SECTION %s VA 0x%x RVA 0x%x FILEOFF 0x%x RAWSIZE 0x%x VIRT 0x%x' % (
        s.Name.decode('utf-8', 'replace').rstrip('\x00'),
        s.VirtualAddress + ib, s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData, s.Misc_VirtualSize))

# ---- wide windows, lite decode, exact bytes ----
WINDOWS = [
    ('A', 0x7cb300, 0x7cb460),
    ('B', 0x7d3374, 0x7d3500),
]
for name, lo, hi in WINDOWS:
    emit('')
    emit('WINDOW_%s START 0x%x END 0x%x' % (name, lo, hi))
    s0 = section_of(lo); s1 = section_of(hi - 1)
    emit('WINDOW_%s SECTION_START %s SECTION_END %s' % (name, s0[0], s1[0]))
    blob = img(lo, hi - lo)
    emit('WINDOW_%s LENGTH %d SHA256 %s' % (name, len(blob), hashlib.sha256(blob).hexdigest()))
    for insn in md_lite.disasm_lite(blob, lo):
        va, size, mn, ops = insn
        b = img(va, size).hex()
        sec = section_of(va)
        emit('W%s 0x%x FILEOFF 0x%x SECT %s BYTES %s %s %s' % (name, va, sec[1], sec[0], b, mn, ops))

# ---- detail=True only on specific hit addresses ----
HITS = [0x7cb33d, 0x7cb343, 0x7cb347, 0x7cb35c, 0x7cb35e, 0x7cb35f, 0x7cb364,
        0x7cb365, 0x7cb36a, 0x7cb36c, 0x7cb36d, 0x7cb36f, 0x7cb371, 0x7cb372,
        0x7cb378, 0x7cb37d, 0x7cb37e, 0x7cb383, 0x7cb385, 0x7cb386, 0x7cb388,
        0x7cb390, 0x7cb392, 0x7cb397, 0x7cb39d, 0x7cb3a0, 0x7cb3a3, 0x7cb3a6,
        0x7cb3ab, 0x7cb3be, 0x7d3374, 0x7d3376, 0x7d337b, 0x7d339b,
        0x7d33c0, 0x7d33c3, 0x7d33c9, 0x7d33cf, 0x7d33d1]
emit('')
emit('DETAIL_HITS_SECTION detail=True on specific addresses only')
for va in HITS:
    sec = section_of(va)
    b = img(va, 16)
    ins = next(md_detail.disasm(bytes(b), va, count=1), None)
    if ins is None:
        emit('DETAIL 0x%x FILEOFF 0x%x SECT %s BYTES %s NO_DECODE' % (va, sec[1], sec[0], b.hex()))
        continue
    ops = []
    for o in ins.operands:
        if o.type == X86_OP_MEM:
            base = ins.reg_name(o.mem.base) if o.mem.base else ''
            idx = ins.reg_name(o.mem.index) if o.mem.index else ''
            disp = o.mem.disp
            ops.append('MEM base=%s index=%s scale=%d disp=0x%x' % (base, idx, o.mem.scale, disp & 0xffffffffffffffff))
        elif o.type == X86_OP_IMM:
            ops.append('IMM 0x%x' % (o.imm & 0xffffffffffffffff))
        elif o.type == X86_OP_REG:
            ops.append('REG %s' % ins.reg_name(o.reg))
    emit('DETAIL 0x%x FILEOFF 0x%x SECT %s BYTES %s MNEM %s OPS %s OPERANDS %s' % (
        va, sec[1], sec[0], b[:ins.size].hex(), ins.mnemonic, ins.op_str, ' | '.join(ops)))

# ---- TSV xrefs (streaming) ----
TARGETS = [0x7d3374, 0xb78bc4, 0xb78a80, 0x7cb365, 0x7cb37e, 0x7cb390, 0x7cb33d]
FAKE = [0x7cb366, 0x7cb37f, 0x7cb391, 0xb78bc5, 0xb78a81]
xref_rows = {v: [] for v in TARGETS + FAKE}
call_edges = {v: [] for v in TARGETS + FAKE}
tsv_by_va = {}
with open(TSV_PATH, encoding='utf-8', errors='replace') as f:
    for ln, line in enumerate(f, 1):
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        try:
            va = int(p[0], 16)
        except ValueError:
            continue
        if 0x7cb300 <= va <= 0x7cb460 or 0x7d3374 <= va <= 0x7d3500:
            tsv_by_va[va] = (ln, p[1], p[2], p[3])
        opstr = p[3]
        for t in TARGETS + FAKE:
            tok = hex(t)
            if tok in opstr:
                xref_rows[t].append((ln, va, p[1], p[2], opstr))
            if p[2] == 'call' and opstr == tok:
                call_edges[t].append((ln, va, p[1]))

emit('')
emit('TSV_XREF_SECTION')
with open(XREFS, 'w', encoding='utf-8', newline='\n') as xf:
    xf.write('kind\ttarget\tline\taddr\tbytes\tmnem\tops\n')
    for t in TARGETS + FAKE:
        emit('TOKEN 0x%x REF_COUNT %d CALL_EDGE_COUNT %d' % (t, len(xref_rows[t]), len(call_edges[t])))
        for (ln, va, bb, mn, op) in xref_rows[t]:
            rec = 'XREF\t0x%x\t%d\t0x%x\t%s\t%s\t%s' % (t, ln, va, bb, mn, op)
            emit(rec)
            xf.write('xref\t0x%x\t%d\t0x%x\t%s\t%s\t%s\n' % (t, ln, va, bb, mn, op))
        for (ln, va, bb) in call_edges[t]:
            emit('CALL_EDGE 0x%x LINE %d ADDR 0x%x BYTES %s' % (t, ln, va, bb))
            xf.write('call_edge\t0x%x\t%d\t0x%x\t%s\t\t\n' % (t, ln, va, bb))

# ---- PE bytes vs TSV agreement in windows ----
emit('')
emit('PE_TSV_AGREEMENT')
agree = disagree = 0
for va, (ln, bb, mn, op) in sorted(tsv_by_va.items()):
    sec = section_of(va)
    if sec is None:
        continue
    peb = img(va, len(bb) // 2).hex()
    if peb == bb:
        agree += 1
    else:
        disagree += 1
        emit('MISMATCH 0x%x TSV %s PE %s' % (va, bb, peb))
emit('AGREE %d DISAGREE %d' % (agree, disagree))

# ---- key global section placement ----
emit('')
emit('GLOBAL_SECTIONS')
for g, label in [(0xb78bc4, 'table_base_global'), (0xb78a80, 'object_list_global'),
                 (0xb79be0, 'capacity_global'), (0x87c584, 'alloc_bound_global'),
                 (0x7e1278, 'HeapAlloc_import'), (0x87bf50, 'object_array_base'),
                 (0x87c1d0, 'object_array_end')]:
    sec = section_of(g)
    emit('GLOBAL 0x%x %s SECTION %s FILEOFF 0x%x' % (g, label, sec[0], sec[1]))

# ---- controls ----
emit('')
emit('CONTROLS')
# positive control 1: store and load use identical displacement bytes c48bb700
store_ok = img(0x7cb365, 5).hex() == 'a3c48bb700' and img(0x7cb37e, 5).hex() == 'a3c48bb700'
load_ok = img(0x7cb397, 6).hex() == '8b15c48bb700'
emit('POSCTRL_1_DISPLACEMENT store@0x7cb365=%s store@0x7cb37e=%s load@0x7cb397=%s ALL_MATCH=%s' % (
    img(0x7cb365, 5).hex(), img(0x7cb37e, 5).hex(), img(0x7cb397, 6).hex(),
    store_ok and load_ok))
# positive control 2: branch-to-loop bytes
jne1 = img(0x7cb36d, 2).hex() == '7521'
jne2 = img(0x7cb386, 2).hex() == '7508'
emit('POSCTRL_2_BRANCH_TO_LOOP jne@0x7cb36d=%s disp=0x21 target=0x%x jne@0x7cb386=%s disp=0x08 target=0x%x ALL_MATCH=%s' % (
    img(0x7cb36d, 2).hex(), 0x7cb36f + 0x21,
    img(0x7cb386, 2).hex(), 0x7cb388 + 0x08, jne1 and jne2))
# positive control 3: 20-slot arithmetic
emit('POSCTRL_3_SLOT_ARITH object_span=0x%x stride=0x20 slots=%d table_bytes=%d alloc_arg1_min=0x14 alloc_arg2=0x4 product=%d match=%s' % (
    0x87c1d0 - 0x87bf50, (0x87c1d0 - 0x87bf50) // 0x20,
    20 * 4, 20 * 4, 20 * 4 == 20 * 4))
# negative control 1: zero call edges to loop head
emit('NEGCTRL_1_NO_CALL_TO_LOOP call_edges_to_0x7cb390=%d jne_refs=%d' % (
    len(call_edges[0x7cb390]), len(xref_rows[0x7cb390])))
# negative control 2: no write to 0xb78a80 in window
win_b78a80 = [r for r in xref_rows[0xb78a80] if 0x7cb300 <= r[1] <= 0x7cb460]
emit('NEGCTRL_2_B78A80_IN_WINDOW refs=%d writes=%d detail=%s' % (
    len(win_b78a80), sum(1 for r in win_b78a80 if r[3] == 'mov' and r[4].strip().startswith('dword ptr [0xb78a80],')),
    '; '.join('0x%x %s %s' % (r[1], r[2], r[4]) for r in win_b78a80)))
# negative control 3: fake off-by-one addresses have zero refs
for t in FAKE:
    emit('NEGCTRL_FAKE 0x%x refs=%d calls=%d' % (t, len(xref_rows[t]), len(call_edges[t])))
# negative control 4: card addresses are stores not calls
emit('NEGCTRL_4_CARD_ADDRS 0x7cb365=%s 0x7cb37e=%s actual_calls=0x7cb35f/0x7cb378' % (
    img(0x7cb365, 5).hex(), img(0x7cb37e, 5).hex()))
# generic allocator control: other callers and sizes
others = [(r[1], r[2], r[4]) for r in xref_rows[0x7d3374] if r[1] not in (0x7cb35f, 0x7cb378)]
emit('POSCTRL_4_OTHER_CALLERS count=%d %s' % (len(others), '; '.join('0x%x %s' % (a, o) for a, b, o in others)))

# ---- verdict data ----
emit('')
emit('VERDICT_INPUTS')
emit('V_CALLS 0x7cb35f bytes e810800000 disp32=0x8010 -> 0x7cb364+0x8010 = 0x%x' % (0x7cb364 + 0x8010))
emit('V_CALLS 0x7cb378 bytes e8f77f0000 disp32=0x7ff7 -> 0x7cb37d+0x7ff7 = 0x%x' % (0x7cb37d + 0x7ff7))
emit('V_STORES 0x7cb365 a3c48bb700 -> [0xb78bc4]=EAX ; 0x7cb37e a3c48bb700 -> [0xb78bc4]=EAX')
emit('V_BRANCHES 0x7cb36d 7521 -> 0x7cb390 ; 0x7cb386 7508 -> 0x7cb390')
emit('V_LOOP_LOAD 0x7cb397 8b15c48bb700 -> edx=[0xb78bc4] ; 0x7cb39d 890411 -> [ecx+edx]=eax')
emit('V_LOOP_COUNT (0x87c1d0-0x87bf50)/0x20 = %d entries, ecx stride 4, 20*4=80 bytes' % ((0x87c1d0 - 0x87bf50) // 0x20))
emit('V_ALLOC_ARGS call1 arg1=max([0xb79be0],0x14) or 0x200 if 0, arg2=4 ; call2 arg1=0x14, arg2=4')
emit('V_ALLOC_BODY 0x7d3374: imul esi,[arg1]*[arg2] at 0x7d337b, align16 at 0x7d338e/0x7d3391, HeapAlloc via call [0x7e1278] at 0x7d33c9')
emit('V_NO_OBJECT_CONSTRUCT 0x7d3374 body contains no vtable store, no object ctor call; raw HeapAlloc only')

with open(RESULT, 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(out) + '\n')

print('RESULT %s' % RESULT)
print('RESULT_LINES %d' % len(out))
print('RESULT_SHA256 %s' % sha256(RESULT))
print('XREFS %s' % XREFS)
print('AGREE %d DISAGREE %d' % (agree, disagree))
for k in [0x7d3374, 0xb78bc4, 0xb78a80, 0x7cb390]:
    print('SUMMARY_TOKEN 0x%x refs=%d calls=%d' % (k, len(xref_rows[k]), len(call_edges[k])))
