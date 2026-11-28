#!/usr/bin/env python3
# R225 EXEC x2 : single-shot independent forensics on gamemd.exe
import re, sys, hashlib
from collections import deque
import capstone, pefile

EXE = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
OUT = '/home/t628/projects/ra2-campaign-forge/_r225/x2_out.txt'
EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TEXT_VA = 0x401000
TEXT_OFF = 0x1000
TEXT_SIZE = 0x3e0000
BUF = open(EXE, 'rb').read()
assert hashlib.sha256(BUF).hexdigest() == EXPECT, 'sha256 mismatch'
assert BUF[:2] == b'MZ'
pe = pefile.PE(EXE, fast_load=True)
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase
sec = [s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text'][0]
assert IMAGE_BASE + sec.VirtualAddress == TEXT_VA
assert sec.PointerToRawData == TEXT_OFF and sec.SizeOfRawData == TEXT_SIZE
code = BUF[TEXT_OFF:TEXT_OFF + TEXT_SIZE]

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = False
mdd = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
mdd.detail = False

L = []
def emit(s=''):
    L.append(str(s))
    print(s)

def va2off(va):
    # `code` is BUF[TEXT_OFF : TEXT_OFF+TEXT_SIZE], so index 0 == VA TEXT_VA.
    # The index into `code` is simply (va - TEXT_VA); do NOT add TEXT_OFF again.
    return va - TEXT_VA

def raw(va, n):
    return code[va2off(va):va2off(va) + n]

def insline(ins):
    a, sz, m, o = ins[0], ins[1], ins[2], ins[3]
    b = code[va2off(a):va2off(a) + sz].hex()
    return f'{a:08x}  {b:<24} {m:<8} {o}'

def nospace(s):
    return re.sub(r'\s+', '', s)

def memhit(op, off, ptr=None):
    """op is no-space operand string; returns (start,end) of [...+off] if present"""
    pat = r'\[[^\]]*\+' + re.escape(hex(off)) + r'\]'
    if ptr is not None:
        pat = re.escape(ptr) + pat
    m = re.search(pat, op)
    return (m.start(), m.end()) if m else None

def is_dest(op, span):
    return span[1] < len(op) and op[span[1]] == ','

def dis_range(start, end):
    out = []
    for i in mdd.disasm(raw(start, end - start), start):
        out.append((i.address, i.size, i.mnemonic, i.op_str))
    return out

emit('=' * 100)
emit('R225-EXEC x2 独立取证报告')
emit(f'file={EXE}')
emit(f'sha256={hashlib.sha256(BUF).hexdigest()}  (expect {EXPECT})')
emit(f'ImageBase={IMAGE_BASE:#x}  .text VA={TEXT_VA:#x} off={TEXT_OFF:#x} size={TEXT_SIZE:#x}  insns_capstone={capstone.__version__}')
emit('=' * 100)

# ---------- full streaming scan ----------
hits77c = []          # all refs to +0x77c
hits780 = []          # all refs to +0x780
p3hits = []           # indirect call/jmp hits on either slot
hit108 = []           # byte ptr [reg+0x108]
hitea = []            # byte ptr [reg+0xea]
prevq = deque(maxlen=8)
total_insn = 0
pos = 0
CH = 0x10000
while pos < TEXT_SIZE:
    end = min(TEXT_SIZE, pos + CH)
    insns = []
    for ins in md.disasm_lite(code[pos:end], TEXT_VA + pos):
        insns.append(ins)
        if ins[0] + ins[1] >= TEXT_VA + end:
            break
    if not insns:
        pos += 1
        continue
    emitted = []
    for ins in insns:
        a, sz, m, o = ins
        no = nospace(o)
        h7c = memhit(no, 0x77c)
        h80 = memhit(no, 0x780)
        h108 = memhit(no, 0x108, 'byteptr')
        hea = memhit(no, 0xea, 'byteptr')
        rec = dict(addr=a, size=sz, mnem=m, op=o, no=no,
                   bytes=code[va2off(a):va2off(a) + sz].hex(),
                   prev=list(prevq))
        if h7c:
            rec['span'] = h7c
            rec['is_dest'] = is_dest(no, h7c)
            hits77c.append(rec)
        if h80:
            rec780 = dict(rec)
            rec780['span'] = h80
            rec780['is_dest'] = is_dest(no, h80)
            hits780.append(rec780)
        if h108:
            hit108.append(dict(rec))
        if hea:
            hitea.append(dict(rec))
        if m in ('call', 'jmp') and (h7c or h80):
            p3hits.append(dict(rec, slot=(0x77c if h7c else 0x780)))
        prevq.append(ins)
        emitted.append(ins)
        total_insn += 1
    last = emitted[-1]
    nxt = (last[0] - TEXT_VA) + last[1]
    pos = nxt if nxt > pos else pos + 1

emit(f'[SCAN] total instructions decoded (deduplicated, disasm_lite, 64KB chunks) = {total_insn}')
emit('')

# ---------- P1 ----------
emit('#' * 100)
emit('## P1  obj+0x77c 全部写入点')
w77c = [r for r in hits77c if r['is_dest']]
r77c = [r for r in hits77c if not r['is_dest']]
emit(f'P1-NUM total_refs={len(hits77c)} writes={len(w77c)} reads={len(r77c)}')
for r in w77c:
    emit('  W ' + insline((r['addr'], r['size'], r['mnem'], r['op'])))
emit('  --- all non-write refs (for context) ---')
for r in r77c:
    emit('  R ' + insline((r['addr'], r['size'], r['mnem'], r['op'])))
emit('')

# ---------- P2 ----------
emit('#' * 100)
emit('## P2  obj+0x780 全部引用与分类')
w780 = [r for r in hits780 if r['is_dest'] and r['mnem'] == 'mov']
r780 = [r for r in hits780 if not r['is_dest']]
o780 = [r for r in hits780 if r not in w780 and r not in r780]
fpw, othw = [], []
for r in w780:
    src = r['no'].split(',', 1)[1] if ',' in r['no'] else ''
    mm = re.search(r'0x([0-9a-f]+)', src)
    imm = int(mm.group(1), 16) if mm else None
    if imm is not None and 0x400000 <= imm <= 0x7f1000:
        fpw.append((r, imm))
    else:
        othw.append((r, src))
emit(f'P2-NUM total_refs={len(hits780)} writes={len([r for r in hits780 if r["is_dest"]])} '
     f'mov_writes={len(w780)} likely_fnptr_writes={len(fpw)} other_writes={len(othw)} '
     f'nonwrite_refs={len(r780)} other_nonmov_writes={len(o780)}')
emit('  --- A) mov writes with code-VA immediate (=> dword function pointer) ---')
for r, imm in fpw:
    emit('  FP ' + insline((r['addr'], r['size'], r['mnem'], r['op'])))
emit('  --- B) mov writes with register/small immediate (=> NOT fn pointer, or reused field) ---')
for r, src in othw:
    emit('  DW ' + insline((r['addr'], r['size'], r['mnem'], r['op'])) + f'    [src={src}]')
emit('  --- C) non-mov writes (float / other) ---')
for r in o780:
    emit('  OT ' + insline((r['addr'], r['size'], r['mnem'], r['op'])))
emit('  --- D) reads ---')
for r in r780:
    emit('  RD ' + insline((r['addr'], r['size'], r['mnem'], r['op'])))
emit('')

# ---------- P3 ----------
emit('#' * 100)
emit('## P3  间接 call/jmp [reg+0x77c] / [reg+0x780] 与上下文')
emit(f'P3-NUM total={len(p3hits)} slot77c={len([x for x in p3hits if x["slot"]==0x77c])} '
     f'slot780={len([x for x in p3hits if x["slot"]==0x780])}')
for r in p3hits:
    emit(f'  === slot=+0x{r["slot"]:x} @ {r["addr"]:08x} ===')
    for p in r['prev'][-6:]:
        emit('    - ' + insline(p))
    emit('    > ' + insline((r['addr'], r['size'], r['mnem'], r['op'])))
    fwd = []
    for i in mdd.disasm(raw(r['addr'] + r['size'], 96), r['addr'] + r['size']):
        fwd.append((i.address, i.size, i.mnemonic, i.op_str))
        if len(fwd) >= 6:
            break
    for q in fwd:
        emit('    + ' + insline(q))
emit('')

# ---------- P4 ----------
emit('#' * 100)
emit('## P4  选择链 0x7be6be..0x7be713')
p4 = dis_range(0x7be6be, 0x7be713)
for i in p4:
    emit('  ' + insline(i))
p4map = {a: (m, o) for a, s, m, o in p4}
def at4(a):
    return p4map.get(a, ('?', '?'))
emit('  --- automated checks ---')
i784 = [i for i in p4 if '0x784]' in nospace(i[3]) and i[2] == 'mov']
i788 = [i for i in p4 if '0x788]' in nospace(i[3]) and i[2] == 'mov']
emit(f'  P4a @7be6be movs-to-784={len(i784)} movs-to-788={len(i788)}')
for i in i784 + i788:
    emit('     ' + insline(i))
emit(f'  P4b @7be6d5 = {at4(0x7be6d5)}')
emit(f'  P4c @7be6db = {at4(0x7be6db)}')
emit(f'  P4d @7be6dd = {at4(0x7be6dd)}')
emit(f'  P4e @7be6e7 = {at4(0x7be6e7)}')
emit('')

# ---------- P5 ----------
emit('#' * 100)
emit('## P5  注册点第二段 0x7be713..0x7be82f')
p5 = dis_range(0x7be713, 0x7be82f)
for i in p5:
    emit('  ' + insline(i))
p5map = {a: (m, o) for a, s, m, o in p5}
emit('  --- automated checks ---')
for a in (0x7be713, 0x7be71f, 0x7be72a, 0x7be77d, 0x7be788, 0x7be79b, 0x7be7d0, 0x7be82a):
    emit(f'  @{a:08x} {p5map.get(a, ("?","?"))}')
emit('')

# ---------- P6 ----------
emit('#' * 100)
emit('## P6  byte ptr [reg+0x108] / byte ptr [reg+0xea] 全量引用')
def boundary(va):
    o = va2off(va)
    pre = o
    while pre > max(0, o - 512) and code[pre - 1] in (0xcc, 0x90):
        pre -= 1
    pre -= 1
    post = o
    while post < min(len(code) - 1, o + 512) and code[post + 1] in (0xcc, 0x90):
        post += 1
    post += 1
    return (f'prev_fill@{TEXT_VA + pre:08x}({- (o-pre)})' if pre > 0 else 'prev_fill:none'), \
           (f'next_fill@{TEXT_VA + post:08x}(+{post-o})' if post < len(code) else 'next_fill:none')
for name, arr in (('byte[reg+0x108]', hit108), ('byte[reg+0xea]', hitea)):
    emit(f'P6-NUM {name}: count={len(arr)}')
    for r in arr:
        pb, nb = boundary(r['addr'])
        emit(f'  {insline((r["addr"], r["size"], r["mnem"], r["op"]))}   {pb} {nb}')
emit('')

# ---------- P7 ----------
emit('#' * 100)
emit('## P7  目标函数体')
bodies = {}
for va in (0x7bea40, 0x7bf140, 0x7bf0b0, 0x7bf190):
    cnt = 0
    calls = []
    last = None
    for i in mdd.disasm(raw(va, 0x6000), va):
        cnt += 1
        last = i
        if i.mnemonic == 'call':
            calls.append(i.op_str)
        if i.mnemonic.startswith('ret') or i.mnemonic == 'int3':
            break
    nbytes = (last.address + last.size - va) if last else 0
    bodies[va] = (cnt, nbytes, calls)
    emit(f'P7-NUM {va:08x}: insns={cnt} bytes={nbytes:#x}({nbytes}) calls={len(calls)}')
    emit(f'  call_targets: {calls}')
    emit(f'  first16={raw(va, 16).hex()}')
# byte diff
a, b = raw(0x7bf0b0, 0x600), raw(0x7bf190, 0x600)
d = next((i for i in range(min(len(a), len(b))) if a[i] != b[i]), None)
emit(f'P7-DIFF 0x7bf0b0 vs 0x7bf190 first_diff_offset={d} '
     f'bytes=({a[d]:02x},{b[d]:02x})' if d is not None else 'P7-DIFF identical in 0x600 bytes')
if d is not None:
    lo = max(0, d - 8)
    emit(f'  ctx 0x7bf0b0+{lo:#x}: {a[lo:d+8].hex()}')
    emit(f'  ctx 0x7bf190+{lo:#x}: {b[lo:d+8].hex()}')
emit('')
emit('=' * 100)
emit('SUMMARY: raw evidence complete; PASS/FAIL tally to be filled after interpretation')
emit('=' * 100)

txt = '\n'.join(L) + '\n'
open(OUT, 'w').write(txt)
print(f'\n[written] {OUT}  lines={len(L)}')
