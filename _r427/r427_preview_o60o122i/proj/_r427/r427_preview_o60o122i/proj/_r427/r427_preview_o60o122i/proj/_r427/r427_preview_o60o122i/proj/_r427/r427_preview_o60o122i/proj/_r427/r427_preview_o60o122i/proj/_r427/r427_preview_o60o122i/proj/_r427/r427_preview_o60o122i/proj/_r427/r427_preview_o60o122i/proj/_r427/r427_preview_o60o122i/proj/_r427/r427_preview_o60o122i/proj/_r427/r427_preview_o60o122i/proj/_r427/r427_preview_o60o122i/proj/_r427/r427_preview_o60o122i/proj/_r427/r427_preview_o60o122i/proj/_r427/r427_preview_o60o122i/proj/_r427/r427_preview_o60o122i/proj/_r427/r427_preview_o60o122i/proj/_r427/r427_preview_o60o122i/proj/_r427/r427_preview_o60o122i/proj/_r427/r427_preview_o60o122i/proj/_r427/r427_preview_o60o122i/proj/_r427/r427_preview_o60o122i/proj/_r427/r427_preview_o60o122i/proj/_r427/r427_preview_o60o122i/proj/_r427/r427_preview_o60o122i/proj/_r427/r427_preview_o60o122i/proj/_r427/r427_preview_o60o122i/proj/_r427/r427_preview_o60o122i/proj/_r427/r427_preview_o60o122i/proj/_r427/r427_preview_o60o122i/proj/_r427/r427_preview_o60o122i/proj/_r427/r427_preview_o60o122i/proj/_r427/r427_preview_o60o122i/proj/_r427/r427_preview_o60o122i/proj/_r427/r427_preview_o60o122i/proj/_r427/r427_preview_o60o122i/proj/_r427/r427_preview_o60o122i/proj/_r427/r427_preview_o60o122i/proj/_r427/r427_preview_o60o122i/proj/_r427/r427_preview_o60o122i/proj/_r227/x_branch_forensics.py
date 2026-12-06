#!/usr/bin/env python3
# R227-EXEC-BRANCH : one-shot forensic dump. Read-only. Writes only stdout.
import hashlib, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

EXE = 'ra2bench/gamemd.exe'
EXP = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
data = open(EXE, 'rb').read()
sha = hashlib.sha256(data).hexdigest()
if sha != EXP:
    print('SHA256 MISMATCH expected=%s got=%s -- ABORT' % (EXP, sha))
    sys.exit(2)
print('sha256 ' + sha)

BASE = 0x401000
TXTOFF = 0x1000
def foff(va): return TXTOFF + (va - BASE)
def rd(va, n): return data[foff(va):foff(va) + n]

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
lite = Cs(CS_ARCH_X86, CS_MODE_32); lite.detail = False

def dis(va, n): return list(md.disasm(rd(va, n), va))
def F(i): return '%08x  %-20s %-8s %s' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str)
def nos(s): return s.replace(' ', '')
def jump_target(i):
    if i.mnemonic.startswith('j') and i.operands and i.operands[0].type == X86_OP_IMM:
        return i.operands[0].imm
    return None
def is_term(i):
    return i.mnemonic == 'ret' or i.mnemonic == 'jmp' or (i.mnemonic.startswith('j') and i.mnemonic != 'jmp')
def opdesc(i):
    r = []
    for o in i.operands:
        if o.type == X86_OP_REG:
            r.append('reg:' + i.reg_name(o.reg))
        elif o.type == X86_OP_IMM:
            r.append('imm:' + hex(o.imm))
        elif o.type == X86_OP_MEM:
            b = i.reg_name(o.mem.base) if o.mem.base else ''
            x = i.reg_name(o.mem.index) if o.mem.index else ''
            d = o.mem.disp
            s = '[' + b
            if x: s += '+' + x + ('*' + str(o.mem.scale) if o.mem.scale != 1 else '')
            if d: s += ('+' + hex(d) if d > 0 else '-' + hex(-d))
            s += ']'
            r.append('mem:' + s)
    return ','.join(r)
def writes_eax(i):
    names = set()
    for reg in i.regs_write:
        try: names.add(i.reg_name(reg))
        except Exception: pass
    return bool(names & {'eax', 'ax', 'al'})

def test_info(i):
    """(memdesc, mask) for test/cmp with imm last operand"""
    imm = None; memdesc = None
    for o in i.operands:
        if o.type == X86_OP_IMM: imm = o.imm
        elif o.type == X86_OP_MEM:
            b = i.reg_name(o.mem.base) if o.mem.base else ''
            d = o.mem.disp
            memdesc = b + ('+' + hex(d) if d >= 0 else '-' + hex(-d))
    return memdesc, imm

# ---------- A1 ----------
print('\n=== A1: disasm 0x7bf0b0 len=160 ===')
w1 = dis(0x7bf0b0, 160)
for i in w1: print('A1_F1 ' + F(i))
print('=== A1: disasm 0x7bf190 len=160 ===')
w2 = dis(0x7bf190, 160)
for i in w2: print('A1_F2 ' + F(i))

b1 = rd(0x7bf0b0, 160); b2 = rd(0x7bf190, 160)
firstb = next((k for k in range(160) if b1[k] != b2[k]), None)
print('A1_FIRST_BYTE_DIFF off=%s byte1=%s byte2=%s' % (
    ('+0x%x' % firstb) if firstb is not None else 'NONE',
    b1[firstb].hex() if firstb is not None else '-',
    b2[firstb].hex() if firstb is not None else '-'))

# ---------- A2 ----------
j = next((k for k in range(min(len(w1), len(w2))) if w1[k].bytes != w2[k].bytes), None)
if j is None:
    print('A2 NO_INSN_DIFF')
else:
    a, b = w1[j], w2[j]
    print('A2_FIRST_DIFF_INSN idx=%d' % j)
    print('A2_SIDE1 ' + F(a))
    print('A2_SIDE2 ' + F(b))
    if a.mnemonic == 'jmp' and b.mnemonic == 'jmp':
        typ = '无条件分支目标不同 (both jmp, targets differ)'
    elif len(w1) != len(w2) or a.bytes != b.bytes:
        typ = '跳跳过某些指令 or 分支分流 (see raw above)'
    else:
        typ = '其他差异 (see raw above)'
    print('A2_TYPE ' + typ)

# ---------- wide region for A3/B/C ----------
REG_START, REG_END = 0x7bf0b0, 0x7bf280
region = dis(REG_START, REG_END - REG_START)
targets = set()
for i in region:
    t = jump_target(i)
    if t is not None: targets.add(t)
    if is_term(i): targets.add(i.address + i.size)
# whole-text call scan (streamed, disasm_lite, no bulk retention)
import pefile
pe = pefile.PE(EXE, fast_load=True)
sec = [s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text'][0]
tsz = min(sec.SizeOfRawData, sec.VirtualSize)
call_hits = []
for ins in lite.disasm(data[TXTOFF:TXTOFF + tsz], BASE):
    if ins.mnemonic == 'call' and '7be940' in nos(ins.op_str):
        call_hits.append((ins.address, ins.bytes.hex()))
print('A0_CALLS_TO_7BE940 count=%d hits=%s' % (len(call_hits),
      ','.join('%08x:%s' % h for h in call_hits)))

def block_info(callva):
    cands = [c for c in targets if c <= callva]
    bs = max(cands) if cands else REG_START
    blk = []
    for i in region:
        if i.address >= bs:
            blk.append(i)
            if is_term(i): break
    entries = [i for i in region if i.mnemonic.startswith('j') and i.mnemonic != 'jmp'
               and jump_target(i) == bs]
    print('A3_BLOCK call=%08x block_start=%08x block_insns=%s' % (
        callva, bs, ' | '.join(F(x) for x in blk)))
    if not entries:
        print('A3_ENTRIES call=%08x NONE (fallthrough only)' % callva)
    for e in entries:
        # preceding test/cmp within 6 insns
        ei = region.index(e)
        cond = '?'
        for k in range(ei - 1, max(-1, ei - 7), -1):
            if region[k].mnemonic in ('test', 'cmp'):
                cond = F(region[k]) + ' ops=' + opdesc(region[k]); break
        print('A3_ENTRY call=%08x jcc=%08x %s %s ; cond=%s' % (
            callva, e.address, e.mnemonic, e.op_str, cond))

print('\n=== A3 ===')
block_info(0x7bf112)
block_info(0x7bf15f)

# ---------- B ----------
def guard_info(callva, tag):
    g = None
    for i in region:
        if i.address < callva and i.mnemonic.startswith('j') and i.mnemonic != 'jmp':
            t = jump_target(i)
            if t is not None and t > callva:
                if g is None or i.address > g.address: g = i
    if g is None:
        print('B%s_NO_GUARD call=%08x' % (tag, callva)); return
    gi = region.index(g)
    tst = None
    for k in range(gi - 1, max(-1, gi - 7), -1):
        if region[k].mnemonic in ('test', 'cmp'):
            tst = region[k]; break
    print('B%s_GUARD call=%08x jcc=%08x %s %s target=%s' % (
        tag, callva, g.address, g.mnemonic, g.op_str,
        hex(jump_target(g)) if jump_target(g) is not None else '-'))
    if tst:
        md_, im = test_info(tst)
        print('B%s_TEST insn=%08x bytes=%s %s %s ; mem=%s mask=%s ops=%s' % (
            tag, tst.address, tst.bytes.hex(), tst.mnemonic, tst.op_str,
            md_, hex(im) if im is not None else '-', opdesc(tst)))
    else:
        print('B%s_TEST none within 6 insns before guard' % tag)

print('\n=== B ===')
guard_info(0x7bf112, '1')
guard_info(0x7bf15f, '2')

# ---------- C ----------
def ret_info(start, end, tag):
    ins = [i for i in region if start <= i.address < end]
    rets = [i for i in ins if i.mnemonic == 'ret']
    print('C1_%s rets=%s' % (tag, ','.join('%08x' % r.address for r in rets) if rets else 'NONE'))
    for r in rets:
        ri = region.index(r)
        prev = region[max(0, ri - 5):ri + 1]
        ew = [p for p in prev if writes_eax(p)]
        print('C2_%s ret=%08x prev5=%s' % (tag, r.address, ' | '.join(F(x) for x in prev)))
        print('C2_%s ret=%08x eax_writes=%s' % (tag, r.address,
              ' | '.join(F(x) for x in ew) if ew else 'NONE in prev5'))

print('\n=== C ===')
ret_info(0x7bf0b0, 0x7bf190, 'F1')
ret_info(0x7bf190, 0x7bf270, 'F2')

# ---------- D ----------
print('\n=== D ===')
d1ins = dis(0x7be940, 60)
print('D1_FIRST ' + F(d1ins[0]))
print('D1_ALL ' + ' | '.join(F(x) for x in d1ins))
t = dis(0x7be9f5, 16)
print('D1_7BE9F5 bytes=%s text=%s norm=%s' % (
    t[0].bytes.hex(), F(t[0]), nos(t[0].op_str)))
print('D1_7BE9F5_MATCH=%s' % (nos(t[0].op_str).lower() == 'testbyteptr[eax+0x14],0x20'))

pre = rd(0x7bf0b0 - 16, 16)
print('D2_PRE16_HEX ' + pre.hex())
preins = dis(0x7bf0b0 - 16, 16)
print('D2_PRE16_DIS ' + ' | '.join(F(x) for x in preins))

print('\nSUMMARY items=10')
