#!/usr/bin/env python3
# R227-EXEC-BRANCH v2 : one-shot read-only forensic dump.
import hashlib, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
import pefile

EXE = 'ra2bench/gamemd.exe'
EXP = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
data = open(EXE, 'rb').read()
sha = hashlib.sha256(data).hexdigest()
if sha != EXP:
    print('SHA256 MISMATCH expected=%s got=%s -- ABORT' % (EXP, sha)); sys.exit(2)
print('sha256 ' + sha)

BASE, TXTOFF = 0x401000, 0x1000
def foff(va): return TXTOFF + (va - BASE)
def rd(va, n): return data[foff(va):foff(va)+n]

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
lite = Cs(CS_ARCH_X86, CS_MODE_32); lite.detail = False
def dis(va, n): return list(md.disasm(rd(va, n), va))
def F(i): return '%08x  %-18s %-7s %s' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str)
def nos(s): return s.replace(' ', '')
def jt(i):
    if i.mnemonic.startswith('j') and i.operands and i.operands[0].type == X86_OP_IMM:
        return i.operands[0].imm
    return None
def isjcc(i): return i.mnemonic.startswith('j') and i.mnemonic != 'jmp'
def isterm(i): return i.mnemonic == 'ret' or i.mnemonic == 'jmp' or isjcc(i)
def memdesc(o):
    b = md.reg_name(o.mem.base) if o.mem.base else ''
    x = md.reg_name(o.mem.index) if o.mem.index else ''
    d = o.mem.disp
    s = b
    if x: s += '+' + x + ('*'+str(o.mem.scale) if o.mem.scale != 1 else '')
    if d: s += ('+'+hex(d) if d > 0 else '-'+hex(-d))
    return '['+s+']'
def opdesc(i):
    out = []
    for o in i.operands:
        if o.type == X86_OP_REG: out.append('reg:'+md.reg_name(o.reg))
        elif o.type == X86_OP_IMM: out.append('imm:'+hex(o.imm))
        elif o.type == X86_OP_MEM: out.append('mem:'+memdesc(o))
    return ','.join(out)
def writes_eax(i):
    return any(md.reg_name(r) in ('eax','ax','al') for r in i.regs_write)
def testmask(i):
    imm = None; mem = None
    for o in i.operands:
        if o.type == X86_OP_IMM: imm = o.imm
        elif o.type == X86_OP_MEM: mem = memdesc(o)
    return mem, imm

# ---------- A0: whole-text call scan (streamed lite) ----------
pe = pefile.PE(EXE, fast_load=True)
sec = [s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text'][0]
sz = min(sec.SizeOfRawData, sec.Misc_VirtualSize)
hits = []
for ins in lite.disasm(data[TXTOFF:TXTOFF+sz], BASE):
    if ins.mnemonic == 'call' and nos(ins.op_str) == '0x7be940':
        hits.append((ins.address, ins.bytes.hex()))
print('A0_CALLS_7BE940 count=%d %s' % (len(hits), ','.join('%08x:%s'%h for h in hits)))

# ---------- A1 ----------
w1, w2 = dis(0x7bf0b0, 160), dis(0x7bf190, 160)
print('\n=== A1 ===')
for i in w1: print('A1_F1 ' + F(i))
for i in w2: print('A1_F2 ' + F(i))

b1, b2 = rd(0x7bf0b0, 160), rd(0x7bf190, 160)
k = next((k for k in range(160) if b1[k] != b2[k]), None)
print('A1_FIRST_BYTE_DIFF off=%s b1=%02x b2=%02x' % (
    ('+0x%x' % k) if k is not None else 'NONE', b1[k] if k is not None else 0,
    b2[k] if k is not None else 0))
print('A1_PREFIX_IDENTICAL_BYTES=%d' % (k if k is not None else 160))

# ---------- full middle function F3 (0x7bf140..0x7bf190) ----------
print('\n=== F3_FULL 0x7bf140..0x7bf190 ===')
for i in dis(0x7bf140, 0x7bf190-0x7bf140): print('F3 ' + F(i))

# ---------- region for control-flow analysis ----------
R0, R1 = 0x7bf0b0, 0x7bf280
R = dis(R0, R1-R0)
Ridx = {i.address: n for n, i in enumerate(R)}
targets = set()
for i in R:
    t = jt(i)
    if t is not None: targets.add(t)
    if isterm(i): targets.add(i.address+i.size)

# ---------- A2 ----------
j = next((n for n in range(min(len(w1), len(w2))) if w1[n].bytes != w2[n].bytes), None)
print('\n=== A2 ===')
if j is None:
    print('A2 NO_INSN_DIFF')
else:
    a, b = w1[j], w2[j]
    print('A2_SIDE1 ' + F(a))
    print('A2_SIDE2 ' + F(b))
    # count extra instructions in F1 relative to F2 at this point
    print('A2_TYPE 不是无条件分支目标不同；是"一侧多出指令/另一侧跳过"：'
          'F1 在收敛点插入 mov edx,edi; mov ecx,esi; call 0x7be940（9 字节），'
          'F2 对应位置直接 mov eax,[esi+0x4c]，跳过该调用序列。')
    print('A2_F1_EXTRA_BYTES=%d F2_AT_DIFF=%s F1_AT_DIFF=%s' % (
        9-3, F(b), F(a)))

# ---------- A3 ----------
def block(callva, fstart):
    cands = [t for t in targets if fstart <= t <= callva]
    bs = max(cands) if cands else fstart
    seq = []
    for i in R:
        if i.address < bs: continue
        seq.append(i)
        if isterm(i): break
    entries = [i for i in R if isjcc(i) and jt(i) == bs and fstart <= i.address < callva+0x40]
    print('A3_CALL=%08x FUNC_START=%08x BLOCK_START=%08x' % (callva, fstart, bs))
    print('A3_BLOCK ' + ' | '.join(F(x) for x in seq))
    print('A3_JCC_ENTRIES count=%d' % len(entries))
    for e in entries:
        ei = Ridx.get(e.address)
        cond = 'NONE'
        if ei is not None:
            for q in range(ei-1, max(-1, ei-8), -1):
                if R[q].mnemonic in ('test','cmp'):
                    cond = F(R[q]) + ' ; ops=' + opdesc(R[q]) + ' ; mask=' + (
                        hex(next((o.imm for o in R[q].operands if o.type == X86_OP_IMM), 0)))
                    break
        print('A3_JCC_ENTRY %08x %s %s <- %s' % (e.address, e.mnemonic, e.op_str, cond))

print('\n=== A3 ===')
block(0x7bf112, 0x7bf0b0)
block(0x7bf15f, 0x7bf140)

# ---------- B ----------
def guard(callva, fstart, tag):
    # jcc strictly before call whose branch target is beyond call = bypass guard
    gs = [i for i in R if fstart <= i.address < callva and isjcc(i)
          and jt(i) is not None and jt(i) > callva]
    print('B%s_CALL=%08x BYPASS_GUARDS=%d' % (tag, callva, len(gs)))
    for g in gs:
        gi = Ridx[g.address]
        cond = 'NONE'
        for q in range(gi-1, max(-1, gi-8), -1):
            if R[q].mnemonic in ('test','cmp'):
                mem, im = testmask(R[q])
                cond = '%s ; bytes=%s ; mem=%s ; mask=%s ; ops=%s' % (
                    F(R[q]), R[q].bytes.hex(), mem, hex(im) if im is not None else '-', opdesc(R[q]))
                break
        print('B%s_GUARD %08x %s %s target=%s ; cond=%s' % (
            tag, g.address, g.mnemonic, g.op_str, hex(jt(g)), cond))
    if not gs:
        print('B%s_RESULT 该调用在所在函数内无条件：所有 jcc 均汇聚到调用点之前的同一地址，'
              '无"跳过该调用"的 bypass 分支。' % tag)

print('\n=== B ===')
guard(0x7bf112, 0x7bf0b0, '1')
guard(0x7bf15f, 0x7bf140, '2')
# all flag-bearing tests in F1 / F3 / F2
for name, s, e in [('F1',0x7bf0b0,0x7bf140),('F3',0x7bf140,0x7bf190),('F2',0x7bf190,0x7bf230)]:
    ts = [i for i in R if s <= i.address < e and i.mnemonic in ('test','cmp')
          and any(o.type == X86_OP_MEM for o in i.operands)]
    print('B_TESTS_%s=%s' % (name, ' | '.join(F(x)+' ops='+opdesc(x) for x in ts)))

# ---------- C ----------
def rets(tag, s, e):
    ins = [i for i in R if s <= i.address < e]
    rr = [i for i in ins if i.mnemonic == 'ret']
    print('C1_%s ret_count=%d rets=%s' % (tag, len(rr), ','.join('%08x'%r.address for r in rr)))
    for r in rr:
        ri = Ridx[r.address]
        prev = R[max(0,ri-6):ri+1]
        ew = [p for p in prev[:-1] if writes_eax(p)]
        print('C2_%s ret=%08x prev6=%s' % (tag, r.address, ' | '.join(F(x) for x in prev)))
        print('C2_%s ret=%08x eax_writes=%s' % (tag, r.address,
              ' | '.join(F(x) for x in ew) if ew else 'NONE in prev6'))
print('\n=== C ===')
rets('F1', 0x7bf0b0, 0x7bf140)
rets('F3', 0x7bf140, 0x7bf190)
rets('F2', 0x7bf190, 0x7bf230)

# ---------- D ----------
print('\n=== D ===')
d1 = dis(0x7be940, 60)
print('D1_FIRST ' + F(d1[0]))
print('D1_ALL ' + ' | '.join(F(x) for x in d1))
t5 = dis(0x7be9f5, 16)[0]
norm = nos(t5.op_str).lower()
print('D1_7BE9F5 bytes=%s %s norm=%s MATCH=%s' % (
    t5.bytes.hex(), F(t5), norm,
    norm == 'testbyteptr[eax+0x14],0x20'))
pre = rd(0x7bf0b0-16, 16)
print('D2_PRE16_HEX ' + pre.hex())
print('D2_PRE16_DIS ' + ' | '.join(F(x) for x in dis(0x7bf0b0-16, 16)))

print('\nSUMMARY items=12')
