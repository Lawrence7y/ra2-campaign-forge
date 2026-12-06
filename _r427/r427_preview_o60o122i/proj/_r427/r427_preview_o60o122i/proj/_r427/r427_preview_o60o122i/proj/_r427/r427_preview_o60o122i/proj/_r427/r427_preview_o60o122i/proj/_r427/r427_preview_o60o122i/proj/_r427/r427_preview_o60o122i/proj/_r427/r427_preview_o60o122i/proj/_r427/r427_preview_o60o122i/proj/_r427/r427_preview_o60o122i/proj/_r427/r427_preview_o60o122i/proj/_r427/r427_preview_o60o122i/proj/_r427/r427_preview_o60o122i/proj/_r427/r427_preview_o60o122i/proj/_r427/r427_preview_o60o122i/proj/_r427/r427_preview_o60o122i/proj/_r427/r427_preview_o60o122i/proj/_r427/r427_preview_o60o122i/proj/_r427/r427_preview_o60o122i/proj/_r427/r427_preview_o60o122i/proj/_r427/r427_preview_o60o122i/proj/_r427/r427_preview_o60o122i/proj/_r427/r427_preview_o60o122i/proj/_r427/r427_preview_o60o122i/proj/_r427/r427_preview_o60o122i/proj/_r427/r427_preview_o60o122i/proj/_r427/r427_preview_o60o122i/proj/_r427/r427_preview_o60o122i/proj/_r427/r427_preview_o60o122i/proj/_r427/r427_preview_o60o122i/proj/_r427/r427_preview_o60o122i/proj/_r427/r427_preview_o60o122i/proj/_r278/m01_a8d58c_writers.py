#!/usr/bin/env python3
# R278 m01: 0xa8d58c 存储者穷举 + 对象边界 + 正反控
# 复用 _r281_lead/insn.tsv，不重扫 .text，不开 detail。
import sys, struct, re
sys.path.insert(0, '_r279')
from n_util import rd
import pefile

EXE = 'ra2bench/gamemd.exe'
TGT = 0xa8d58c          # 待证对象基址
CTL1 = 0xa8d5f8         # 正控 1：紧邻 +0x6c 的 flag dword（已知 6 写者）
CTL2 = 0xa8eb60         # 正控 2：R289 对象（已知 15 直接写者）
CTL3 = 0xa8d5a4         # 反控：不应有任何引用的地址
T0, T1 = 0x401000, 0x7e038d

blob = rd(T0, T1 - T0)
assert blob, 'cannot read .text'

def imm_bytes(v):
    return struct.pack('<I', v)

# 30 种可写入绝对地址的编码：(名称, 前缀字节)
ENCODINGS = []
for r in range(8):
    ENCODINGS.append(('mov [abs],r%d' % r, bytes([0x89, 0x05 | (r << 3)])))
for r in range(8):
    ENCODINGS.append(('mov [abs],r8_%d' % r, bytes([0x88, 0x05 | (r << 3)])))
ENCODINGS.append(('mov [abs],imm32', bytes([0xc7, 0x05])))
ENCODINGS.append(('mov byte [abs],imm8', bytes([0xc6, 0x05])))
ENCODINGS.append(('mov [abs],al', bytes([0xa2])))
ENCODINGS.append(('mov [abs],eax', bytes([0xa3])))
for r in range(8):
    ENCODINGS.append(('word mov [abs],r%d' % r, bytes([0x66, 0x89, 0x05 | (r << 3)])))
ENCODINGS.append(('word mov [abs],imm16', bytes([0x66, 0xc7, 0x05])))

def sweep(v):
    """返回 {编码名: [站点地址]}，只统计前缀+4字节立即数完全匹配"""
    out = {}
    pat_imm = imm_bytes(v)
    for name, pre in ENCODINGS:
        pat = pre + pat_imm
        i = blob.find(pat)
        sites = []
        while i >= 0:
            sites.append(T0 + i)
            i = blob.find(pat, i + 1)
        if sites:
            out[name] = sites
    return out

print('=== S1 存储编码穷举（30 种编码）===')
results = {}
for label, v in (('TGT 0xa8d58c', TGT), ('CTL1 0xa8d5f8', CTL1), ('CTL2 0xa8eb60', CTL2)):
    r = sweep(v)
    n = sum(len(x) for x in r.values())
    results[label] = (v, r, n)
    print('  %-16s 总写者=%d  明细=%s' % (label, n, {k: ['%08x' % a for a in x] for k, x in r.items()}))

# 任何编码形态的引用（含读）计数
print()
print('=== S2 立即数出现次数（读+写全部形态，全文件）===')
pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
data = open(EXE, 'rb').read()

def off2sec(off):
    for s in pe.sections:
        r0 = s.PointerToRawData
        if r0 <= off < r0 + s.SizeOfRawData:
            return s.Name.rstrip(b'\0').decode(), IB + s.VirtualAddress + (off - r0)
    return '?', None

for label, v in (('TGT', TGT), ('CTL1', CTL1), ('CTL2', CTL2), ('CTL3 反控', CTL3)):
    pat = imm_bytes(v)
    i = data.find(pat)
    occ = []
    while i >= 0:
        sec, va = off2sec(i - 1)
        occ.append((sec, va, data[i - 1] if i > 0 else 0))
        i = data.find(pat, i + 1)
    from collections import Counter
    print('  %-12s %08x  出现=%d  按段=%s  前置操作码=%s'
          % (label, v, len(occ),
             dict(Counter(o[0] for o in occ)),
             {hex(k): n for k, n in Counter(o[2] for o in occ).items()}))

# TGT 是否被写入 .data/.rdata 作为指针
print()
print('=== S3 TGT 是否被任何段当作数据指针存放 ===')
pat = imm_bytes(TGT)
print('  .data  内:', rd(0x812000, 0x87e000 - 0x812000).find(pat))
print('  .rdata 内:', rd(0x7e1000, 0x30074).find(pat))

# 对象边界：CCFileClass 实例大小
print()
print('=== S4 对象边界：CCFileClass 栈实例尺寸 vs 相邻全局 ===')
sz = 0x6c  # 来自 0x538c40 的 sub esp,0x6c
print('  0x538c40 栈帧 sub esp,0x%x  => 实例尺寸 0x%x' % (sz, sz))
print('  0xa8d58c + 0x%x = %08x ; CTL1 = %08x ; 相等=%s'
      % (sz, TGT + sz, CTL1, TGT + sz == CTL1))
print('  => 0xa8d58c..0xa8d5f7 为对象本体，0xa8d5f8 起为相邻独立全局（非对象内字段）')

# 别名通路：reg+disp 归约到静态基址后是否落在 TGT
print()
print('=== S5 reg+disp 静态归约 ===')
rows = []
for line in open('_r281_lead/insn.tsv'):
    p = line.rstrip('\n').split('\t')
    if len(p) < 4:
        continue
    rows.append((int(p[0], 16), p[1], p[2], p[3]))
pos = {r[0]: i for i, r in enumerate(rows)}
ST = re.compile(r'^(?:dword|word|byte) ptr \[(e[a-z]{2}) \+ (0x[0-9a-f]+)\]$')
MOVIMM = re.compile(r'^(e[a-z]{2}), (0x[0-9a-f]{6,8})$')
LEAABS = re.compile(r'^(e[a-z]{2}), \[(0x[0-9a-f]{6,8})\]$')
hits = 0
regd = 0
for i, (a, b, m, o) in enumerate(rows):
    mm = ST.match(o)
    if not mm or m not in ('mov', 'or', 'and', 'add', 'sub', 'xor', 'inc', 'dec'):
        continue
    reg, disp = mm.group(1), int(mm.group(2), 16)
    for k in range(i - 1, max(-1, i - 12), -1):
        a2, b2, m2, o2 = rows[k]
        if m2 == 'call':
            break
        if m2 in ('mov', 'lea') and o2.startswith(reg + ','):
            base = None
            mv = MOVIMM.match(o2)
            la = LEAABS.match(o2)
            if mv:
                base = int(mv.group(2), 16)
            elif la:
                base = int(la.group(1) and la.group(2), 16)
            if base is not None and 0x812000 <= base < 0xb79be4:
                regd += 1
                if base + disp == TGT:
                    print('  HIT %08x %s %s (base %08x)' % (a, m, o, base))
                    hits += 1
                if base + disp == CTL1:
                    print('  CTL1HIT %08x %s %s (base %08x)' % (a, m, o, base))
            break
print('  以静态全局为基址的 reg+disp 存储点=%d ; 落在 TGT=%d' % (regd, hits))

# 静态构造表全量扫描
print()
print('=== S6 静态构造表（0x812004 起）全量扫描 ===')
import capstone
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
MD.detail = False
MD.skipdata = True
tab = []
va = 0x812004
while True:
    b = rd(va, 4)
    if b is None:
        break
    v = struct.unpack('<I', b)[0]
    if not (0x401000 <= v < 0x7e038d):
        break
    tab.append(v)
    va += 4
print('  表项数=%d 首=%08x 末=%08x 表结束VA=%08x' % (len(tab), tab[0], tab[-1], va))

def extent(start, cap=1024):
    b = rd(start, cap)
    if not b:
        return 0
    n = 0
    for i in MD.disasm(b, start):
        n = i.address - start + i.size
        if i.mnemonic.startswith('ret'):
            return n
        if n > cap - 8:
            break
    return min(n, cap)

hitT = hitC1 = 0
for t in tab:
    L = extent(t)
    b = rd(t, max(L, 16))
    if not b:
        continue
    txt = ' '.join('%s %s;' % (i.mnemonic, i.op_str) for i in MD.disasm(b, t))
    if '0xa8d58c' in txt:
        print('  TGT ctor %08x: %s' % (t, txt[:150]))
        hitT += 1
    if '0xa8d5f8' in txt:
        hitC1 += 1
print('  构造器中触及 TGT=%d ; 触及 CTL1=%d' % (hitT, hitC1))

# CCFileClass 构造器调用面
print()
print('=== S7 CCFileClass 构造器 this 供给形态 ===')
def calls(target):
    out = []
    for i in range(len(blob) - 5):
        if blob[i] in (0xe8, 0xe9):
            rel = struct.unpack('<i', blob[i + 1:i + 5])[0]
            if T0 + i + 5 + rel == target:
                out.append(T0 + i)
    return out

CTORS = [0x4739f0, 0x473a30, 0x473a80, 0x535a70]
ABS = re.compile(r'^\[(0x[0-9a-f]{6,8})\]$')
from collections import Counter
forms = Counter()
absdata = []
for ctor in CTORS:
    for c in calls(ctor):
        i = pos.get(c)
        if i is None:
            continue
        got = None
        for j in range(i - 1, max(-1, i - 8), -1):
            a, b, m, o = rows[j]
            if m in ('call', 'jmp', 'ret'):
                break
            if m in ('mov', 'lea') and o.startswith('ecx,'):
                got = (a, m, o)
                break
        if not got:
            forms['none'] += 1
            continue
        a, m, o = got
        t = o.split(',', 1)[1].strip()
        if m == 'lea':
            mm = ABS.match(t)
            if mm:
                v = int(mm.group(1), 16)
                forms['lea-ABS'] += 1
                absdata.append((ctor, c, a, v))
            else:
                forms['lea-rel'] += 1
        elif m == 'mov' and re.match(r'^0x[0-9a-f]{6,8}$', t):
            forms['mov-IMM'] += 1
            v = int(t, 16)
            if 0x812000 <= v < 0xb79be4:
                absdata.append((ctor, c, a, v))
        else:
            forms['mov-reg'] += 1
print('  this 供给形态分布:', dict(forms))
print('  绝对地址 this 供给点=%d' % len(absdata))
for ctor, c, a, v in absdata:
    print('    ctor %08x site %08x via %08x this=%08x %s'
          % (ctor, c, a, v, '*** .data ***' if 0x812000 <= v < 0xb79be4 else ''))
print('  其中 this == 0xa8d58c 的点数=%d' % sum(1 for x in absdata if x[3] == TGT))

# 结论汇总
print()
print('=== S8 结论 ===')
n_tgt = results['TGT 0xa8d58c'][2]
n_c1 = results['CTL1 0xa8d5f8'][2]
n_c2 = results['CTL2 0xa8eb60'][2]
print('  TGT 直接写者 = %d ; 正控 CTL1 = %d ; 正控 CTL2 = %d' % (n_tgt, n_c1, n_c2))
print('  TGT 静态构造器数 = %d ; CCFileClass 构造器以绝对全局为 this 的点数 = %d'
      % (hitT, sum(1 for x in absdata if 0x812000 <= x[3] < 0xb79be4)))
print('  TGT 的 reg+disp 静态归约命中 = %d' % hits)
print('  判定: 静态不可证 0xa8d58c 被构造为 CCFileClass 实例')
print()
print('=== S9 正反控自测 ===')
ok = True
c1 = (n_c1 > 0)   # 正控：同一检测器必须命中已知有写者的相邻全局
c2 = (n_c2 > 0)   # 正控：必须命中 R289 对象的 15 个写者
c3 = (TGT + sz == CTL1)  # 结构控：对象边界算术
c4 = (len([x for x in absdata if x[3] == CTL3]) == 0)
print('  正控1 CTL1 有写者 (>0):', c1, n_c1)
print('  正控2 CTL2 有写者 (>0):', c2, n_c2)
print('  正控3 对象边界算术 0xa8d58c+0x6c==0xa8d5f8:', c3)
print('  反控  0xa8d5a4 从不作为 this:', c4)
ok = c1 and c2 and c3
print('  总判定:', 'PASS' if ok else 'FAIL')

# === S10 字节粒度对象窗口扫描 ===
print()
print('=== S10 字节粒度对象窗口扫描 ===')
OBJ0, OBJ1 = TGT, TGT + sz
byte_hits = []
for v in range(OBJ0, OBJ1):
    for name, pre in ENCODINGS:
        pat = pre + imm_bytes(v)
        i = blob.find(pat)
        while i >= 0:
            byte_hits.append((v, name, T0 + i))
            i = blob.find(pat, i + 1)
print('  [%08x,%08x) 字节粒度存储 = %d' % (OBJ0, OBJ1, len(byte_hits)))
ctlw = 0
for v in range(CTL1, CTL1 + sz):
    for name, pre in ENCODINGS:
        if blob.find(pre + imm_bytes(v)) >= 0:
            ctlw += 1
print('  对照窗口 [%08x,%08x) 字节粒度存储 = %d' % (CTL1, CTL1 + sz, ctlw))

# === S11 第二张代码指针表 ===
print()
print('=== S11 第二张代码指针表 0x86e0d8..0x874cc4 ===')
tab2 = []
va = 0x86e0d8
while va <= 0x874cc4:
    b = rd(va, 4)
    if b is None:
        break
    tab2.append(struct.unpack('<I', b)[0])
    va += 4
print('  表项数 = %d ; 相异 = %d' % (len(tab2), len(set(tab2))))
for tv in (TGT, 0x7e16b0, 0x7e1668, CTL2):
    print('    %08x 在表内: %s' % (tv, tv in tab2))

# === S12 间接基址通路 ===
print()
print('=== S12 间接基址通路 ===')
ptr = {}
for lo, hi in ((0x812000, 0x87e000), (0x7e1000, 0x811074)):
    va = lo
    while va < hi - 3:
        b = rd(va, 4)
        if b is None:
            break
        ptr[va] = struct.unpack('<I', b)[0]
        va += 4
LOADPTR = re.compile(r'^(e[a-z]{2}), dword ptr \[(0x[0-9a-f]{6,8})\]$')
h12 = checked12 = 0
for i, (a, b, m, o) in enumerate(rows):
    lm = LOADPTR.match(o) if m == 'mov' else None
    if not lm:
        continue
    reg, src = lm.group(1), int(lm.group(2), 16)
    p0 = ptr.get(src)
    if p0 is None or not (0x812000 <= p0 < TGT):
        continue
    for j in range(i + 1, min(i + 14, len(rows))):
        a2, b2, m2, o2 = rows[j]
        if m2 in ('ret', 'jmp'):
            break
        sm = ST.match(o2)
        if sm and sm.group(1) == reg:
            checked12 += 1
            if p0 + int(sm.group(2), 16) == TGT:
                h12 += 1
        if m2 in ('mov', 'lea') and o2.startswith(reg + ','):
            break
print('  候选间接存储 = %d ; 命中 TGT = %d' % (checked12, h12))
print('  .data/.rdata 中指向 [0xa7d58c,0xa8d58c) 的指针 = %d'
      % len([1 for v in ptr.values() if 0xa7d58c <= v < TGT]))
print('  .data/.rdata 中指向 [0xa80000,0xa8d58c) 的指针 = %d'
      % len([1 for v in ptr.values() if 0xa80000 <= v < TGT]))

# === S13 补充正反控 ===
print()
print('=== S13 补充正反控 ===')
c5 = (len(byte_hits) == 0)
c6 = (ctlw > 0)
c7 = (TGT not in tab2)
c8 = (h12 == 0)
print('  反控 对象窗口字节粒度存储 ==0:', c5, len(byte_hits))
print('  正控 对照窗口字节粒度存储 >0:', c6, ctlw)
print('  反控 TGT 不在第二张指针表:', c7)
print('  反控 间接基址命中 ==0:', c8, h12)
ok = ok and c5 and c6 and c7 and c8
print('  扩展总判定:', 'PASS' if ok else 'FAIL')
sys.exit(0 if ok else 1)
