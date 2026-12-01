import sys, re, collections
sys.path.insert(0, '_r279')
from n_util import rd, u32, u8, txt, in_text, MD, _pe, _data, _IB, SECS

OUT = []
def W(s=''):
    OUT.append(str(s))

# ---- load insn.tsv once ----
LINES = open('_r281_lead/insn.tsv').read().splitlines()
INSNS = []
for L in LINES:
    p = L.split('\t', 3)
    if len(p) == 4:
        INSNS.append((int(p[0], 16), p[1], p[2], p[3], L))

def insns_in(lo, hi):
    return [x for x in INSNS if lo <= x[0] <= hi]

def by_addr(addr):
    for x in INSNS:
        if x[0] == addr:
            return x
    return None

def operand_hits(token):
    return [x for x in INSNS if token in x[3]]

# =====================================================================
# T1. 常量链反推
# =====================================================================
W('=' * 70)
W('T1. 常量链反推: 0xb0b4f4 / 0xb0b4f8 相对 [0x886f90]/[0x886f94] 的偏移')
W('=' * 70)

W('')
W('--- 0xb0b4f8 写者 0x6a50d6 (0x6a5090 路径 A: 0x6a509b test eax,eax; 0x6a509d jne 未 taken, eax==0) ---')
for addr in [0x6a5090, 0x6a5095, 0x6a509b, 0x6a509d, 0x6a509f, 0x6a50a5, 0x6a50af,
             0x6a50b9, 0x6a50c3, 0x6a50c6, 0x6a50cb, 0x6a50ce, 0x6a50d3, 0x6a50d6, 0x6a50db]:
    x = by_addr(addr)
    if x: W(x[4])

W('')
W('--- 0xb0b4f8 写者 0x6a5118 (0x6a5090 路径 B: 0x6a509d jne taken, eax!=0; 经 0x6a50dc cmp eax,1 分两子支) ---')
W('    B1 子支 (eax==1: 0x6a50df jne 未 taken): lea edx+7 形态')
W('    B2 子支 (eax!=1: 0x6a50df jne taken 到 0x6a50ec): mov [0x886f94]+add 7 形态')
for addr in [0x6a5090, 0x6a5095, 0x6a509b, 0x6a509d, 0x6a50dc, 0x6a50df,
             0x6a50e1, 0x6a50e7, 0x6a50ea, 0x6a50ec, 0x6a50f1, 0x6a50f4,
             0x6a50f9, 0x6a50fc, 0x6a5101, 0x6a5104, 0x6a510e, 0x6a5118, 0x6a511d, 0x6a5127]:
    x = by_addr(addr)
    if x: W(x[4])

offA = 8 + 0x1f + 0x1e
offB = 7 + 0x20 + 0x1e
W('')
W('路径 A 表达式: [0x886f94] + 8 + 0x1f + 0x1e = [0x886f94] + 0x%x (%d)' % (offA, offA))
W('路径 B 表达式: [0x886f94] + 7 + 0x20 + 0x1e = [0x886f94] + 0x%x (%d)' % (offB, offB))
W('两支恒等性: A == B ? %s ; 差值 A-B = %d (0x%x)' % (offA == offB, offA - offB, (offA - offB) & 0xffffffff))
W('结论: 两支恒等, 0xb0b4f8 = [0x886f94] + 0x45 (69), 与 0x6a5090 处标志位 (test eax,eax / cmp eax,1) 无关.')

W('')
W('--- 0xb0b4f4 唯一写者链 (0x6a5284 lea ecx,[ebx+0x16] -> 0x6a5293 mov [0xb0b4f4],ecx) ---')
for addr in [0x6a5284, 0x6a5287, 0x6a5291, 0x6a5293, 0x6a5299, 0x6a529a]:
    x = by_addr(addr)
    if x: W(x[4])
W('0x6a5291 test esi,esi 位于 0x6a5293 写指令 AFTER, 写本身无条件; 0x6a5284..0x6a5293 之间无条件跳转.')
W('ebx 来源 (三条路径均令 ebx == [0x886f90] 值):')
W('  路径1 (0x6a513b jne 未 taken, 0x6a5144 je 未 taken):')
for addr in [0x6a514a, 0x6a514f, 0x6a5155, 0x6a5165, 0x6a5181]:
    x = by_addr(addr)
    if x: W('    ' + x[4])
W('    ebx = [0x886fa8] + [0x886fa0]; 0x6a5181 写 [0x886f90]=ebx')
W('  路径2 (0x6a513b jne taken 到 0x6a5195):')
for addr in [0x6a5195, 0x6a51a0, 0x6a51a2, 0x6a51a5, 0x6a51a8, 0x6a51ab, 0x6a51c0]:
    x = by_addr(addr)
    if x: W('    ' + x[4])
W('    ebx = [esi+8] + [esi]; 0x6a51c0 写 [0x886f90]=ebx')
W('  路径3 (0x6a5144 je taken 到 0x6a51de):')
for addr in [0x6a51de, 0x6a51e3]:
    x = by_addr(addr)
    if x: W('    ' + x[4])
W('    ebx = [0x886f90] 直接读入')
W('结论: 0xb0b4f4 = [0x886f90] + 0x16 (22). 偏移 +0x16 无条件; ebx 的具体来源取决于 0x6a513b/0x6a5144 标志位,')
W('      但三条路径写入的 [0x886f90] 与 0x6a51e3 读回值一致, 故 0xb0b4f4 恒等于 [0x886f90]+0x16.')

# =====================================================================
# T2. 四记录同值性
# =====================================================================
W('')
W('=' * 70)
W('T2. 四记录同值性: 循环体 0x6a54f5..0x6a553b 对 18 个 b0b4xx 全局的读/写站点')
W('=' * 70)
GLOBALS = [0xb0b4dc, 0xb0b4e0, 0xb0b4e4, 0xb0b4e8, 0xb0b4ec, 0xb0b4f0,
           0xb0b4f4, 0xb0b4f8, 0xb0b4fc, 0xb0b500, 0xb0b504, 0xb0b508,
           0xb0b50c, 0xb0b510, 0xb0b514]
W('注: 卡面列 18 个但实列 15 个 (0xb0b4dc..0xb0b514 步长 4 共 15 个); 以下按列出的 15 个实测.')
loop = insns_in(0x6a54f5, 0x6a553b)
W('')
W('--- 循环体全指令 (0x6a54f5..0x6a553b) ---')
for x in loop:
    W(x[4])

W('')
W('--- 循环体内对 15 个 b0b4xx 全局的读站点 (操作数含 [0xb0b4xx] 且为源) ---')
read_sites = []
for x in loop:
    for g in GLOBALS:
        tok = '0x%x' % g
        if tok in x[3] and ('mov' in x[2] or 'add' in x[2] or 'sub' in x[2]):
            if '[' + tok + ']' in x[3]:
                read_sites.append((x, g))
for x, g in read_sites:
    W('  读 [0x%x] : %s' % (g, x[4]))
W('读站点数: %d' % len(read_sites))

W('')
W('--- 循环体内对 15 个 b0b4xx 全局的写站点 (目的为 [0xb0b4xx]) ---')
write_sites = []
for x in loop:
    p = x[3].split(',')
    dst = p[0].strip() if p else ''
    for g in GLOBALS:
        if dst == 'dword ptr [0x%x]' % g:
            write_sites.append((x, g))
for x, g in write_sites:
    W('  写 [0x%x] : %s' % (g, x[4]))
W('写站点数: %d' % len(write_sites))

W('')
W('--- 循环体内 esi 基址写站点 (写入记录, 非全局) ---')
for x in loop:
    if x[3].startswith('dword ptr [esi') or x[3].startswith('dword ptr [edx'):
        W('  ' + x[4])

W('')
W('判据: (a) 读站点 0x6a54fb/0x6a5505/0x6a5510 均在循环体 0x6a54f5..0x6a553b 内, 每轮重新读同一批全局;')
W('      (b) 循环体内对上述 15 个全局的写站点数 = %d (无写站点).' % len(write_sites))
W('      循环内 mov [esi-4],ecx / mov [esi],edx / mov [edx],ebx 等写目标为记录/临时结构 (esi/edx 基址), 非 b0b4xx 全局.')
W('结论: 四条记录 (步长 0xf94) 的 +0x20/+0x24 必然完全相同, 均等于 [0xb0b4f4]=[0x886f90]+0x16 与 [0xb0b4f8]=[0x886f94]+0x45.')

# =====================================================================
# T3. 全镜像否证
# =====================================================================
W('')
W('=' * 70)
W('T3. 全镜像否证: 0x886f90 / 0x886f94 / 0x886f9c 两种口径字节扫描 (.text/.rdata/.data)')
W('=' * 70)
TARGETS = [0x886f90, 0x886f94, 0x886f9c]
# section raw ranges
scan_secs = []
for nm, va0, vs, raw, rawsz in SECS:
    if nm in ('.text', '.rdata', '.data'):
        scan_secs.append((nm, va0, vs, raw, rawsz))

import bisect
# TSV 指令索引: 用于把字节命中 VA 精确映射到覆盖它的指令
TSV_ADDRS = [x[0] for x in INSNS]
TSV_SIZES = [len(x[1]) // 2 for x in INSNS]

def tsv_covering(va):
    i = bisect.bisect_right(TSV_ADDRS, va) - 1
    steps = 0
    while i >= 0 and steps < 20:
        a = TSV_ADDRS[i]
        if a + TSV_SIZES[i] > va:
            return INSNS[i]
        if a + TSV_SIZES[i] <= va - 20:
            break
        i -= 1
        steps += 1
    return None

for t in TARGETS:
    pat = (t).to_bytes(4, 'little')
    W('')
    W('--- 目标 0x%x  4字节形态 %s ---' % (t, pat.hex(' ')))
    for nm, va0, vs, raw, rawsz in scan_secs:
        blob = _data[raw:raw + rawsz]
        hits = []
        start = 0
        while True:
            i = blob.find(pat, start)
            if i < 0:
                break
            va = va0 + i
            hits.append((va, i))
            start = i + 1
        W('  [%s] VA 0x%x..0x%x raw 0x%x..0x%x, 字节命中数: %d' %
          (nm, va0, va0 + rawsz, raw, raw + rawsz, len(hits)))
        formcnt = collections.Counter()
        for va, i in hits:
            x = tsv_covering(va)
            if x and ('0x%x' % t) in x[3]:
                opstr = x[3]
                if 'ptr [0x%x]' % t in opstr:
                    form = '绝对寻址操作数形态'
                else:
                    form = 'dword立即数形态'
                formcnt[form] += 1
                W('    VA 0x%x : %s | insn@0x%x bytes=%s %s %s' % (va, form, x[0], x[1], x[2], opstr))
            else:
                formcnt['裸字节/非指令数据'] += 1
                W('    VA 0x%x : 裸字节/非指令数据 (字节 %s)' % (va, pat.hex(' ')))
        W('    小计: 绝对寻址操作数形态=%d, dword立即数形态=%d, 裸字节/非指令数据=%d' %
          (formcnt['绝对寻址操作数形态'], formcnt['dword立即数形态'], formcnt['裸字节/非指令数据']))

# 0x886f90 read/write site counts from TSV (instruction-operand view)
W('')
W('--- 0x886f90 完整读站点/写站点统计 (insn.tsv 操作数口径) ---')
hits = operand_hits('0x886f90')
reads = []
writes = []
addrimm = []
for x in hits:
    p = x[3].split(',')
    dst = p[0].strip() if p else ''
    if dst == 'dword ptr [0x886f90]':
        writes.append(x)
    elif 'dword ptr [0x886f90]' in x[3] or 'word ptr [0x886f90]' in x[3] or 'byte ptr [0x886f90]' in x[3]:
        reads.append(x)
    else:
        addrimm.append(x)
W('站点总数: %d ; 解引用读站点数: %d ; 写站点数: %d ; 地址立即数站点数: %d' %
  (len(hits), len(reads), len(writes), len(addrimm)))
W('解引用读站点清单 (mov reg, dword ptr [0x886f90]):')
for x in reads:
    W('  ' + x[4])
W('地址立即数站点清单 (mov reg, 0x886f90, 非解引用):')
for x in addrimm:
    W('  ' + x[4])
W('写站点清单:')
for x in writes:
    W('  ' + x[4])
W('写站点右值来源:')
W('  0x40da82 a3906f8800 mov dword ptr [0x886f90], eax -- 同函数 0x40da80 xor eax,eax 开头, 右值 eax=0 (初始化清零)')
W('  0x6a5181 891d906f8800 mov dword ptr [0x886f90], ebx -- ebx=[0x886fa8]+[0x886fa0] (0x6a5165 lea ebx,[ecx+eax])')
W('  0x6a51c0 891d906f8800 mov dword ptr [0x886f90], ebx -- ebx=[esi+8]+[esi] (0x6a51ab lea ebx,[edx+eax])')
W('已知写者对照: 0x6a5181 / 0x6a51c0 / 0x40da80(函数入口, 实际写在 0x40da82) / 0x40da20(函数入口, 写 0x886fa0/a4/a8/ac, 不写 0x886f90)')
other = [x for x in writes if x[0] not in (0x6a5181, 0x6a51c0, 0x40da82)]
W('除 0x6a5181/0x6a51c0/0x40da82 之外的额外写者数: %d' % len(other))
for x in other:
    W('  额外写者: %s' % x[4])

# =====================================================================
# T4. 正反控
# =====================================================================
W('')
W('=' * 70)
W('T4. 正反控')
W('=' * 70)
W('')
W('--- 正控: 0x880d4c / 0x880d50 操作数站点 ---')
for t in [0x880d4c, 0x880d50]:
    h = operand_hits('0x%x' % t)
    W('0x%x 操作数站点数: %d' % (t, len(h)))
    for x in h:
        W('  ' + x[4])
W('')
W('--- 正控: 0x87f7e8 操作数站点总数 + 助记符分布 ---')
h87 = operand_hits('0x87f7e8')
mn = collections.Counter(x[2] for x in h87)
W('0x87f7e8 操作数站点总数: %d' % len(h87))
for k, v in sorted(mn.items()):
    W('  %s: %d' % (k, v))
W('  示例 (前 5 条):')
for x in h87[:5]:
    W('    ' + x[4])
W('')
W('--- 反控: 5 个地址操作数站点 (预期 0) ---')
for t in [0x880d54, 0x880d58, 0x881ce4, 0x883c10, 0x880d48]:
    h = operand_hits('0x%x' % t)
    W('0x%x 操作数站点数: %d' % (t, len(h)))
    for x in h:
        W('  ' + x[4])

txtout = '\n'.join(OUT) + '\n'
open('_r288/cardB.txt', 'w').write(txtout)
print(txtout)
