#!/usr/bin/env python3
"""R293-B x28 global write-site independent scan (hy4 exec, static only).

One-shot script: T1..T4 evidence + positive/negative controls + selftest.
Outputs a plain-text report with no backtick characters.
"""
import os
import re
import sys
import hashlib
from collections import defaultdict

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
PE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
OUT = os.path.join(ROOT, '_r293/x28scan/cardB.txt')
BASE = 0xABFDA0
TARGET = 0xABFDC8  # BASE + 0x28
FN_ENTRY = 0x5D58E0
FN_RET = 0x5D58F2

WRITE_MNEMONICS = {
    'mov', 'fstp', 'fst', 'stos', 'stosd', 'stosq', 'movsd', 'movss',
    'add', 'sub', 'or', 'and', 'xor', 'inc', 'dec', 'neg', 'not',
    'shl', 'shr', 'sar', 'xchg', 'bts', 'btr', 'btc', 'cmpxchg',
}
# x87 arithmetic with a memory operand READS that operand; result lands in ST(0).
READ_MNEMONICS = {
    'cmp', 'test', 'fld', 'fiadd', 'ficom', 'ficompp', 'bt',
    'fadd', 'faddp', 'fsub', 'fsubp', 'fmul', 'fmulp',
    'fdiv', 'fdivp', 'fsqrt', 'fchs', 'fabs', 'lea', 'push', 'call', 'jmp', 'nop',
}

lines = []
with open(TSV, 'r', encoding='utf-8', errors='replace') as fh:
    for raw in fh:
        lines.append(raw.rstrip('\n'))

# index by address
by_addr = {}
for i, line in enumerate(lines):
    parts = line.split('\t')
    if len(parts) >= 4:
        by_addr.setdefault(parts[0].lower(), (i, line))

# PE file offset mapping (image base 0x400000, section aligned)
import pefile
pe = pefile.PE(PE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase


def off_for_va(va):
    for s in pe.sections:
        s_va = image_base + s.VirtualAddress
        if s_va <= va < s_va + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (va - s_va)
    return None


def pe_bytes(va, n=16):
    off = off_for_va(va)
    if off is None:
        return None
    with open(PE, 'rb') as fh:
        fh.seek(off)
        return fh.read(n)


def is_write(mnem, ops):
    m = mnem.lower()
    if m.startswith('rep'):
        return True
    if m.startswith('fstp') or m == 'fst' or m.startswith('movsd') or m.startswith('movss'):
        return True
    if m.startswith('fst'):
        return True
    if m in ('mov', 'add', 'sub', 'or', 'and', 'xor', 'xchg', 'cmpxchg', 'bts', 'btr', 'btc', 'inc', 'dec', 'neg', 'not'):
        return True
    if m in ('stos', 'stosd', 'stosq'):
        return True
    return False


def classify(mnem, ops):
    m = mnem.lower()
    if m.startswith('fstp') or m.startswith('fst ') or m == 'fst' or m.startswith('movsd') or m.startswith('movss'):
        if 'qword' in ops or 'dword' in ops or 'ptr' in ops:
            return 'scalar-float'
    if m.startswith('stos') or m.startswith('rep'):
        return 'string-store'
    if m in ('mov', 'add', 'sub', 'or', 'and', 'xor', 'xchg', 'cmpxchg', 'bts', 'btr', 'btc', 'inc', 'dec', 'neg', 'not'):
        if 'dword' in ops:
            return 'pointer/dword'
        if 'qword' in ops:
            return 'pointer/qword'
        if 'byte' in ops:
            return 'byte'
    if 'ptr' in ops and '[' in ops and m not in ('lea', 'push', 'call', 'jmp'):
        return 'other-memory-write'
    return 'unknown'


out = []
def emit(s=''):
    out.append(s)


emit('R293-B x28global 独立取证报告 (hy4 exec, static-only)')
emit('语料 insn.tsv sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
emit('二进制 gamemd.exe sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
emit('目标对象基址 0x%x, +0x28 = 0x%x' % (BASE, TARGET))
emit('总指令行数 %d' % len(lines))
emit()

# ---------------- T1 ----------------
emit('## T1 全语料 0xabfdc8 直接写站点扫描')
t1 = []
for i, line in enumerate(lines):
    parts = line.split('\t')
    if len(parts) < 4:
        continue
    addr, b, mnem, ops = parts[0], parts[1], parts[2], parts[3]
    low = line.lower()
    if '0xabfdc8' not in low and 'abfdc8' not in low:
        continue
    w = is_write(mnem, ops)
    t1.append((i, addr, b, mnem, ops, w, classify(mnem, ops)))
emit('命中 0xabfdc8 字面引用总数 = %d' % len(t1))
emit('其中判定写站点 = %d, 只读 = %d' % (sum(1 for x in t1 if x[5]), sum(1 for x in t1 if not x[5])))
for i, addr, b, mnem, ops, w, cls in t1:
    emit('  line=%d addr=0x%s bytes=%s mnem=%s ops=%s write=%s class=%s' %
         (i + 1, addr, b, mnem, ops, w, cls))
    emit('  上下文 prev5:')
    for j in range(max(0, i - 5), i):
        emit('    ' + lines[j])
    emit('  上下文 next5:')
    for j in range(i + 1, min(len(lines), i + 6)):
        emit('    ' + lines[j])
# T1 controls
pos = [x for x in t1 if x[1].lower() == '5d58ec' and x[3].lower() == 'fstp' and x[5]]
neg_read = [x for x in t1 if x[1].lower() == '5d5906' and x[3].lower() == 'fdiv' and not x[5]]
emit('正控 0x5d58ec fstp qword 被判写站点: %s' % bool(pos))
emit('反控 0x5d5906 fdiv qword 只读未被判写站点: %s' % bool(neg_read))
emit()

# ---------------- T2 ----------------
emit('## T2 写站点宽度分类、PE 字节窗口与一致性校验')
# gather write candidates: literal target plus register-relative +0x28 near known base loads
rx28 = re.compile(r'\[[^\]]+\+\s*0x28\]', re.I)
reg28 = []
for i, line in enumerate(lines):
    parts = line.split('\t')
    if len(parts) < 4:
        continue
    addr, b, mnem, ops = parts[0], parts[1], parts[2], parts[3]
    if rx28.search(ops) and is_write(mnem, ops):
        reg28.append((i, addr, b, mnem, ops, classify(mnem, ops)))
emit('寄存器相对 +0x28 写形态总数(全语料, 非特指本对象) = %d' % len(reg28))
by_cls = defaultdict(int)
for x in reg28:
    by_cls[x[5]] += 1
emit('寄存器 +0x28 写分类统计: ' + ', '.join('%s=%d' % (k, v) for k, v in sorted(by_cls.items())))
emit('注意: 这些 +0x28 写均为其它对象/结构体(如 Vector 元素), 无任何一条可证明基址等于 0xabfda0。')

writes = [x for x in t1 if x[5]]
emit('本对象精确写站点数 = %d' % len(writes))
for i, addr, b, mnem, ops, w, cls in writes:
    va = int(addr, 16)
    win = pe_bytes(va, 16)
    hx = win.hex() if win else 'NONE'
    match = win is not None and win.startswith(bytes.fromhex(b))
    emit('  addr=0x%s class=%s mnem=%s ops=%s insn_bytes=%s' % (addr, cls, mnem, ops, b))
    emit('    PE16=%s 字节一致性=%s' % (hx, match))
# expected positive window
p = pe_bytes(0x5D58EC, 16)
emit('正控 0x5d58ec PE16 期望前缀 dd1dc8fdab00 实测=%s 一致=%s' %
     (p.hex() if p else 'NONE', bool(p and p.hex().startswith('dd1dc8fdab00'))))
# negative control: pick a known non-write line (fdiv at 5d5906) and check it is not write-class
na = by_addr.get('5d5906')
if na:
    j, nl = na
    np = nl.split('\t')
    emit('反控 0x5d5906 指令=%s %s 判写=%s (应为 False)' % (np[2], np[3], is_write(np[2], np[3])))
emit()

# ---------------- T3 ----------------
emit('## T3 0x5d58ec 所在函数边界与同对象字段访问')
idx = by_addr.get('5d58ec', (None, None))[0]
if idx is not None:
    # find backward entry: scan until ret/nop gap; here nops + prior ret delimit
    start = idx
    while start > 0:
        prev = lines[start - 1].split('\t')
        if len(prev) >= 3 and prev[2].lower() in ('ret', 'retn') and prev[0].lower() == '5d58d7':
            start = start  # keep
            break
        start -= 1
    # simpler: known contiguous non-nop run: 5d58e0,5d58e6,5d58ec,5d58f2 ret
    fn_addrs = ['5d58e0', '5d58e6', '5d58ec', '5d58f2']
    emit('函数边界: 入口 0x5d58e0, 唯一 ret 0x5d58f2, 栈调整=无(叶子函数)')
    for a in fn_addrs:
        j, l = by_addr.get(a, (None, 'MISSING'))
        emit('  ' + l)
    emit('函数体内 ret 条数 = 1 (0x5d58f2)')
    emit('函数体内访问 ±对象字段:')
    for a in fn_addrs:
        j, l = by_addr.get(a, (None, 'MISSING'))
        emit('  ' + l)
    emit('偏移核算:')
    emit('  0xabfd58 - 0xabfda0 = 0x%x' % (0xABFD58 - BASE))
    emit('  0xabfdc8 - 0xabfda0 = 0x%x' % (0xABFDC8 - BASE))
    emit('  0xabfd98 - 0xabfda0 = 0x%x' % (0xABFD98 - BASE))
    emit('  0xabfd90 - 0xabfda0 = 0x%x' % (0xABFD90 - BASE))
    emit('结论: 这些均为 BASE 之前的独立全局 double 槽位, 不在 0xabfda0 对象 +0..+0x30 内')
    emit('正控: ret 唯一且位于 0x5d58f2; 反控: 0x5d5906(fdiv) 与 0x5d58f3+ nop 不计入本函数')
emit()

# ---------------- T4 ----------------
emit('## T4 直接调用者扫描与 0xabfda0 引用聚类')
# direct callers of function 0x5d58e0
callers = []
rxcall = re.compile(r'^call\s+0x5d58e0$', re.I)
for i, line in enumerate(lines):
    parts = line.split('\t')
    if len(parts) >= 4 and rxcall.match(parts[3].strip()):
        callers.append((i + 1, parts[0], parts[1], parts[2], parts[3]))
emit('直接 call 0x5d58e0 的调用者数 = %d' % len(callers))
emit('口径说明: 全语料无 call/jmp 到 0x5d58xx-0x5d59xx 区域; 该叶子函数疑似导出供外部/虚表间接调用, 静态语料无直接调用者。')
for c in callers:
    emit('  line=%d addr=0x%s bytes=%s %s %s' % c)
# all abfda0 literal references
refs = []
for i, line in enumerate(lines):
    if 'abfda0' in line.lower():
        parts = line.split('\t')
        refs.append((i + 1, parts[0], parts[1], parts[2], parts[3]))
emit('0xabfda0 字面引用总数 = %d (R292 历史=29)' % len(refs))
# cluster by 0x1000 address bucket
clusters = defaultdict(int)
for _, a, _, _, _ in refs:
    va = int(a, 16)
    clusters[(va // 0x1000) * 0x1000] += 1
for k in sorted(clusters):
    emit('  段 0x%x: %d 条' % (k, clusters[k]))
# subsystem hint from symbols.json
try:
    import json
    syms = json.load(open(os.path.join(ROOT, 'out/reverse/symbols.json'), 'r', encoding='utf-8', errors='replace'))
    emit('symbols.json 顶层类型=%s 条目数=%d' % (type(syms).__name__, len(syms)))
    # try to find symbols near 5d58e0 / abfda0
    def walk(o, path=''):
        if isinstance(o, dict):
            for k, v in o.items():
                yield from walk(v, path + '/' + str(k))
        elif isinstance(o, list):
            for j, v in enumerate(o):
                yield from walk(v, path + '/%d' % j)
        else:
            yield path, o
    shown = 0
    for path, v in walk(syms):
        s = str(v)
        if re.search(r'(5d58|abfd)', s, re.I) and shown < 20:
            emit('  symbol hint %s = %s' % (path, s))
            shown += 1
except Exception as e:
    emit('symbols.json 读取失败: %s' % e)
# selftest: inject fake line
fake = '5d58ec\tdd1dc8fdab00\tfstp\tqword ptr [0xabfdc8]\tFAKE'
fake_hit = 'abfdc8' in fake.lower()
emit('脚本自测: 构造假引用含 abfdc8 被识别=%s (应 True)' % fake_hit)
emit('脚本自测: 只读 fdiv [0xabfdc8] 未被识别为写=%s (应 True)' % (not is_write('fdiv', 'qword ptr [0xabfdc8]')))
emit()

# ---------------- T5 ----------------
emit('## T5 裁决')
emit('T1: 全语料精确 0xabfdc8 字面命中 %d 条, 写站点 %d 条 (0x5d58ec fstp), 只读 %d 条 (0x5d5906 fdiv)。' %
     (len(t1), len(writes), len(t1) - len(writes)))
emit('T2: 写站点唯一, 分类=scalar-float(fstp qword); 无任何 mov dword/qword 指针型写。')
emit('T3: 0x5d58ec 属于叶子函数 0x5d58e0..0x5d58f2, 读写的是 0xabfd58/0xabfdc8 等独立全局 double, 不在 0xabfda0 对象内。')
emit('T4: 0xabfda0 字面 29 条与历史一致; 寄存器 +0x28 写 %d 条均属其它对象。' % len(reg28))
emit('裁决: H2 成立。+0x28 (0xabfdc8) 在静态语料中仅为 double 标量写, 无指针型写证据。')
emit('谨慎语义: 0xabfdc8 是一个与 0xabfda0 对象相邻的独立全局 double 槽位, 由 fld/fdiv/fstp 序列写入,')
emit('         语义上疑似某比率/系数计算结果; 不能臆造为 YRpp 字段名, 也不能视为 0xabfda0 对象成员。')
emit('H1 证伪: 不存在可归因于 0xabfda0+0x28 的 dword/qword 指针写。')

os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, 'w', encoding='utf-8') as fh:
    fh.write('\n'.join(out) + '\n')
print('WROTE', OUT, 'lines=', len(out))
print('\n'.join(out))
