# -*- coding: utf-8 -*-
"""R228 EXEC T4/T5 修正：全量 disasm_lite（轻量元组，不含 detail），一次出全部结论。"""
import sys, struct, re, collections, hashlib
sys.path.insert(0, '_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

def dwh(va):
    return struct.unpack_from('<I', DATA, f2o(va))[0]

def hx(v):
    return '%08x' % v

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.skipdata = True
TEXT_OFF = f2o(TEXT_VA0)
TEXT_LEN = f2o(TEXT_VA1) - TEXT_OFF
INS = list(md.disasm_lite(DATA[TEXT_OFF:TEXT_OFF + TEXT_LEN], TEXT_VA0))
ADDR = [i[0] for i in INS]
IDX = {a: k for k, a in enumerate(ADDR)}
print('全量 disasm_lite 指令数=%d (无 detail)' % len(INS))

def raw_hits(val, sec=None):
    pat = struct.pack('<I', val)
    out = []
    for name, rva, vs, raw, rs in SECS:
        if sec and name != sec:
            continue
        st, en = raw, raw + rs
        while True:
            k = DATA.find(pat, st, en)
            if k < 0:
                break
            out.append(rva + IMAGEBASE + (k - raw))
            st = k + 1
    return out

CALLT = {int(o, 16) for a, sz, m, o in INS if m == 'call' and re.fullmatch(r'0x[0-9a-fA-F]+', o)}

# ---------- T4 ----------
print('\n=== T4 构造点：0x7ed480 / 0x7ed9bc 全部 .text dword 命中 + 指令归属 ===')
for val in (0x7ed480, 0x7ed9bc):
    rh = raw_hits(val, '.text')
    print('\n-- %s 命中 %d 处: %s' % (hx(val), len(rh), ' '.join(hx(x) for x in rh)))
    for va in rh:
        k = IDX.get(va)
        covered = None
        if k is None:
            # 落在某条指令立即数内部：二分找前一条指令
            import bisect
            j = bisect.bisect_right(ADDR, va) - 1
            if j >= 0 and ADDR[j] < va < ADDR[j] + INS[j][1]:
                covered = j
        if covered is not None:
            a, sz, m, o = INS[covered]
            print('  HIT %s -> 指令 %s: %s %s' % (hx(va), hx(a), m, o))
        else:
            print('  HIT %s -> 无对齐指令归属（未解码/对齐失败）' % hx(va))
            # 给出附近原始字节
            off = f2o(va)
            print('      bytes@%s = %s' % (hx(va), DATA[off-4:off+8].hex()))

# 构造点：0x7632a0..0x763330 (DER 构造器) 与 0x75e9c0..0x75ea80 (BASE 构造器候选)
print('\n=== T4-B 构造器完整体 0x763240..0x763340 ===')
for a, sz, m, o in INS:
    if 0x763240 <= a <= 0x763340:
        print('  %s %-8s %s' % (hx(a), m, o))
print('\n=== T4-C 0x75e9c0..0x75ea80 / 0x75ec40..0x75ece0 ===')
for lo, hi in ((0x75e9c0, 0x75ea80), (0x75ec40, 0x75ece0)):
    print('  -- [%s,%s)' % (hx(lo), hx(hi)))
    for a, sz, m, o in INS:
        if lo <= a < hi:
            print('     %s %-8s %s' % (hx(a), m, o))

# 从各命中点向上找函数入口（ret + padding 边界，或 call 目标）
print('\n=== T4-D 每个 vftable 立即数命中点的最近函数入口与初始化偏移序列 ===')
def find_entry(va):
    best = None
    for t in CALLT:
        if t <= va and va - t <= 0x1000:
            if best is None or t > best[0]:
                best = (t, 'CALL-TARGET')
    off = f2o(va)
    for k in range(off - 1, max(TEXT_OFF, off - 0x1000), -1):
        if DATA[k] == 0xc3 and DATA[k+1:k+3] in (b'\xcc\xcc', b'\x90\x90'):
            e = TEXT_VA0 + (k + 1 - TEXT_OFF)
            if best is None or e > best[0]:
                best = (e, 'RET+CC90')
            break
        if DATA[k] == 0xc2 and DATA[k+1:k+3] == b'\x04\x00' and DATA[k+3:k+4] == b'\xcc':
            e = TEXT_VA0 + (k + 4 - TEXT_OFF)
            if best is None or e > best[0]:
                best = (e, 'RET4+CC')
            break
    return best

for val in (0x7ed480, 0x7ed9bc):
    print('\n-- vftable %s' % hx(val))
    for va in raw_hits(val, '.text'):
        k = IDX.get(va)
        if k is None:
            import bisect
            j = bisect.bisect_right(ADDR, va) - 1
            if j >= 0 and ADDR[j] < va < ADDR[j] + INS[j][1]:
                k = j
        if k is None:
            continue
        a, sz, m, o = INS[k]
        okay = (m in ('mov', 'push') and (hx(val) in o.lower() or '%08x' % val in o.lower()))
        ent = find_entry(va)
        print('  HIT %s 指令 %s: %s %s [%s] 入口=%s' %
              (hx(va), hx(a), m, o, 'MOV/PUSH-IMM' if okay else 'OTHER',
               ('%s(%s)' % (hx(ent[0]), ent[1])) if ent else 'NONE'))
        if ent and okay:
            seq = []
            cnt = collections.Counter()
            for a2, sz2, m2, o2 in INS:
                if not (ent[0] <= a2 < va):
                    continue
                if m2 != 'mov':
                    continue
                mm = re.match(r'(?:dword ptr )?\[(\w+)(?:([+-])(0x[0-9a-fA-F]+|\d+))?\],', o2)
                if not mm:
                    continue
                n = 0
                if mm.group(2):
                    n = int(mm.group(4), 16) if mm.group(4).lower().startswith('0x') else int(mm.group(4))
                    if mm.group(3) == '-':
                        n = -n
                seq.append((mm.group(1), n))
                cnt[(mm.group(1), n)] += 1
            print('     入口->命中点 mov [reg+N] 序列: %s' %
                  ' '.join('%s%s' % (r, hx(n) if n >= 0 else '-'+hx(-n)) for r, n in seq))
            print('     次数: %s' % sorted((r, hx(n) if n>=0 else '-'+hx(-n), c) for (r,n), c in cnt.items()))

# ---------- T5 ----------
print('\n=== T5 独立复算 ===')
VAL = 0x6f06e0
rawh = raw_hits(VAL)
print('-- 全文件逐段 raw dword %s 出现 %d 次: %s' % (hx(VAL), len(rawh), ' '.join(hx(x) for x in rawh) or '0'))
sites = [(a, m, o) for a, sz, m, o in INS if m in ('call', 'jmp') and o.lower() == hx(VAL)]
print('-- 全 .text 对齐 call/jmp 立即数 = %s 站点 %d: %s' % (hx(VAL), len(sites),
      ' '.join('%s %s %s' % (hx(a), m, o) for a, m, o in sites) or '0'))
# 索引 2/3 正确性自检
print('-- 自检: disasm_lite 元组下标 [2]=mnemonic [3]=op_str，样例=', INS[0])
