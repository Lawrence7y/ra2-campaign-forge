# -*- coding: utf-8 -*-
"""R228 EXEC 单命令取证：T1..T5，64KB 分块流式 disasm_lite，不常驻全表。"""
import sys, struct, re, collections, hashlib, bisect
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

def stream_text():
    """64KB 分块 + 15 字节重叠 carry，保证指令边界对齐；只逐块持有 ~65K 条。"""
    CH = 65536
    carry = b''
    cur = TEXT_VA0
    pos = 0
    while pos < TEXT_LEN:
        chunk = DATA[TEXT_OFF + pos: TEXT_OFF + min(pos + CH, TEXT_LEN)]
        buf = carry + chunk
        bva = cur - len(carry)
        out = list(md.disasm_lite(buf, bva))
        if not out:
            break
        limit = bva + len(buf)
        cut = None
        for a, sz, mn, op in out:
            if a + sz <= limit - 15:
                cut = a + sz
        if cut is None:
            break
        for a, sz, mn, op in out:
            if a >= cut:
                break
            yield a, sz, mn, op
        carry = buf[cut - bva:]
        cur = cut
        pos += len(chunk)

def raw_hits(val, only_sec=None):
    pat = struct.pack('<I', val)
    res = []
    for n, rva, vs, raw, rs in SECS:
        if only_sec and n != only_sec:
            continue
        st, en = raw, raw + rs
        while True:
            k = DATA.find(pat, st, en)
            if k < 0:
                break
            res.append((rva + IMAGEBASE + (k - raw), n))
            st = k + 1
    return res

REG = r'(?:esi|ecx|eax|edx|edi|ebp|ebx)'
pat_off = re.compile(r'\[(%s)\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]' % REG)
def offs(lines):
    s, w, rmw = collections.Counter(), collections.Counter(), collections.Counter()
    for a, m, o in lines:
        first = o.split(',')[0].strip()
        memdest = bool(re.fullmatch(r'(?:(?:byte|word|dword) ptr )?\[[^\]]+\]', first))
        ismv = m.startswith('mov')
        isrmw = m in ('and', 'or', 'xor', 'add', 'sub', 'inc', 'dec', 'not', 'neg')
        for mt in pat_off.finditer(o):
            v = int(mt.group(3), 16) if mt.group(3).lower().startswith('0x') else int(mt.group(3))
            v = v if mt.group(2) == '+' else -v
            key = (mt.group(1), v)
            s[key] += 1
            if memdest and ismv:
                w[key] += 1
            if memdest and isrmw:
                rmw[key] += 1
    return s, w, rmw

def classify(L):
    ev = []
    for a, m, o in L:
        if m == 'test' and re.search(r',\s*1\s*$', o):
            ev.append(('TEST1', a, m, o))
        if m.startswith('ret'):
            ev.append(('RET%d' % (4 if re.search(r'\b4\s*$', o) else 0), a, m, o))
        if m == 'call':
            ev.append(('CALL', a, m, o))
        if m == 'shr' and re.search(r',\s*2\s*$', o):
            ev.append(('SHR2', a, m, o))
        if m in ('inc', 'dec'):
            ev.append(('INCDEC', a, m, o))
        if m == 'lea' and re.search(r'\*4\]', o):
            ev.append(('LEA4', a, m, o))
        if m == 'sub' and re.match(r'^\w+,\s*\w+$', o):
            ev.append(('SUBPTR', a, m, o))
        if m == 'cmp' and len(re.findall(r'\[\w+(?:[+-](?:0x)?[0-9a-fA-F]+)?\]', o)) >= 2:
            ev.append(('CMP2MEM', a, m, o))
        if m in ('jl', 'jge', 'jle', 'jg', 'jne', 'je'):
            ev.append((m.upper(), a, m, o))
    types = []
    tags = {e[0] for e in ev}
    rets = [e for e in ev if e[0].startswith('RET')]
    has_ret4 = any(e[0] == 'RET4' for e in rets)
    has_ret0 = any(e[0] == 'RET0' for e in rets)
    if 'TEST1' in tags and has_ret4 and 'CALL' in tags and has_ret0:
        types.append('SCALAR_DELETING_DTOR')
    calls = [e for e in ev if e[0] == 'CALL']
    if any(re.search(r'0x7c8b3d', e[3]) for e in calls):
        types.append('MEM_FREE_7C8B3D')
    # 下标取元素 eax,[reg+4] -> eax,[eax+reg*4]
    for i in range(len(L) - 1):
        if L[i][1] == 'mov' and re.search(r'^eax,\s*dword ptr \[\w+\+4\]$', L[i][2]):
            if L[i+1][1] == 'mov' and re.search(r'^eax,\s*dword ptr \[eax\+\w+\*4\]', L[i+1][2]):
                types.append('INDEX_ELEM')
    if 'SHR2' in tags and 'SUBPTR' in tags and has_ret4:
        types.append('FIND_INDEX')
    if 'INCDEC' in tags and 'CMP2MEM' not in tags and any(e[0] in ('JL','JGE','JLE','JG') for e in ev):
        types.append('LINEAR_LOOP_CAND')
    if 'CMP2MEM' in tags and 'JNE' in tags:
        types.append('ARRAY_CMP_CAND')
    if 'LEA4' in tags and any(x[1] == 'push' for x in L):
        types.append('CAPACITY_CAND')
    return (types or ['UNKNOWN']), ev, calls

print('=== SHA256 ===')
print(hashlib.sha256(DATA).hexdigest())

DIS = []
# ---------- T1 ----------
print('\n=== T1 槽表 ===')
TAB = [('BASE', 0x7ed480), ('DER', 0x7ed9bc)]
slots = {}
for tag, vt in TAB:
    print('-- %s vftable %s, 前置 dword @%s = %s (%s)' %
          (tag, hx(vt), hx(vt-4), hx(dwh(vt-4)), sec_of(dwh(vt-4))))
    if tag == 'BASE' and dwh(vt-4) != 0x8055e0:
        DIS.append('T1 BASE 前置 dword 实为 %s (主张 0x8055e0)' % hx(dwh(vt-4)))
    if tag == 'DER' and dwh(vt-4) != 0x805b10:
        DIS.append('T1 DER 前置 dword 实为 %s (主张 0x805b10)' % hx(dwh(vt-4)))
    slots[tag] = [dwh(vt + 4*i) for i in range(7)]
    for i, a in enumerate(slots[tag]):
        print('   slot%d @%s -> %s  sec=%s' % (i, hx(vt+4*i), hx(a), sec_of(a)))
same = [i for i in range(7) if slots['BASE'][i] == slots['DER'][i]]
diff = [i for i in range(7) if slots['BASE'][i] != slots['DER'][i]]
print('同址槽 %d 个: %s' % (len(same), same))
print('异址槽 %d 个: %s' % (len(diff), diff))
alls = slots['BASE'] + slots['DER']
uniq = sorted(set(alls))
print('去重函数入口 %d 个: %s' % (len(uniq), ' '.join(hx(x) for x in uniq)))

# ---------- T2 / T3 ----------
print('\n=== T2 每个函数体完整反汇编（入口 -> 第一个 ret，<=60 条） ===')
G_s, G_w, G_r = collections.Counter(), collections.Counter(), collections.Counter()
bodies = {}
for tag, vt in TAB:
    for i in range(7):
        a = slots[tag][i]
        key = (tag, i, a)
        out = []
        off = f2o(a)
        for ins in md.disasm(DATA[off:off+1024], a):
            out.append((ins.address, ins.mnemonic, ins.op_str))
            if ins.mnemonic.startswith('ret') or len(out) >= 60:
                break
        bodies[key] = out
        print('\n--- %s slot%d entry=%s  insn=%d ---' % (tag, i, hx(a), len(out)))
        for ad, m, o in out:
            print('    %s %-8s %s' % (hx(ad), m, o))
        types, ev, calls = classify(out)
        print('    判类: %s' % (' + '.join(types)))
        print('    判据: %s' % ('; '.join('%s@%s %s %s' % e for e in ev) if ev else 'NONE'))
        print('    CALL目标: %s' % (' '.join(hx(int(x[2].split()[-1],16)) if x[2].lower().startswith('0x') else x[2] for x in calls) or 'NONE'))
        s, w, rw = offs(out)
        G_s.update(s); G_w.update(w); G_r.update(rw)
        print('    访问偏移: %s' % sorted((hx(v) if v >= 0 else '-'+hx(-v), r, c) for (r,v),c in s.items()))
        print('    写(mov 目的): %s' % sorted((hx(v) if v >= 0 else '-'+hx(-v), r, c) for (r,v),c in w.items()))
        print('    读改写(and/or/...): %s' % sorted((hx(v) if v >= 0 else '-'+hx(-v), r, c) for (r,v),c in rw.items()))

print('\n=== T3 全局按基址寄存器分组（14 体合计；读=全部访问-写，另列 RMW） ===')
byreg = collections.defaultdict(lambda: [collections.Counter(), collections.Counter(), collections.Counter()])
for (r, v), c in G_s.items(): byreg[r][0][v] += c
for (r, v), c in G_w.items(): byreg[r][1][v] += c
for (r, v), c in G_r.items(): byreg[r][2][v] += c
for r in sorted(byreg):
    s, w, rw = byreg[r]
    print('  [%s] 访问总数=%d 集合=%s' % (r, sum(s.values()),
          sorted((hx(v) if v>=0 else '-'+hx(-v), c) for v,c in s.items())))
    print('  [%s] 写总数=%d 集合=%s' % (r, sum(w.values()),
          sorted((hx(v) if v>=0 else '-'+hx(-v), c) for v,c in w.items())))
    print('  [%s] RMW总数=%d 集合=%s' % (r, sum(rw.values()),
          sorted((hx(v) if v>=0 else '-'+hx(-v), c) for v,c in rw.items())))
    print('  [%s] 纯读总数=%d' % (r, sum(s.values())-sum(w.values())-sum(rw.values())))

# ---------- T4 ----------
print('\n=== T4 构造点：.text 中 dword 0x7ed480 / 0x7ed9bc 全部命中 ===')
CALLT = set()
IMM_HITS = []
JMP06 = []
nstream = 0
for a, sz, mn, op in stream_text():
    nstream += 1
    if mn == 'call' and re.fullmatch(r'0x[0-9a-fA-F]+', op):
        CALLT.add(int(op, 16))
    if mn in ('call', 'jmp') and op.lower() == '0x6f06e0':
        JMP06.append((a, mn, op))
    if '0x7ed480' in op or '0x7ed9bc' in op:
        IMM_HITS.append((a, sz, mn, op))
print('流式指令总数=%d；直接 call 目标集合=%d；解码含表地址的指令=%d' % (nstream, len(CALLT), len(IMM_HITS)))

def find_entry(a):
    cands = []
    for t in CALLT:
        if t <= a and a - t <= 0x800:
            cands.append((t, 'CALLT'))
    # ret + padding 边界
    o = f2o(a)
    for k in range(o-1, max(TEXT_OFF, o-0x800), -1):
        if DATA[k] == 0xc3 and DATA[k+1:k+3] in (b'\xcc\xcc', b'\x90\x90'):
            cands.append((TEXT_VA0 + (k+1-TEXT_OFF), 'RET+CC/90')); break
        if DATA[k] == 0xc2 and DATA[k+1:k+3] == b'\x04\x00' and DATA[k+3:k+4] == b'\xcc':
            cands.append((TEXT_VA0 + (k+4-TEXT_OFF), 'RET4+CC')); break
    if not cands:
        return None, []
    return max(cands, key=lambda x: x[0]), sorted(cands)

for val in (0x7ed480, 0x7ed9bc):
    rh = raw_hits(val, '.text')
    print('\n-- 立即数 %s：.text 原始 dword 命中 %d 处：%s' % (hx(val), len(rh), ' '.join(hx(x[0]) for x in rh)))
    for va, sn in rh:
        owner = [x for x in IMM_HITS if x[0] <= va < x[0] + x[1]]
        if owner:
            a, sz, mn, op = owner[0]
            mm = re.match(r'mov\s+(?:dword ptr )?\[(\w+)(?:([+-])(0x[0-9a-fA-F]+|\d+))?\],', op)
            if mm and mn == 'mov':
                reg = mm.group(1)
                if mm.group(2) is None:
                    N = 0
                else:
                    n = int(mm.group(4), 16) if mm.group(4).lower().startswith('0x') else int(mm.group(4))
                    N = n if mm.group(3) == '+' else -n
                form = 'MOV_MEM_IMM reg=%s N=%s(%s)' % (reg, hx(N) if N>=0 else '-'+hx(-N), N)
            else:
                reg, N, form = None, None, 'OTHER形态'
            print('  HIT %s -> 指令起点 %s: %s %s   [%s]' % (hx(va), hx(a), mn, op, form))
            print('     起点后 8 条:')
            c = 0
            for i in md.disasm(DATA[f2o(a):f2o(a)+128], a, count=8):
                print('       %s %-8s %s' % (hx(i.address), i.mnemonic, i.op_str)); c += 1
            if c == 0:
                print('       (无)')
            if reg:
                ent, cands = find_entry(a)
                print('     入口候选: %s  选择=%s' % (' '.join('%s(%s)' % (hx(x[0]),x[1]) for x in cands), hx(ent[0]) if ent else 'NONE'))
                if ent:
                    seq = []
                    cnt = collections.Counter()
                    for i in md.disasm(DATA[f2o(ent[0]):f2o(ent[0])+2048], ent[0]):
                        if i.mnemonic.startswith('ret'):
                            break
                        mm2 = re.match(r'mov\s+(?:dword ptr )?\[(%s)(?:([+-])(0x[0-9a-fA-F]+|\d+))?\],' % reg, i.op_str)
                        if mm2 and i.mnemonic == 'mov':
                            if mm2.group(2) is None:
                                n2 = 0
                            else:
                                n2 = int(mm2.group(4), 16) if mm2.group(4).lower().startswith('0x') else int(mm2.group(4))
                                n2 = n2 if mm2.group(3) == '+' else -n2
                            seq.append(n2); cnt[n2] += 1
                    print('     构造器入口 %s 对 [%s] 初始化偏移序列(出现序): %s' %
                          (hx(ent[0]), reg, ' '.join(hx(n) if n>=0 else '-'+hx(-n) for n in seq)))
                    print('     构造器偏移出现次数: %s' % sorted((hx(n) if n>=0 else '-'+hx(-n), c) for n,c in cnt.items()))
        else:
            print('  HIT %s -> 未找到涵盖它的已解码指令（对齐失败或未解码）' % hx(va))

# ---------- T5 ----------
print('\n=== T5 独立复算 ===')
for tag, vt in TAB:
    print('-- %s 表 %s 向后 8 dword:' % (tag, hx(vt)))
    first_non = None
    for i in range(8):
        ad = vt + 4*i
        v = dwh(ad)
        sc = sec_of(v)
        print('   +%02d @%s = %s sec=%s' % (i, hx(ad), hx(v), sc))
        if sc != '.text' and first_non is None:
            first_non = (i, ad, v, sc)
    if first_non and first_non[0] == 7:
        print('   结论: 恰 7 个连续 .text 指针；表尾(首个非.text dword) @%s = %s (%s)' %
              (hx(first_non[1]), hx(first_non[2]), first_non[3]))
    else:
        print('   结论: DISAGREE —— 首个非.text 出现于 i=%s' % (first_non[0] if first_non else 'NONE'))
        DIS.append('T5 %s 表非恰好 7 个连续 .text 指针' % tag)

VAL = 0x6f06e0
rawh = raw_hits(VAL)
print('-- 全文件逐段 raw dword %s 出现 %d 次: %s' % (hx(VAL), len(rawh),
      ' '.join('%s@%s(%s)' % (hx(a), n, hx(a)) for a,n in rawh) or '0'))
print('-- 全 .text 对齐 call/jmp 立即数 = %s 站点 %d: %s' % (hx(VAL), len(JMP06),
      ' '.join('%s %s %s' % (hx(a), m, o) for a,m,o in JMP06) or '0'))

print('\nSUMMARY: ' + ('CLEAN' if not DIS else 'DISAGREE: ' + ' | '.join(DIS)))
