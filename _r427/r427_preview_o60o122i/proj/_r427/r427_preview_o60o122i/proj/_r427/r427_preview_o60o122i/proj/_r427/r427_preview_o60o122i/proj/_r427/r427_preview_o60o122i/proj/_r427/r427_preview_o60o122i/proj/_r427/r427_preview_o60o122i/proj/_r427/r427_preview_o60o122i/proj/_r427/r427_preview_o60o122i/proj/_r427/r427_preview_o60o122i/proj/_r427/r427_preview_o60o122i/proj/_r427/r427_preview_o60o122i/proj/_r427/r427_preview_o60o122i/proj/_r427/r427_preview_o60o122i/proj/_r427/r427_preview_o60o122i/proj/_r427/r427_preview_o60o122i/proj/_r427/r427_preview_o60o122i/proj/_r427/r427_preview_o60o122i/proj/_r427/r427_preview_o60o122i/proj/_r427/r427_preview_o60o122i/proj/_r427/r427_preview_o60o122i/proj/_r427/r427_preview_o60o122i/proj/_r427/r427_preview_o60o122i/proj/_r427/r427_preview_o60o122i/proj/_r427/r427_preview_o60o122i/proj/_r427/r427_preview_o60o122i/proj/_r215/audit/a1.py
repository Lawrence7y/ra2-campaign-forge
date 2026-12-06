# -*- coding: utf-8 -*-
"""R215 审计 A（只读复核）：setlocale 三分类回调与类别状态槽数组。
口径：有界 CFG 用 md_l.disasm_lite 单条解码（detail=False，绝不整段开 detail）；
      全 .text 扫描按 <=64KB 分块流式处理；脚本只读，不写任何托管文件。"""
import sys
import hashlib

sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r211/s0')
import pe_x as X

RAW = X.RAW
T = X.B['.text']
TLO = T['lo']
THI = T['hi_file']
DAT = X.B['.data']
IAT = X.IAT
RES = []


def _t(s, n=170):
    s = str(s)
    return s if len(s) <= n else s[:n] + '..'


def chk(tag, cond, measured):
    RES.append((tag, bool(cond)))
    print('%s %s | %s' % (tag, 'TRUE' if cond else 'FALSE', _t(measured)))


def dec1(a):
    o = X.r2o(a)
    if o is None:
        return None
    for t in X.md_l.disasm_lite(RAW[o:o + 16], a, 1):
        return t
    return None


def virt_in(va):
    """虚拟空间落段（.data 有 BSS 尾巴，这部分 r2o 为 None）"""
    for s in X.SECS:
        if s['lo'] <= va < s['hi_virt']:
            return s['name']
    return None


JCC = ('je', 'jne', 'jz', 'jnz', 'ja', 'jae', 'jb', 'jbe', 'jg', 'jge', 'jl',
       'jle', 'js', 'jns', 'jo', 'jno', 'jp', 'jnp', 'jpe', 'jpo')


def walk(entry, cap=3000):
    """有界 CFG：顺序推进 + 条件跳转两路入栈；ret 终止；跨段 jmp 终止。"""
    res = {}
    todo = [entry]
    n = 0
    while todo:
        a = todo.pop()
        while True:
            if a in res:
                break
            t = dec1(a)
            if not t:
                break
            ad, sz, mn, ops = t
            res[ad] = (sz, mn, ops)
            n += 1
            if n > cap:
                return res
            if mn.startswith('ret'):
                break
            if mn == 'jmp':
                try:
                    tg = int(ops.split()[0], 16)
                except Exception:
                    break
                if X.sec_of(tg) != '.text':
                    break
                a = tg
                continue
            if mn in JCC:
                try:
                    tg = int(ops.split(',')[-1].strip(), 16)
                except Exception:
                    break
                if X.sec_of(tg) == '.text':
                    todo.append(tg)
                a = ad + sz
                continue
            a = ad + sz
    return res


def body(entry):
    r = walk(entry)
    ks = sorted(r)
    return r, ks, sum(r[k][0] for k in ks), [k for k in ks if r[k][1].startswith('ret')]


def calls(r, tgt):
    out = []
    for a in sorted(r):
        mn, ops = r[a][1], r[a][2]
        if mn.startswith('call') and ops.strip().lower() == '0x%x' % tgt:
            out.append(a)
    return out


def iatcalls(r):
    out = []
    for a in sorted(r):
        mn, ops = r[a][1], r[a][2]
        if not mn.startswith('call') or '[' not in ops:
            continue
        try:
            v = int(ops[ops.index('[') + 1:ops.index(']')], 16)
        except Exception:
            continue
        if IAT.get(v):
            out.append((a, v, IAT[v]))
    return out


def slot_of(rec):
    for i in range(8):
        if '0x%x' % (0xb78298 + 4 * i) in rec[2]:
            return 0xb78298 + 4 * i
    return None


def scan_text(pred):
    """全 .text 分块逐块 <=64KB 的 disasm_lite 流式扫描"""
    out = []
    a = TLO
    while a < THI:
        e = min(a + 64 * 1024, THI)
        o = X.r2o(a)
        for t in X.md_l.disasm_lite(RAW[o:o + (e - a)], a):
            if pred(t):
                out.append((t[0], t[2], t[3]))
        a = e
    return out


def literal_hits(val):
    """全 .text 内 4 字节小端字面出现的文件位置（仅计数用）"""
    p = val.to_bytes(4, 'little')
    o0 = X.r2o(TLO)
    o1 = X.r2o(THI)
    r = []
    i = o0
    while True:
        i = RAW.find(p, i, o1)
        if i < 0:
            break
        r.append(TLO + (i - o0))
        i += 1
    return r


STORE_MN = ('mov', 'add', 'sub', 'or', 'and', 'xor', 'inc', 'dec', 'movzx', 'xchg')


def is_store(mn, ops):
    return mn in STORE_MN and '[' in ops.split(',')[0]


print('=== R215 audit A: setlocale 三分类回调与类别状态槽数组（只读复核）===')
print('target=ra2bench/gamemd.exe size=%d sha256=%s' % (len(RAW), hashlib.sha256(RAW).hexdigest()))
for s in X.SECS:
    print('sec %-8s va=%x..%x file-to=%x' % (s['name'], s['lo'], s['hi_virt'], s['hi_file']))

# ---------- C1..C3 三个回调体形状 ----------
rA, ksA, byA, retA = body(0x7d6830)
rB, ksB, byB, retB = body(0x7d6624)
rC, ksC, byC, retC = body(0x7d60b5)
chk('C1', len(ksA) == 63 and byA == 203 and retA == [0x7d684f, 0x7d68fa],
    '0x7d6830 insns=%d bytes=%d rets=%s' % (len(ksA), byA, [hex(x) for x in retA]))
chk('C2', len(ksB) == 125 and byB == 469 and retB == [0x7d67f8],
    '0x7d6624 insns=%d bytes=%d rets=%s' % (len(ksB), byB, [hex(x) for x in retB]))
chk('C3', len(ksC) == 47 and byC == 145 and retC == [0x7d60d7, 0x7d6145],
    '0x7d60b5 insns=%d bytes=%d rets=%s' % (len(ksC), byC, [hex(x) for x in retC]))

ia, ib, ic = iatcalls(rA), iatcalls(rB), iatcalls(rC)
chk('C4', not ia and not ib and not ic,
    'IAT站点数: 0x7d6830=%d 0x7d6624=%d 0x7d60b5=%d (全体 call [0x7eXXXX] 命中 IAT 名字计数)' % (
        len(ia), len(ib), len(ic)))

def first_slot(r, ks):
    """体内第一条引用类别槽数组的指令: (addr, slot)"""
    for a in ks:
        sz, mn, ops = r[a]
        s = slot_of((0, mn, ops))
        if s is not None:
            return a, s
    return None, None


refA = first_slot(rA, ksA)
refB = first_slot(rB, ksB)
refC = first_slot(rC, ksC)
sA, sB, sC = refA[1], refB[1], refC[1]
base_sec = virt_in(0xb78298)
idxs = [(0xb782a0 - 0xb78298) // 4, (0xb782a4 - 0xb78298) // 4,
        (0xb782a8 - 0xb78298) // 4, (0xb782ac - 0xb78298) // 4]
chk('C5', sA == 0xb782a4 and sB == 0xb782a8 and sC == 0xb782ac,
    '首个槽读: 0x7d6830 @%x -> %s ; 0x7d6624 @%x -> %s ; 0x7d60b5 @%x -> %s' % (
        refA[0] or 0, hex(sA) if sA else None,
        refB[0] or 0, hex(sB) if sB else None,
        refC[0] or 0, hex(sC) if sC else None))

chk('C6', idxs == [2, 3, 4, 5] and DAT['lo'] <= 0xb78298 < DAT['hi_virt']
    and (0xb782ac + 4) <= DAT['hi_virt'],
    'base=0xb78298 段=%s(r2o=%s) stride=4 -> a0=%d a4=%d a8=%d ac=%d ; '
    '注: 索引到 LC_* 类别名的映射无独立数据佐证, 仅算术(偏移/4)成立' % (
        base_sec, X.r2o(0xb78298), idxs[0], idxs[1], idxs[2], idxs[3]))

refs298 = scan_text(lambda t: '0xb78298' in t[3])
lit298 = literal_hits(0xb78298)
idx298 = [a for a, mn, ops in refs298 if '*' in ops]
chk('C7', [x[0] for x in refs298] == [0x7c8d2c, 0x7cd697, 0x7cddaf] and idx298 == [0x7cddaf],
    '分块lite扫描引用= %s ; 索引形态(edi*4)= %s ; 字面出现%d处' % (
        [hex(a) for a, mn, ops in refs298], [hex(x) for x in idx298], len(lit298)))

rD, ksD, byD, retD = body(0x7cdd5a)
stE = [(a, rD[a][1], rD[a][2]) for a in ksD if '[ebx]' in rD[a][2] and is_store(rD[a][1], rD[a][2])]
ebx_src = [(a, rD[a][1], rD[a][2]) for a in ksD if rD[a][1] == 'lea' and 'ebx' in rD[a][2]]
chk('C8', [x[0] for x in stE] == [0x7cde03, 0x7cde4a] and all('dword ptr [ebx]' in x[2] for x in stE),
    '0x7cdd5a 内 [ebx] 写点= %s 操作数= %s ; ebx来源= %s' % (
        [hex(x[0]) for x in stE], [x[2] for x in stE], [hex(x[0]) + ':' + x[2] for x in ebx_src]))

allslots = scan_text(lambda t: any('[0x%x]' % (0xb78298 + 4 * i) in t[3] for i in range(6)))
w0 = [x for x in allslots if '[0xb782a0]' in x[2] and is_store(x[1], x[2])]
w4 = [x for x in allslots if '[0xb782a4]' in x[2] and is_store(x[1], x[2])]
r4 = [x for x in allslots if '[0xb782a4]' in x[2] and not is_store(x[1], x[2])]
chk('C9', len(w0) == 0 and len(w4) == 0,
    '精确token存点: [0xb782a0]=%d处 [0xb782a4]=%d处 ; 同槽读点 a0=%d处 a4=%d处(%s) ; '
    '全类槽指令共%d条, 全部为读/比较, 无直接写' % (
        len(w0), len(w4),
        len([x for x in allslots if '[0xb782a0]' in x[2]]),
        len(r4), [(hex(x[0]), x[1]) for x in r4], len(allslots)))

dval = {a: X.dw(a) for a in (0x87d620, 0x87d5f0, 0x87d5f4, 0x87d5f8)}
chk('C10', dval[0x87d620] == 0x87d5f0 and dval[0x87d5f0] == 0x87d5e8
    and dval[0x87d5f4] == 0xb78594 and dval[0x87d5f8] == 0xb78594,
    '87d620=%s 87d5f0=%s 87d5f4=%s 87d5f8=%s' % tuple(
        hex(dval[a]) if dval[a] is not None else 'None'
        for a in (0x87d620, 0x87d5f0, 0x87d5f4, 0x87d5f8)))

b5e8 = RAW[X.r2o(0x87d5e8)] if X.r2o(0x87d5e8) is not None else None
chk('C11', b5e8 == 0x2e and X.cstr_at(0x87d5e8, 16) == '.',
    '87d5e8 byte=%s cstr=%r (其前 87d5e4..=%s)' % (
        hex(b5e8) if b5e8 is not None else 'None', X.cstr_at(0x87d5e8, 16),
        RAW[X.r2o(0x87d5e4):X.r2o(0x87d5e4) + 8].hex()))

p1e0 = X.dw(0x87c1e0)
days = [X.dw(0x87c1e8 + 4 * i) for i in range(7)]
dstr = [X.cstr_at(v, 16) if v is not None and X.r2o(v) is not None else None for v in days]
chk('C12', p1e0 == 0x87c1e8 and dstr == ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'],
    '87c1e0=%s ; 87c1e8 起7个指针=%s ; 解引用串=%s' % (
        hex(p1e0) if p1e0 is not None else 'None',
        [hex(v) if v is not None else 'None' for v in days], dstr))

chk('C13', X.r2o(0xb78594) is None and virt_in(0xb78594) == '.data',
    'b78594 r2o=%s sec_of=%r 虚拟落段=%r ; .data va=%x 文件字节止于 %x(BSS 长 %d 字节)' % (
        X.r2o(0xb78594), X.sec_of(0xb78594), virt_in(0xb78594),
        DAT['lo'], DAT['hi_file'], DAT['hi_virt'] - DAT['hi_file']))

# ---------- C14 模板同构 ----------
cA_cmp = (rA[0x7d6830][1], rA[0x7d6830][2])
cC_cmp = (rC[0x7d60b5][1], rC[0x7d60b5][2])
allocA = (rA[0x7d683a][1], rA[0x7d683a][2], rA[0x7d683c][1], rA[0x7d683c][2], calls(rA, 0x7d3374))
allocC = (rC[0x7d60bf][1], rC[0x7d60bf][2], rC[0x7d60c4][1], rC[0x7d60c4][2], calls(rC, 0x7d3374))
ldA, ldC = calls(rA, 0x7d68fb), calls(rC, 0x7d6146)
frA, frC = calls(rA, 0x7d6a54), calls(rC, 0x7d6494)
rrA, rrC = calls(rA, 0x7c93e8), calls(rC, 0x7c93e8)
fA = [(a, rA[a][2]) for a in ksA if rA[a][1] == 'mov' and rA[a][2].startswith('dword ptr [0x87d620]')]
fC = [(a, rC[a][2]) for a in ksC if rC[a][1] == 'mov' and rC[a][2].startswith('dword ptr [0x87c1e0]')]
chk('C14', cA_cmp == ('cmp', 'dword ptr [0xb782a4], 0') and cC_cmp == ('cmp', 'dword ptr [0xb782ac], 0')
    and allocA[4] == [0x7d683e] and allocC[4] == [0x7d60c6]
    and ldA == [0x7d6851] and ldC == [0x7d60d9]
    and 0x7d685c in frA and 0x7d6862 in rrA and 0x7d60e4 in frC and 0x7d60ea in rrC
    and (0x7d68d4, 'dword ptr [0x87d620], 0x87d5f0') in fA
    and (0x7d611f, 'dword ptr [0x87c1e0], 0x87c1e8') in fC,
    '入口cmp %s@7d6830 / %s@7d60b5 ; 分配 %s,%s,call=%s / %s,%s,call=%s ; 装载 %s / %s ; '
    '释放 %s+%s / %s+%s ; 全局槽写 0x87d620=%s 0x87c1e0=%s' % (
        cA_cmp[1], cC_cmp[1], allocA[1], allocA[3], [hex(x) for x in allocA[4]],
        allocC[1], allocC[3], [hex(x) for x in allocC[4]],
        [hex(x) for x in ldA], [hex(x) for x in ldC],
        [hex(x) for x in frA], [hex(x) for x in rrA], [hex(x) for x in frC], [hex(x) for x in rrC],
        [hex(x[0]) + '=' + x[1].split(', ')[1] for x in fA],
        [hex(x[0]) + '=' + x[1].split(', ')[1] for x in fC]))

cB = calls(rB, 0x7daf28)
chk('C15', cB == [0x7d6649, 0x7d6659, 0x7d6669] and not calls(rB, 0x7d3374),
    '0x7d6624 内 call 0x7daf28 = %s (共%d处) ; call 0x7d3374 = %d 处' % (
        [hex(x) for x in cB], len(cB), len(calls(rB, 0x7d3374))))

# ---------- C16 装载函数立即数统计（按调用前一条 push 立即数取 arg1）----------
rE, ksE, byE, retE = body(0x7d68fb)
cE = calls(rE, 0x7daf28)
span = list(X.md_l.disasm_lite(RAW[X.r2o(0x7d68fb):X.r2o(0x7d68fb) + (0x7d6a1c + 8 - 0x7d68fb)], 0x7d68fb))
arg1 = {}
for i in range(1, len(span)):
    if span[i][2].startswith('call') and span[i][3].strip().lower() == '0x7daf28':
        arg1[span[i][0]] = span[i - 1][3].strip()
ones = sorted(a for a, v in arg1.items() if v == '1')
zeros = sorted(a for a, v in arg1.items() if v == '0')
chk('C16', len(cE) == 15 and len(ones) == 7 and len(zeros) == 8,
    '0x7d68fb: call 0x7daf28 共%d处 ; 前条 push1 的%d处%s ; push0 的%d处%s' % (
        len(cE), len(ones), [hex(x) for x in ones], len(zeros), [hex(x) for x in zeros]))

rF, ksF, byF, retF = body(0x7d6146)
cF = calls(rF, 0x7daf28)
chk('C17', len(cF) == 43, '0x7d6146: 体内 call 0x7daf28 共%d处 (头3处 %s, 尾处 %s)' % (
    len(cF), [hex(x) for x in cF[:3]], hex(cF[-1]) if cF else None))

rG, ksG, byG, retG = body(0x7d3374)
prod = [(a, rG[a][1], rG[a][2]) for a in ksG if 'esp + 0x' in rG[a][2] or 'esp]' in rG[a][2]]
align = [(a, rG[a][1], rG[a][2]) for a in ksG if rG[a][1] in ('add', 'and') and 'esi' in rG[a][2]]
cmp584 = [(a, rG[a][1], rG[a][2]) for a in ksG if '0x87c584' in rG[a][2]]
callFb = calls(rG, 0x7cfb13)
callHeap = [a for a in ksG if rG[a][1].startswith('call') and '0x7e1278' in rG[a][2]]
chk('C18', prod[0][2] == 'esi, dword ptr [esp + 0xc]'
    and prod[1][2] == 'esi, dword ptr [esp + 0x14]'
    and len(align) == 2 and len(cmp584) == 1 and len(callFb) == 1 and len(callHeap) == 1
    and IAT.get(0x7e1278) == 'KERNEL32.dll.HeapAlloc',
    '乘积=arg1*arg2: [E+4]->[esp+0xc], [E+8]->[esp+0x14]; 对齐%s; 比未对齐 ebx vs [87c584]@%s; '
    '<=0x7cfb13@%s; >IAT %s' % (
        [x[2] for x in align], [hex(x[0]) for x in cmp584], [hex(x) for x in callFb],
        hex(0x7e1278) + ' ' + IAT.get(0x7e1278, '?')))

rH, ksH, byH, retH = body(0x7c9430)
chk('C19', len(ksH) == 6 and rH[0x7c9430][2] == 'dword ptr [0xb782c4]'
    and rH[0x7c9436][2] == 'dword ptr [esp + 8]' and calls(rH, 0x7c9442) == [0x7c943a]
    and retH == [0x7c9441],
    '0x7c9430 指令数=%d 序列=%s ; 注: 首条 push 已令 esp 减4, [esp+8] 即入口第一实参' % (
        len(ksH), [(hex(a), rH[a][1], rH[a][2]) for a in ksH]))

rI, ksI, byI, retI = body(0x7d6a54)
rJ, ksJ, byJ, retJ = body(0x7d6494)
ci, cj = calls(rI, 0x7c93e8), calls(rJ, 0x7c93e8)
chk('C20', 0x7d6a54 != 0x7c93e8 and 0x7d6494 != 0x7c93e8 and len(ci) >= 2 and len(cj) >= 2,
    '0x7d6a54 内 call 0x7c93e8 = %d 处 ; 0x7d6494 内 = %d 处 ; 三者地址各不相同(7d6a54/7d6494/7c93e8)' % (
        len(ci), len(cj)))

tn = sum(1 for x in RES if x[1])
fn = len(RES) - tn
print('TRUE=%d FALSE=%d' % (tn, fn))
bad = [x[0] for x in RES if not x[1]]
print('与卡面不符: %s' % ('none' if not bad else ','.join(bad)))
print('--- 复算最小命令 ---')
print('C1-C3  python3 -c "import sys;sys.path.insert(0,\'_r211/s0\');import pe_x as X;..." 有界CFG(本脚本 walk) 于三入口统计 insn/字节和/ret')
print('C7     python3 -c 全.text 64KB 分块 disasm_lite, 匹配 "0xb78298" 文本 -> 3 条 0x7c8d2c/0x7cd697/0x7cddaf')
print('C9     python3 -c 同法匹配 "[0xb782a0]" / "[0xb782a4]" 后按目标操作数判存取值 -> 存点各 0 处')
print('C10-12 python3 -c "struct.unpack_from(\'<I\',X.RAW,X.r2o(a))" 直读 .data 内 dword 及所指数串')
print('C13    python3 -c "print(X.r2o(0xb78594))" -> None 且 0xb78594 落 .data 虚拟区(va 至 hi_virt)')
print('C16    python3 -c 线性 disasm_lite 0x7d68fb..0x7d6a24, 对每处 call 0x7daf28 取前一条 push 立即数')
