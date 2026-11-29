# -*- coding: utf-8 -*-
"""R216 审计卡 A（只读复核，家族 deepseek）：
locale 装载器/释放器 偏移集闭合 + 分配三入口 + 0x7daf28 定体。
只读脚本：不写任何托管文件。

口径说明（全部可复算）：
 1) 有界 CFG：capstone detail=False 单条解码（每步只看 64 字节窗口），
    顺序推进 + 条件跳转两路入栈 + 无条件 jmp 跟随 + ret/int3/hlt 终止，访问集上限 30000。
 2) 全 .text 检索：pe_x.md_l（skipdata）按 64KB 块流式生成，块尾 16 字节重叠后按
    「起始地址必须落在本块内」去重；不常驻指令对象，绝不对整段 .text 开 detail=True。
 3) 交叉校验：E8 rel32 字节级扫描（任意对齐）复算调用者；dword 小端字节串全位置扫描。
 4) 栈实参：对函数体顺序做一次前向栈模拟（push 4 字节、pop 4、add/sub esp 按 4 取整），
    取到 call 站点时栈上第 4 个单元即第 4 个实参（最早压栈者），再回溯该 push 源操作数
    的寄存器符号值（lea/mov [esi+off] / add/sub 立即数；eax/ecx/edx 遇 call 失效，
    esi/edi/ebx 视为被调方保留）。
"""
import sys
import re
import struct
import hashlib

sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r211/s0')
import pe_x as X
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

RAW = X.RAW
T = X.B['.text']
TLO = T['lo']
THI = T['hi_file']
MD = Cs(CS_ARCH_X86, CS_MODE_32)
MD.detail = False
JCC = frozenset('je jne jz jnz ja jae jb jbe jg jge jl jle js jns jo jno jp jnp jpe jpo'.split())
REGS = frozenset('eax ebx ecx edx esi edi ebp'.split())
NOWRITE = frozenset('test cmp nop push xchg'.split()) | JCC
KEEP = frozenset('esi edi ebx'.split())
RES = []


def _t(s, n=165):
    s = str(s)
    return s if len(s) <= n else s[:n] + '..'


def chk(tag, cond, measured):
    RES.append((tag, bool(cond), str(measured)))
    print('%s %s | %s' % (tag, 'TRUE' if cond else 'FALSE', _t(measured)))


def hx(v):
    return '0x%x' % v


def num(s):
    try:
        return int(s, 0)
    except Exception:
        return None


def esi_off(s):
    """从 'dword ptr [esi + 0x1c]' / '[esi]' 取偏移。"""
    m = re.search(r'\[esi\s*\+\s*(0x[0-9a-f]+|\d+)\]', s)
    if m:
        return num(m.group(1))
    if re.search(r'\[esi\]', s):
        return 0
    return None


# ---------------- 有界 CFG ----------------
def walk(entry, cap=30000):
    res = {}
    todo = [entry]
    while todo and len(res) < cap:
        a = todo.pop()
        while True:
            if a in res or not (TLO <= a < THI):
                break
            o = X.r2o(a)
            if o is None:
                break
            got = None
            for i in MD.disasm(RAW[o:o + 64], a):
                got = (i.address, i.size, i.mnemonic, i.op_str)
                break
            if not got:
                break
            ad, sz, mn, ops = got
            res[ad] = got
            if mn.startswith('ret') or mn in ('int3', 'hlt'):
                break
            if mn == 'jmp':
                t = num(ops.split()[0]) if ops.startswith('0x') else None
                if t is not None and TLO <= t < THI:
                    a = t
                    continue
                break
            if mn in JCC:
                t = num(ops.split()[0]) if ops.startswith('0x') else None
                if t is not None and TLO <= t < THI:
                    todo.append(t)
                a = ad + sz
                continue
            a = ad + sz
    ks = sorted(res)
    return res, ks, sum(res[k][1] for k in ks)


PROF = {}


def prof(entry):
    if entry not in PROF:
        res, ks, bs = walk(entry)
        seq = [res[k] for k in ks]
        PROF[entry] = (seq, len(ks), bs,
                       [k for k in ks if res[k][2].startswith('ret')], set(ks))
    return PROF[entry]


def call_sites(seq, target):
    tg = hx(target)
    return [r[0] for r in seq if r[2] == 'call' and r[3] == tg]


# ---------------- 全 .text 流式扫描 ----------------
def sweep():
    CH = 0x8000
    a = TLO
    while a < THI:
        n = min(CH, THI - a)
        o = X.r2o(a)
        lim = min(n + 16, THI - a)
        for t in X.md_l.disasm_lite(RAW[o:o + lim], a):
            if t[0] < a + n:
                yield t
        a += n


def text_blob():
    return RAW[X.r2o(TLO):X.r2o(TLO) + (THI - TLO)]


def addr_sites(addr):
    pat = re.compile(r'(?:^|[^0-9a-f])%s(?:$|[^0-9a-f])' % ('0x%x' % addr))
    return [(t[0], t[2], t[3]) for t in sweep() if pat.search(t[3])]


def byte_pat(addr):
    blob = text_blob()
    b = struct.pack('<I', addr)
    out = []
    p = blob.find(b)
    while p >= 0:
        out.append(TLO + p)
        p = blob.find(b, p + 1)
    return out


def e8_callers(target):
    blob = text_blob()
    n = len(blob)
    out = []
    p = blob.find(b'\xe8')
    while p >= 0:
        if p + 5 <= n:
            if TLO + p + 5 + struct.unpack_from('<i', blob, p + 1)[0] == target:
                out.append(TLO + p)
        p = blob.find(b'\xe8', p + 1)
    return out


def xref_to(target):
    tg = hx(target)
    return [t[0] for t in sweep() if t[2] in ('call', 'jmp') and t[3] == tg]


# ---------------- 前向栈模拟取实参 ----------------
def simulate(seq, callee):
    """返回 [(call_site, kind, off, push_src, push_addr, stack_len)]，kind in off/self/other。"""
    reg = {'esi': ('self', 0)}   # 入口 [esp+8] 类指针按 self 处理
    stk = []
    out = []
    tg = hx(callee)
    for i, r in enumerate(seq):
        mn, ops = r[2], r[3]
        parts = [x.strip() for x in ops.split(',')]
        if mn == 'push':
            src = parts[0]
            if src in REGS:
                stk.append((r[0], reg.get(src, ('other', None)), src))
            else:
                o = esi_off(src)
                stk.append((r[0], ('off', o) if o is not None else ('other', None), src))
        elif mn == 'pop':
            if len(parts) == 1 and parts[0] in REGS:
                reg[parts[0]] = ('other', None)
            if stk:
                stk.pop()
        elif mn in ('add', 'sub') and parts[0] == 'esp' and len(parts) == 2:
            v = num(parts[1]) or 0
            k = abs(v) // 4
            if mn == 'add':
                for _ in range(min(k, len(stk))):
                    stk.pop()
            else:
                for _ in range(k):
                    stk.append((0, ('pad', None), '<pad>'))
        elif len(parts) == 2 and mn not in NOWRITE:
            d, src = parts
            if d in REGS:
                if mn in ('lea', 'mov'):
                    o = esi_off(src)
                    if o is not None:
                        reg[d] = ('off', o)
                    elif '[esp' in src or '[ebp' in src:
                        reg[d] = ('self', 0)
                    else:
                        reg[d] = ('other', None)
                elif mn in ('add', 'sub'):
                    v = num(src)
                    cur = reg.get(d, ('other', None))
                    if v is not None and cur[0] in ('off', 'self'):
                        reg[d] = ('off', (cur[1] or 0) + (v if mn == 'add' else -v))
                    else:
                        reg[d] = ('other', None)
                else:
                    reg[d] = ('other', None)
        if mn == 'call' or mn.startswith('ret') or mn == 'leave':
            if mn == 'call' and ops == tg:
                top = stk[-4] if len(stk) >= 4 else (None, ('short', None), '?')
                kind, off = top[1]
                out.append((r[0], kind, off, top[2], top[0], len(stk)))
            stk = []
            reg = dict((k, v) for k, v in reg.items() if k in KEEP)
    return out


def arg4_offsets(entry, callee):
    rows = simulate(prof(entry)[0], callee)
    offs = [(r[0], r[1], r[2]) for r in rows if r[1] in ('off', 'self')]
    bad = [(r[0], r[3], r[1]) for r in rows if r[1] not in ('off', 'self')]
    vals = [r[2] or 0 for r in offs]
    return rows, vals, bad


def free_offsets(entry, callee):
    """被调方调用点前一条 push 的 [esi+off]（含寄存器回溯）。"""
    seq = prof(entry)[0]
    rows = []
    for i, r in enumerate(seq):
        if r[2] != 'call' or r[3] != hx(callee):
            continue
        src = seq[i - 1]
        if src[2] != 'push':
            rows.append((r[0], None, src[2] + ' ' + src[3]))
            continue
        o = esi_off(src[3])
        if o is None and src[3] in REGS:
            for j in range(i - 2, max(-1, i - 12), -1):
                m2, o2 = seq[j][2], seq[j][3]
                if m2 in ('call',) or m2.startswith('ret'):
                    break
                q = [x.strip() for x in o2.split(',')]
                if len(q) == 2 and q[0] == src[3] and m2 in ('lea', 'mov'):
                    o = esi_off(q[1])
                    break
        rows.append((r[0], o, src[3]))
    vals = [r[1] for r in rows if r[1] is not None]
    bad = [(r[0], r[2]) for r in rows if r[1] is None]
    return rows, vals, bad


print('=== 正控 ===')
print(' sha256=%s size=%d .text=%08x..%08x n=%d' % (
    hashlib.sha256(RAW).hexdigest(), len(RAW), TLO, THI, THI - TLO))
print(' IAT[0x7e1278]=%s IAT[0x7e1200]=%s' % (X.iatn(0x7e1278), X.iatn(0x7e1200)))

for e in (0x7d68fb, 0x7d6146, 0x7daf28, 0x7d6a54, 0x7d6494, 0x7c9430, 0x7c9442,
          0x7c946e, 0x7d06e8, 0x7d6a1d, 0x7d6830, 0x7d60b5):
    seq, n, bs, rets, _ = prof(e)
    print(' body %08x n=%3d bytes=%3d rets=%-18s end=%08x' % (
        e, n, bs, ','.join('%08x' % r for r in rets), seq[-1][0] + seq[-1][1]))

# ================= C1..C5 =================
seq, n, bs, rets, _ = prof(0x7d68fb)
chk('C1', n == 124 and bs == 290 and rets == [0x7d6a1c],
    '0x7d68fb n=%d bytes=%d rets=%s' % (n, bs, [hex(r) for r in rets]))
c2 = call_sites(seq, 0x7daf28)
chk('C2', len(c2) == 15,
    '0x7d68fb call 0x7daf28=%d sites=%s' % (len(c2), [hex(a) for a in c2]))

seq46, n46, b46, r46, _ = prof(0x7d6146)
chk('C3', n46 == 334 and b46 == 846 and r46 == [0x7d6493],
    '0x7d6146 n=%d bytes=%d rets=%s' % (n46, b46, [hex(r) for r in r46]))
c4 = call_sites(seq46, 0x7daf28)
chk('C4', len(c4) == 43,
    '0x7d6146 call 0x7daf28=%d 首3=%s 尾1=%08x' % (
        len(c4), [hex(a) for a in c4[:3]], c4[-1] if c4 else 0))

seqAf, nAf, bAf, rAf, _ = prof(0x7daf28)
chk('C5', nAf == 123 and bAf == 312 and rAf == [0x7dafd4],
    '0x7daf28 n=%d bytes=%d rets=%s' % (nAf, bAf, [hex(r) for r in rAf]))

# ================= C6 / C7 =================
bymap = {r[0]: r for r in seqAf}
cmp1 = [r[0] for r in seqAf if r[2] == 'cmp' and r[3] == 'dword ptr [ebp + 8], 1']
cmp0 = [r[0] for r in seqAf if r[2] == 'cmp' and r[3] == 'dword ptr [ebp + 8], 0']
wr = bymap.get(0x7dafbd)
pv = bymap.get(0x7dafba, (0, 0, '', ''))
c6 = (bool(cmp1) and bool(cmp0) and wr[2] == 'mov' and 'dword ptr [ecx]' in wr[3] and
      wr[3].endswith(', eax') and pv[3] == 'ecx, dword ptr [ebp + 0x14]')
chk('C6', c6, 'cmp[ebp+8],1@%s ; cmp,0@%s ; 取参4=%s@%s ; 写@7dafbd=%s %s' % (
    [hex(a) for a in cmp1], [hex(a) for a in cmp0], pv[3], hex(pv[0]), wr[2], wr[3]))

w1 = [(r[0], r[3]) for r in seqAf if r[2] == 'mov' and r[3].startswith('dword ptr [ebp + 8],')]
chk('C7', w1 == [(0x7daf50, 'dword ptr [ebp + 8], ebx'),
                 (0x7daf96, 'dword ptr [ebp + 8], 1')] and
    bymap.get(0x7daf3e, (0, 0, '', ''))[3] == 'ebx, ebx',
    '参数1写点=%s ; xor ebx,ebx@%s (故 7daf50 写的是 0)' % (
        [(hex(a), o) for a, o in w1], hex(0x7daf3e)))

# ================= C8 / C9 =================
c8 = call_sites(seqAf, 0x7dc5dc)
chk('C8', c8 == [0x7daf56, 0x7daf78, 0x7dafa3],
    '0x7daf28 call 0x7dc5dc=%d sites=%s' % (len(c8), [hex(a) for a in c8]))
c9 = call_sites(seqAf, 0x7c9430)
chk('C9', c9 == [0x7daf87, 0x7dafb2],
    '0x7daf28 call 0x7c9430=%d sites=%s' % (len(c9), [hex(a) for a in c9]))

# ================= C10 =================
mb = [r[0] for r in seqAf if r[2] == 'mov' and r[3] == 'esi, 0xb7858c']
cb = [r[0] for r in seqAf if r[2] == 'cmp' and r[3] == 'esi, 0xb78594']
p4 = [r[0] for r in seqAf if r[2] == 'push' and r[3] == '4']
jl = [r[0] for r in seqAf if r[2] == 'jl']
chk('C10', bool(mb) and bool(cb) and 0xb78594 - 0xb7858c == 8 and bool(p4) and bool(jl),
    'mov esi,0xb7858c@%s ; push 4@%s ; cmp esi,0xb78594@%s ; jl 回边@%s ; 上界-基址=%d' % (
        [hex(a) for a in mb], [hex(a) for a in p4], [hex(a) for a in cb],
        [hex(a) for a in jl], 0xb78594 - 0xb7858c))

# ================= C11 / C12 =================
s54, n54, b54, r54, _ = prof(0x7d6a54)
f54 = call_sites(s54, 0x7c93e8)
chk('C11', n54 == 24 and b54 == 78 and r54 == [0x7d6aa1] and len(f54) == 7,
    '0x7d6a54 n=%d bytes=%d rets=%s call 0x7c93e8=%d' % (
        n54, b54, [hex(r) for r in r54], len(f54)))

i12 = [r[0] for r in s54 if r[2] == 'mov' and r[3] == 'eax, dword ptr [esi + 0xc]']
occ = [(r[0], r[2], r[3]) for r in s54 if '0xb78594' in r[3]]
jeq = [k for k, r in enumerate(s54) if r[2] in ('je', 'jz') and r[3] == '0x7d6aa0']
direct = [k for k in jeq if k > 0 and s54[k - 1][3] == 'eax, 0xb78594']
chk('C12', bool(i12) and len(occ) == 1 and len(direct) == 1,
    'mov eax,[esi+0xc]@%s ; 0xb78594 全出现=%s ; 相等即 je 0x7d6aa0@%s' % (
        [hex(a) for a in i12], [(hex(a), m, o) for a, m, o in occ],
        [hex(s54[k][0]) for k in direct]))

# ================= C13 =================
s94, n94, b94, r94, _ = prof(0x7d6494)
f94 = call_sites(s94, 0x7c93e8)
chk('C13', n94 == 95 and b94 == 400 and r94 == [0x7d6623] and len(f94) == 43,
    '0x7d6494 n=%d bytes=%d rets=%s call 0x7c93e8=%d' % (
        n94, b94, [hex(r) for r in r94], len(f94)))

# ================= C14 / C15 =================
rowsA, offA, badA = free_offsets(0x7d6494, 0x7c93e8)
rowsB, offB, badB = arg4_offsets(0x7d6146, 0x7daf28)[0:3][0], arg4_offsets(0x7d6146, 0x7daf28)[1], \
    arg4_offsets(0x7d6146, 0x7daf28)[2]
rowsC, offC, badC = free_offsets(0x7d6a54, 0x7c93e8)
rD = arg4_offsets(0x7d68fb, 0x7daf28)
rowsD, offD, badD = rD[0], rD[1], rD[2]
sA, sB, sC, sD = set(offA), set(offB), set(offC), set(offD)
chk('C14', len(offA) == 43 and len(offB) == 43 and sA == sB and offA == offB,
    '0x7d6494 free 43 源 n=%d ; 0x7d6146 参4 n=%d ; 集合相等=%s 序列相等=%s ; 对称差=%s ; 未解析=%s/%s' % (
        len(offA), len(offB), sA == sB, offA == offB,
        sorted(hex(x) for x in (sA ^ sB)), len(badA), len(badB)))
chk('C15', len(offC) == 7 and sC != sD and sC < sD and len(offD) == 15,
    '0x7d6a54 free 7 源 n=%d=%s ; 0x7d68fb 参4 n=%d=%s ; 真子集=%s ; 未解析=%s/%s' % (
        len(offC), sorted(hex(x) for x in sC), len(offD), sorted(hex(x) for x in sD),
        sC < sD, len(badC), len(badD)))
print(' 明细 0x7d6146 参4 首3尾2: %s' % _t(
    ['%08x:%s' % (r[0], hex(r[2]) if r[2] is not None else r[1]) for r in rowsB[:3]] +
    ['%08x:%s' % (r[0], hex(r[2]) if r[2] is not None else r[1]) for r in rowsB[-2:]]))
print(' 明细 0x7d68fb 参4 全: %s' % _t(
    ['%08x:%s' % (r[0], hex(r[2]) if r[2] is not None else r[1]) for r in rowsD]))
print(' 明细 0x7d6494 free 首3尾2: %s' % _t(
    ['%08x:%s' % (r[0], hex(r[1]) if r[1] is not None else r[2]) for r in rowsA[:3]] +
    ['%08x:%s' % (r[0], hex(r[1]) if r[1] is not None else r[2]) for r in rowsA[-2:]]))
print(' 明细 0x7d6a54 free 全: %s' % _t(
    ['%08x:%s' % (r[0], hex(r[1]) if r[1] is not None else r[2]) for r in rowsC]))

# ================= C16 / C17 / C18 =================
s30, n30, b30, r30, _ = prof(0x7c9430)
chk('C16', n30 == 6 and b30 == 18 and r30 == [0x7c9441] and
    s30[0][2] == 'push' and s30[0][3] == 'dword ptr [0xb782c4]' and
    s30[1][2] == 'push' and s30[1][3] == 'dword ptr [esp + 8]' and
    s30[2][2] == 'call' and s30[2][3] == '0x7c9442',
    '0x7c9430 n=%d bytes=%d rets=%s 前三=%s' % (
        n30, b30, [hex(r) for r in r30], [(hex(r[0]), r[2], r[3]) for r in s30[:3]]))

s42, n42, b42, r42, _ = prof(0x7c9442)
chk('C17', n42 == 16 and b42 == 44 and r42 == [0x7c946d] and
    s42[0][2] == 'cmp' and s42[0][3] == 'dword ptr [esp + 4], -0x20',
    '0x7c9442 n=%d bytes=%d rets=%s 入口首条=%s %s' % (
        n42, b42, [hex(r) for r in r42], s42[0][2], s42[0][3]))

s6e, n6e, b6e, r6e, _ = prof(0x7c946e)
chk('C18', n6e == 30 and b6e == 78 and r6e == [0x7c94bb],
    '0x7c946e n=%d bytes=%d rets=%s' % (n6e, b6e, [hex(r) for r in r6e]))

# ================= C19 =================
def pushes_before_in(entry, site, cnt=3):
    seq = prof(entry)[0]
    idx = [k for k, r in enumerate(seq) if r[0] == site]
    if not idx:
        return ['<site-not-in-body>']
    return [r[3] for r in seq[:idx[0]] if r[2] == 'push'][-cnt:]


pa = pushes_before_in(0x7c946e, 0x7c94b3)
pb = pushes_before_in(0x7d3374, 0x7d33c9)
chk('C19', pa == ['esi', '0', 'dword ptr [0xb78b9c]'] and
    pb == ['esi', '8', 'dword ptr [0xb78b9c]'] and
    'HeapAlloc' in (X.iatn(0x7e1278) or ''),
    '0x7c94b3 前三压栈=%s 被调=%s ; 0x7d33c9 前三压栈=%s' % (
        pa, X.iatn(0x7e1278), pb))

# ================= C20 =================
s68, n68, b68, r68, _ = prof(0x7d06e8)
rd = [r[0] for r in s68 if r[2] == 'mov' and r[3] == 'eax, dword ptr [0xb782c8]']
ic = [r[0] for r in s68 if r[2] == 'call' and r[3] == 'eax']
chk('C20', n68 == 13 and b68 == 27 and r68 == [0x7d06ff, 0x7d0702] and bool(rd) and bool(ic),
    '0x7d06e8 n=%d bytes=%d rets=%s 读槽@%s call eax@%s' % (
        n68, b68, [hex(r) for r in r68], [hex(a) for a in rd], [hex(a) for a in ic]))

# ================= C21 / C22 =================
h21 = addr_sites(0xb782c4)
chk('C21', [r[0] for r in h21] == [0x7c9430, 0x7d1059, 0x7d33d5],
    '0xb782c4 站点 n=%d %s ; 字节模式 n=%d %s' % (
        len(h21), ['%08x' % r[0] for r in h21], len(byte_pat(0xb782c4)),
        ['%08x' % a for a in byte_pat(0xb782c4)]))

h22 = addr_sites(0xb782c8)
inr = all(0x7d06ca <= r[0] <= 0x7d06e8 for r in h22)
chk('C22', len(h22) == 4 and inr,
    '0xb782c8 站点 n=%d %s ; 全在 0x7d06ca..0x7d06e8=%s ; 字节模式 n=%d' % (
        len(h22), ['%08x' % r[0] for r in h22], inr, len(byte_pat(0xb782c8))))

# ================= C23 =================
reach83 = prof(0x7d6830)[4]
reach60 = prof(0x7d60b5)[4]
h514 = addr_sites(0xb78514)
h504 = addr_sites(0xb78504)
ok23 = (len(h514) == 6 and all(r[0] in reach83 for r in h514) and
        len(h504) == 6 and all(r[0] in reach60 for r in h504))
chk('C23', ok23,
    '0xb78514 n=%d %s 全在0x7d6830体内=%s ; 0xb78504 n=%d 全在0x7d60b5体内=%s' % (
        len(h514), ['%08x' % r[0] for r in h514], all(r[0] in reach83 for r in h514),
        len(h504), all(r[0] in reach60 for r in h504)))

# ================= C24 =================
o = X.r2o(0x7db060)
two = [(i.address, i.size, i.mnemonic, i.op_str) for i in MD.disasm(RAW[o:o + 8], 0x7db060)][:2]
chk('C24', len(two) == 2 and two[0][2] == 'mov' and
    two[0][3] == 'eax, dword ptr [0x87d620]' and two[1][2] == 'ret' and
    sum(r[1] for r in two) == 6,
    '0x7db060 两条=%s 合计=%d 字节' % (
        [(r[2], r[3], r[1]) for r in two], sum(r[1] for r in two)))

# ================= C25 =================
h25 = addr_sites(0x7db060)
x25 = xref_to(0x7db060)
bp25 = byte_pat(0x7db060)
e25 = e8_callers(0x7db060)
chk('C25', len(bp25) == 0 and len(x25) == 0 and len(h25) == 0 and len(e25) == 0,
    'dword 字节模式=%d ; 操作数出现=%d %s ; call/jmp 目标=%d ; E8 目标=%d' % (
        len(bp25), len(h25), ['%08x' % r[0] for r in h25], len(x25), len(e25)))

# ================= C26 =================
s1d, n1d, b1d, r1d, _ = prof(0x7d6a1d)
cmps = [(r[0], r[3]) for r in s1d if r[2] == 'cmp']
h30 = any('0x30' in o2 for _, o2 in cmps)
h39 = any('0x39' in o2 for _, o2 in cmps)
cal = xref_to(0x7d6a1d)
calb = e8_callers(0x7d6a1d)
chk('C26', n1d == 27 and b1d == 55 and r1d == [0x7d6a3c] and h30 and h39 and
    cal == [0x7d696b] and calb == [0x7d696b],
    '0x7d6a1d n=%d bytes=%d rets=%s 界比较=%s 解码调用者=%s E8调用者=%s' % (
        n1d, b1d, [hex(r) for r in r1d], [('%08x' % a, o2) for a, o2 in cmps],
        ['%08x' % a for a in cal], ['%08x' % a for a in calb]))

# ================= C27 =================
c42 = xref_to(0x7c9442)
c6e = xref_to(0x7c946e)
b42 = e8_callers(0x7c9442)
b6e = e8_callers(0x7c946e)
chk('C27', sorted(c42) == [0x7c8e1d, 0x7c943a] and c6e == [0x7c944d] and
    sorted(b42) == [0x7c8e1d, 0x7c943a] and b6e == [0x7c944d],
    '0x7c9442 调用者 解码=%s E8=%s ; 0x7c946e 解码=%s E8=%s' % (
        ['%08x' % a for a in c42], ['%08x' % a for a in b42],
        ['%08x' % a for a in c6e], ['%08x' % a for a in b6e]))

nt = sum(1 for r in RES if r[1])
nf = len(RES) - nt
print('')
print('TRUE=%d FALSE=%d' % (nt, nf))
badl = [r[0] for r in RES if not r[1]]
print('与卡面不符: %s' % (' '.join(badl) if badl else 'none'))

print('=== 复算最小命令（只读）===')
print(' A) 定体计数 C1/C3/C5/C11/C13/C16/C17/C18/C20/C26:')
print('    python3 -c "import sys;sys.path.insert(0,\'_r216/audit\');import a1" 取 body 段行 n=/bytes=/rets=')
print('    (a1.py 内 walk(entry) 即：capstone detail=False 单条 64B 窗口，ret/int3 停，jcc 双路，jmp 跟随)')
print(' B) E8 调用者 C26/C27: python3 -c "import struct;exec(open(\'_r216/audit/a1.py\').read().split(\'print(\')[0]);'
      'print(e8_callers(0x7c9442),e8_callers(0x7c946e),e8_callers(0x7d6a1d))"')
print(' C) 绝对地址站点 C21/C22/C23/C25: 同法 addr_sites(0xb782c4) / addr_sites(0xb782c8) / '
      'addr_sites(0xb78514) / addr_sites(0xb78504) / addr_sites(0x7db060)')
print(' D) dword 出现位置: byte_pat(addr)（全文件 .text 字节串全位置，含未对齐）')
print(' E) 栈推导 C14/C15: simulate(seq,callee) 前向栈模拟取栈上第 4 单元，'
      'free_offsets() 取 call 前一条 push 源')
print(' F) HeapAlloc 压栈值 C19: pushes_before_in(0x7c946e,0x7c94b3) / pushes_before_in(0x7d3374,0x7d33c9)')
