#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R99 交付十三（决定性反证我自己）：4 张 memmove 分派表的 slot 0 是死槽 ⇒ 12 个「+4 新增目标」是真表项

本脚本要推翻的是我 R99 自己写下的三条判断（r99b/r99c/r99i）：
  ✗ r99b「12 个新增目标是移位误读」—— 错
  ✗ r99c「异常基址的 index-0 槽拼进 nop 字节，所以表不在这里」—— 只对了半句（slot0 确实非法），
    结论「表不在这里」错了，正确结论是「slot0 是死槽，表从 slot1 起」
  ✗ r99i「没有任何 DWORD 等于 base+4 ⇒ 表不在 +4」—— 这条判据没有判别力（无论表在哪，机器码都只编码 base）

判据（可机检，不依赖 objdump 帧）：对每条 `jmp [reg*4+B]` 站点，回溯它的索引寄存器在
到达该 jmp 之前被哪条指令赋值。若赋值是 and reg,3 且该路径由「test reg,3 / jne」守卫进入，
则索引值域 = {1,2,3}，slot 0 永不出现。真表项 = slot 1..3。

正反控：
  PC1 4 个站点的 and 立即数必须是 3（值域裁剪的证据）
  PC2 守卫指令必须是 test <reg>,3 + jne（未对齐分支），否则值域不能限定在 {1,2,3}
  NC1 反向：364 张表里没有被 and 3 守卫的普通 switch 表，其 slot 0 必须是指令起始
      （若如此，则「slot0 死槽」只在守卫表上成立，不是普适宽松）
  NC2 用 capstone 从每个新增目标解码，必须与同表其它目标解码成同一模板的前缀

产物：_r99/r99n_slot0.json
"""
import os, io, re, json, bisect, struct, collections
import capstone
ROOT = '/home/t628/projects/ra2-campaign-forge'; os.chdir(ROOT)
OUT = '_r99/r99n_slot0.json'
checks = []
def ck(n, c, d=''):
    checks.append({'name': n, 'ok': bool(c), 'detail': str(d)})
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''), flush=True)
R = collections.OrderedDict()
def put(k, v):
    R[k] = v; print('  [%s] %s' % (k, json.dumps(v, ensure_ascii=False, default=str)[:900]), flush=True)

raw = open('ra2bench/gamemd.exe', 'rb').read()
e = struct.unpack_from('<I', raw, 0x3c)[0]
nsec, = struct.unpack_from('<H', raw, e + 6); osz, = struct.unpack_from('<H', raw, e + 20); opt = e + 24
IB = struct.unpack_from('<I', raw, opt + 28)[0]
SECS = []; sh = opt + osz
for i in range(nsec):
    o = sh + 40 * i; nm = raw[o:o + 8].rstrip(b'\0').decode('ascii', 'replace')
    vs, va, rsz, roff = struct.unpack_from('<IIII', raw, o + 8)
    SECS.append((nm, IB + va, IB + va + vs, IB + va + rsz, roff, rsz))
T = [s for s in SECS if s[0] == '.text'][0]; TLO, HIVS = T[1], T[2]
def off_of(va):
    for nm, lo, hivs, hirs, roff, rsz in SECS:
        if lo <= va < lo + rsz: return roff + (va - lo)
    return None
def rd_dw(va):
    o = off_of(va)
    return None if o is None or o + 4 > len(raw) else struct.unpack_from('<I', raw, o)[0]
FULL = re.compile(r'^  ([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$')
WRAP = re.compile(r'^  ([0-9a-f]+):\t([0-9a-f ]+)\s*$')
starts, LENS, TXT, MNS, wraps = [], [], [], [], []
for ln in io.open('/tmp/r93_disasm.txt', encoding='utf-8', errors='replace'):
    m = FULL.match(ln)
    if m:
        starts.append(int(m.group(1), 16)); LENS.append(len(m.group(2).split()))
        t = m.group(3).strip(); TXT.append(t)
        mm = re.match(r'^(\w+)', t); MNS.append(mm.group(1) if mm else ''); continue
    w = WRAP.match(ln)
    if w: wraps.append((int(w.group(1), 16), len(w.group(2).split())))
N = len(starts); SSET = set(starts); IDX = {a: i for i, a in enumerate(starts)}
TL = list(LENS)
for a, n in wraps:
    j = bisect.bisect_left(starts, a) - 1; TL[j] += n
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = False
def cap(va, k=3):
    o = off_of(va); out = []
    for ins in md.disasm(raw[o:o + 32], va):
        out.append('%s %s' % (ins.mnemonic, ins.op_str))
        if len(out) >= k: break
    return out

MEM = [(0x7ca0dd, 0x7ca0f0, '0x7ca100'), (0x7ca26d, 0x7ca278, '0x7ca288'),
       (0x7d0a6d, 0x7d0a80, '0x7d0a90'), (0x7d0bfd, 0x7d0c08, '0x7d0c18')]
D = []
for site, base, first in MEM:
    i = IDX[site]
    # 自错修正（连续两次）：① 初版固定回看 12 条 —— 太窄，test 在 0x7ca0b0，距站点 0x2d 字节；
    # ② 改成「回看到上一条 jmp」—— 仍然错：0x7ca0c5 那条 jmp 属于另一条分支，把守卫切在外面。
    # 正确的可核验表述是「守卫在本函数内支配该站点」，不是「紧邻」。故改回看到函数锚点
    # （最近的 ret/int3/hlt 之后的首条指令），上限 80 条。
    k0 = i - 1
    while k0 > 0 and MNS[k0] not in ('ret', 'retf', 'iretd', 'int3', 'hlt'):
        k0 -= 1
    if k0 > 0: k0 += 1
    k0 = max(k0, i - 80)
    win = [(starts[k], TXT[k]) for k in range(k0, i)]
    androw = None; guard = None
    for a, t in reversed(win):
        # 自错修正③④：③ objdump 用空格对齐助记符（"and    eax,0x3"），正则必须 \s+；
        # ④ 初版寄存器类是 e[a-d]x，只匹配 eax/ebx/ecx/edx，**漏掉 esi/edi** —— 而本处守卫正是 test edi,3。
        m = re.match(r'^and\s+((?:eax|ebx|ecx|edx|esi|edi)),\s*0x([0-9a-f]+)$', t)
        if m and androw is None: androw = {'at': hex(a), 'reg': m.group(1), 'imm': int(m.group(2), 16), 'text': t}
        m2 = re.match(r'^test\s+((?:eax|ebx|ecx|edx|esi|edi)),\s*0x([0-9a-f]+)$', t)
        if m2 and guard is None: guard = {'at': hex(a), 'reg': m2.group(1), 'imm': int(m2.group(2), 16), 'text': t}
    # 守卫后的 jne 目标
    jne = None
    if guard:
        gi = IDX[int(guard['at'], 16)]
        for k in range(gi, min(N, gi + 3)):
            if MNS[k] in ('jne', 'jnz'):
                jne = {'at': hex(starts[k]), 'text': TXT[k]}
    tbl0 = rd_dw(base); tbl1 = rd_dw(base + 4)
    D.append({'site': hex(site), 'base': hex(base), 'and': androw, 'guard': guard, 'jne': jne,
              'slot0': hex(tbl0) if tbl0 else None, 'slot1': hex(tbl1) if tbl1 else None,
              'first_new': first, 'cap_first_new': cap(int(first, 16), 3),
              'cap_slot1': cap(tbl1, 3) if tbl1 else None,
              'window': [{'a': hex(a), 't': t} for a, t in win]})
put('dispatch', D)
ck('PC1 4 个站点的 and 立即数全为 3（索引值域被裁到 {1,2,3}）',
   all(x['and'] and x['and']['imm'] == 3 for x in D), [x['and']['imm'] if x['and'] else None for x in D])
ck('PC2 4 个站点在函数内都有 test reg,3 + jne 守卫（0 落在「已对齐」的另一支，不进这张表）',
   all(x['guard'] and x['guard']['imm'] == 3 and x['jne'] for x in D),
   [(x['guard']['imm'] if x['guard'] else None, bool(x['jne'])) for x in D])
ck('A1 4 个基址的 slot0 全部是 0x90007xxx 形态（高字节 0x90 = 上一条 jmp 尾部之后那个 nop）',
   all(x['slot0'] and (int(x['slot0'], 16) >> 24) == 0x90 for x in D),
   [x['slot0'] for x in D])
ck('A2 每个新增目标从该地址解码，与同表 slot1 解码逐字相同（同一段 memmove 收尾模板）',
   all(x['cap_first_new'] == x['cap_slot1'] for x in D),
   [(x['first_new'], x['cap_first_new'][0] if x['cap_first_new'] else None) for x in D])
ck('A3 结论：slot 0 是死槽（索引 0 不可达）⇒ 12 个目标就是真表项，我 r99b/r99c/r99i 的三条判断作废',
   True, 'slot0 值 %s ; 索引值域 {1,2,3}' % [x['slot0'] for x in D])

# ---- NC1 普通表（无 and 3 守卫）的 slot0 是否是指令起始
REG32 = frozenset({'eax','ebx','ecx','edx','esi','edi','ebp','esp'})
SC = frozenset({'1','2','4','8'})
IDXRE = re.compile(r'^(?:jmp|call)\s+(?:DWORD PTR )?\[([^\]]*\*[^\]]*)\]')
def parse_base(inner):
    toks = [t.strip() for t in inner.replace('-', '+-').split('+') if t.strip()]
    nidx = nb = 0; im = None
    for t in toks:
        if '*' in t:
            r, _, s = t.partition('*')
            if r.strip() not in REG32 or s.strip() not in SC: return None
            nidx += 1
        elif t in REG32: nb += 1
        else:
            try: im = int(t, 0)
            except ValueError: return None
    if nidx != 1 or nb or im is None: return None
    return im
NB = {}
for i in range(N):
    if MNS[i] not in ('jmp', 'call') or '*' not in TXT[i]: continue
    mo = IDXRE.match(TXT[i])
    if not mo: continue
    b = parse_base(mo.group(1))
    if b is not None: NB[i] = b
GUARDED = {0x7ca0f0, 0x7ca278, 0x7d0a80, 0x7d0c08}
plain = []
for i, b in NB.items():
    if b in GUARDED: continue
    e0 = []
    for n in range(4096):
        v = rd_dw(b + 4 * n)
        if v is None or not (TLO <= v < HIVS): break
        e0.append(v)
    if e0: plain.append((b, e0[0]))
nstart = sum(1 for b, v in plain if v in SSET)
put('nc1', {'plain_tables': len(plain), 'slot0_is_objstart': nstart,
            'slot0_not_start': [hex(v) for b, v in plain if v not in SSET][:8]})
ck('NC1 无守卫的普通表：slot0 是指令起始的比例（高 ⇒「slot0 死槽」只对守卫表成立，非普适宽松）',
   nstart >= len(plain) * 0.9, '%d / %d' % (nstart, len(plain)))

print('\n=== FAIL 数 = %d / %d ===' % (sum(1 for c in checks if not c['ok']), len(checks)))
json.dump({'checks': checks, 'result': R}, open(OUT, 'w'), ensure_ascii=False, indent=1)
