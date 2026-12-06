#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R215 S2 执行：LC_TIME 0x7d60b5 定体 + 0x7daf28 码页串解析环 + 0x7dc5dc 栈参定名。
纪律：目标自验；md_l 分块 <=64KB 流式线性扫描；定体用有界 CFG(8000/6000)；仅命中地址开 detail。"""
import sys, os, hashlib, struct, re
BASE = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, BASE + '/_r211/s0')
import pe_x as X
try:
    from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_EBP
except ImportError:
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_EBP

RAW = X.RAW
TLO, THI = X.B['.text']['lo'], X.B['.text']['hi_file']
OUT = BASE + '/_r215/s2_exec'
os.makedirs(OUT, exist_ok=True)
PASS, FAIL = [], []
def ck(name, cond, detail=''):
    (PASS if cond else FAIL).append(name)
    print(('PASS ' if cond else 'FAIL ') + name + (' | ' + str(detail) if detail != '' else ''))
def fx(a, i):
    return '%08x  %-9s %s' % (a, i.mnemonic, i.op_str)
def fmt(i):
    return fx(i.address, i)
def hx(v):
    return '0x%x' % v

sha = hashlib.sha256(RAW).hexdigest()
ck('T0_sha256', sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha)
ck('T0_size', len(RAW) == 4825360, len(RAW))
print('SECTIONS', {k: (hx(v['lo']), hx(v['hi_file'])) for k, v in X.B.items()})

def dec(va):
    o = X.r2o(va)
    if o is None:
        return None
    for i in X.md_d.disasm(RAW[o:o + 16], va):
        return i
    return None

def cfg(entry, maxins=6000, maxvisit=8000):
    seen, work = {}, [entry]
    while work:
        a = work.pop()
        while True:
            if len(seen) >= maxvisit:
                raise RuntimeError('visit overflow ' + hx(entry))
            if a in seen or not (TLO <= a < THI):
                break
            i = dec(a)
            if i is None:
                break
            seen[a] = i
            if len(seen) > maxins:
                raise RuntimeError('insn overflow ' + hx(entry))
            mn = i.mnemonic
            if mn.startswith('ret') or mn in ('int3', 'hlt'):
                break
            if mn in ('jmp',) or mn.startswith('j') or mn.startswith('loop'):
                t = i.operands[0] if i.operands else None
                imm = t.imm if (t is not None and t.type == X86_OP_IMM) else None
                if mn == 'jmp':
                    if imm is not None and TLO <= imm < THI:
                        a = imm
                        continue
                    break
                if imm is not None and TLO <= imm < THI:
                    work.append(imm)
                a = i.address + i.size
                continue
            a = i.address + i.size
    return seen

def lin_entry(entry, cap=6000, maxb=65536):
    o = X.r2o(entry)
    out = []
    for a, sz, mn, ops in X.md_l.disasm_lite(RAW[o:o + maxb], entry):
        out.append((a, sz, mn, ops))
        if len(out) >= cap:
            break
        if mn.startswith('ret'):
            break
    return out

def e8_to(target):
    out = []
    for base in range(TLO, THI, 0x10000):
        end = min(base + 0x10000, THI)
        seg = RAW[X.r2o(base):X.r2o(end)]
        p = 0
        while True:
            p = seg.find(b'\xe8', p)
            if p < 0:
                break
            if p + 5 <= len(seg):
                dest = base + p + 5 + struct.unpack_from('<i', seg, p + 1)[0]
                if dest == target:
                    out.append(base + p)
            p += 1
    return out

def scan_text_tokens(watch_mem, watch_any):
    hits = {k: [] for k in watch_mem + watch_any}
    for base in range(TLO, THI, 0x10000):
        end = min(base + 0x10000, THI)
        buf = RAW[X.r2o(base):X.r2o(end)]
        for a, sz, mn, ops in X.md_l.disasm_lite(buf, base):
            for t in re.findall(r'\[(0x[0-9a-fA-F]+)\]', ops):
                k = int(t, 16)
                if k in watch_mem:
                    hits[k].append((a, mn, ops, bool((mn in ('mov','and','or','xor','add','sub','inc','dec','not','neg','imul','adc','sbb','xchg')) and re.search(r'\[' + t + r'\]', ops.split(',')[0]))))
    return hits

def e8_in(fn):
    return [(i.address, i.operands[0].imm) for i in fn.values()
            if i.mnemonic == 'call' and i.operands and i.operands[0].type == X86_OP_IMM]

def iat_in(fn):
    out = []
    for i in fn.values():
        if i.mnemonic != 'call' or not i.operands or i.operands[0].type != X86_OP_MEM:
            continue
        m = i.operands[0].mem
        if m.base == 0 and m.index == 0:
            out.append((i.address, m.disp, X.iatn(m.disp)))
    return sorted(out)

def abs_imms(fn):
    s = set()
    for i in fn.values():
        for op in i.operands:
            if op.type == X86_OP_IMM and X.r2o(op.imm) is not None:
                s.add(op.imm)
    return sorted(s)

def abs_disp(fn):
    s = set()
    for i in fn.values():
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0 and X.r2o(op.mem.disp) is not None:
                s.add(op.mem.disp)
    return sorted(s)

WRITE_MN = set('mov and or xor add sub adc sbb inc dec not neg imul xchg'.split())
def access(i, idx):
    op = i.operands[idx]
    a = getattr(op, 'access', 0)
    if a:
        return 'W' if (a & 2) else 'R'
    mn = i.mnemonic
    if idx == 0 and (mn in WRITE_MN or mn in ('pop',)):
        return 'W'
    if mn in ('inc', 'dec', 'not', 'neg'):
        return 'W'
    return 'R'

def ebp_hits(fn, offs=None):
    d = {}
    for a in sorted(fn):
        i = fn[a]
        for idx, op in enumerate(i.operands):
            if op.type != X86_OP_MEM or op.mem.base != X86_REG_EBP or op.mem.index != 0 or op.mem.disp <= 0:
                continue
            off = op.mem.disp
            if offs is not None and off not in offs:
                continue
            d.setdefault(off, []).append((a, access(i, idx), fmt(i)))
    return d

def walk_branch(start, stops, cap=1200):
    seen, work = {}, [start]
    while work:
        a = work.pop()
        while True:
            if a in seen or a in stops or len(seen) >= cap or not (TLO <= a < THI):
                break
            i = dec(a)
            if i is None:
                break
            seen[a] = i
            mn = i.mnemonic
            if mn.startswith('ret'):
                break
            if mn.startswith('j') or mn.startswith('loop'):
                t = i.operands[0] if i.operands else None
                imm = t.imm if (t is not None and t.type == X86_OP_IMM) else None
                if imm is not None and TLO <= imm < THI and imm not in stops:
                    work.append(imm)
                if mn == 'jmp':
                    break
            a = i.address + i.size
    return seen

G = {}
for name, ent in (('LC_TIME', 0x7d60b5), ('LC_CTYPE', 0x7d6aa2), ('0x7daf28', 0x7daf28), ('0x7dc5dc', 0x7dc5dc)):
    G[name] = cfg(ent)
    print('CFG', name, hx(ent), 'n=%d' % len(G[name]), 'bytes=%d' % sum(i.size for i in G[name].values()))

# ---------------- T1 ----------------
print('\n=== T1 LC_TIME 0x7d60b5 ===')
g = G['LC_TIME']
addrs = sorted(g)
endmax = max(a + g[a].size for a in addrs)
lin = lin_entry(0x7d60b5)
linret = [a for a, sz, mn, ops in lin if mn.startswith('ret')]
T1 = dict(n=len(addrs), by=sum(g[a].size for a in addrs), last=hx(max(addrs)), end=hx(endmax),
          span=endmax - 0x7d60b5, rets=[hx(a) for a in addrs if g[a].mnemonic.startswith('ret')],
          e8=[(hx(a), hx(t)) for a, t in e8_in(g)], iat=[(hx(a), hx(v), n) for a, v, n in iat_in(g)],
          absimm=[hx(v) for v in abs_imms(g)], absdisp=[hx(v) for v in abs_disp(g)],
          stk={hx(k): [(hx(a), rw, txt) for a, rw, txt in v] for k, v in ebp_hits(g).items()},
          head=[fmt(g[a]) for a in addrs[:6]],
          lin_n=len(lin), lin_by=sum(x[1] for x in lin), lin_ret=[hx(a) for a in linret],
          lin_last=hx(lin[-1][0]) if lin else '-')
for k, v in T1.items():
    print('T1_' + k.upper(), v)
ck('T1_cfg_bounded', len(addrs) <= 6000, len(addrs))
ck('T1_cfg_has_ret', len(T1['rets']) >= 1, T1['rets'])
ck('T1_cfg_has_e8', len(T1['e8']) >= 1, T1['e8'])
ck('T1_head_not_stub', len(T1['head']) == 6 and g[addrs[0]].mnemonic != 'ret', T1['head'][0])

# ---------------- T2 ----------------
print('\n=== T2 0x7daf28 loop 0x7db016..0x7db051 ===')
af = G['0x7daf28']
seg = [af[a] for a in sorted(af) if 0x7db016 <= a <= 0x7db051]
for i in seg:
    print('SEG ' + fmt(i))
jumps = []
for i in seg:
    if i.mnemonic.startswith('j') and i.operands and i.operands[0].type == X86_OP_IMM:
        jumps.append((i.address, i.mnemonic, i.operands[0].imm))
print('T2_JUMPS', [(hx(a), m, hx(t)) for a, m, t in jumps])
back = [(a, m, t) for a, m, t in jumps if t <= a and t <= 0x7db016]
tail_back = []
tail_i = af.get(0x7db057)
if tail_i is not None and tail_i.mnemonic.startswith('j') and tail_i.operands and tail_i.operands[0].type == X86_OP_IMM:
    tail_back.append((tail_i.address, tail_i.mnemonic, tail_i.operands[0].imm))
cond = [(a, m, t) for a, m, t in jumps if m != 'jmp']
print('T2_BACK_EDGES_IN_SEG', [(hx(a), m, hx(t)) for a, m, t in back])
print('T2_BACK_EDGES_AFTER_SEG', [(hx(a), m, hx(t)) for a, m, t in tail_back])
init = []
for a in sorted(af):
    i = af[a]
    if a in (0x7daff6, 0x7db010, 0x7db013, 0x7db01d, 0x7db045, 0x7db04b, 0x7db04d, 0x7db04e, 0x7db051):
        init.append(fmt(i))
print('T2_INIT_AND_STEP', init)
scan = scan_text_tokens([0xb78594], [0xb78594, 0xb7858c, 0x30, 0x39])
bmem = scan[0xb78594]
bimm = []
for a in sorted(af):
    i = af[a]
    if re.search(r'0xb78594', i.op_str):
        bimm.append((hx(a), i.mnemonic, i.op_str, access(i, 0)))
print('T2_B78594_MEM_TEXT', [(hx(a), m, o, 'W' if w else 'R') for a, m, o, w in bmem])
print('T2_B78594_IN_BODY', bimm)
sub_at = [a for a in sorted(af) if af[a].mnemonic == 'sub' and '0x30' in af[a].op_str]
cmp30 = [a for a in sorted(af) if af[a].mnemonic == 'cmp' and ('0x30' in af[a].op_str or '0x39' in af[a].op_str)]
gate = [fmt(af[a]) for a in sorted(af) if a in (0x7db016, 0x7db01f, 0x7db027, 0x7db030, 0x7db03c, 0x7db03f, 0x7db041)]
print('T2_SUB30', [hx(a) for a in sub_at], 'CMP_30_39', [hx(a) for a in cmp30])
print('T2_GATE', gate)
jcc_after_sub = 0
for sa in sub_at:
    for k in range(1, 4):
        nx = af.get(sa + k)
        if nx is not None and nx.mnemonic.startswith('j'):
            jcc_after_sub += 1
print('T2_JCC_WITHIN_3_AFTER_SUB', jcc_after_sub)
print('T2_NIBBLE_CHECK_CONCLUSION', 'NO explicit 0x30..0x39 compare and NO jcc after sub al,0x30; gate is external classifier test at 0x7db03f' if (not cmp30 and not jcc_after_sub) else 'CHECK PRESENT')
b1 = walk_branch(0x7daf3e, {0x7dafee, 0x7db059})
b0 = walk_branch(0x7dafee, {0x7db059})
for nm, bb, start in (('arg1==1', b1, 0x7daf3e), ('arg1==0', b0, 0x7dafee)):
    print('T2_BRANCH', nm, hx(start), 'n=%d' % len(bb), 'e8=%s' % [(hx(a), hx(t)) for a, t in e8_in(bb)],
          'iat=%s' % [(hx(a), hx(v), n) for a, v, n in iat_in(bb)],
          'stk_w=%s' % [(hx(a), rw, txt) for a, rw, txt in sum(ebp_hits(bb).values(), []) if rw == 'W'],
          'key=%s' % [hx(a) for a in sorted(bb) if a in (0x7daf31, 0x7daf50, 0x7daf56, 0x7daf78, 0x7daf87, 0x7daf96, 0x7dafa3, 0x7dafbd, 0x7dafd8, 0x7daff6, 0x7db004, 0x7db010, 0x7db013, 0x7db016, 0x7db027, 0x7db045, 0x7db04b, 0x7db051)])
ck('T2_seg_has_insns', len(seg) >= 20, len(seg))
ck('T2_seg_has_cond_jump', len(cond) >= 1, [(hx(a), m, hx(t)) for a, m, t in cond])
ck('T2_sub30_present', len(sub_at) >= 1, [hx(a) for a in sub_at])
ck('T2_three_calls_to_7dc5dc', len([1 for a, t in e8_in(af) if t == 0x7dc5dc]) == 3, [hx(a) for a, t in e8_in(af) if t == 0x7dc5dc])

# ---------------- T3 ----------------
print('\n=== T3 0x7dc5dc stack params ===')
dc = G['0x7dc5dc']
PARAM_OFFS = [8, 0xc, 0x10, 0x14, 0x18, 0x1c]
ph = ebp_hits(dc, PARAM_OFFS)
SEM = {8: 'guess: LCID passed to GetLocaleInfoW/A (arg1)',
       0xc: 'guess: LCTYPE passed to GetLocaleInfoW/A (arg2)',
       0x10: 'guess: CodePage passed to WideCharToMultiByte (arg3)',
       0x14: 'guess: dwFlags passed to WideCharToMultiByte (arg4)',
       0x18: 'guess: output buffer ptr for WideCharToMultiByte (arg5); zero => fallback [0xb782b0]',
       0x1c: 'guess: unused in this body (no static access observed)'}
T3P = {}
for off in PARAM_OFFS:
    hs = ph.get(off, [])
    rd = [x for x in hs if x[1] == 'R']
    wr = [x for x in hs if x[1] == 'W']
    kind = 'read-only' if not wr else ('write-only' if not rd else 'read-write')
    T3P[hx(off)] = dict(kind=kind, n=len(hs), hits=hs, sem=SEM[off])
    print('T3_PARAM', hx(off), kind, 'n=%d' % len(hs))
    for a, rw, txt in hs:
        print('  ', hx(a), rw, txt)
    print('   SEM', SEM[off])
print('T3_IAT', [(hx(a), hx(v), n) for a, v, n in iat_in(dc)])
sites = [a for a, t in e8_in(af) if t == 0x7dc5dc]
T3S = {}
for s in sites:
    ia = sorted(af)
    k = ia.index(s)
    prev = [fmt(af[ia[j]]) for j in range(max(0, k - 6), k)]
    T3S[s] = prev
    print('T3_CALLSITE', hx(s))
    for x in prev:
        print('  ', x)
ck('T3_params_8_14_read_only', all(T3P[hx(o)]['kind'] == 'read-only' for o in (8, 0xc, 0x10, 0x14)),
   [(hx(o), T3P[hx(o)]['kind']) for o in (8, 0xc, 0x10, 0x14)])
ck('T3_param_18_rw', T3P['0x18']['kind'] == 'read-write', T3P['0x18']['kind'])
ck('T3_callsites_three', len(sites) == 3, [hx(s) for s in sites])

# ---------------- T4 controls ----------------
print('\n=== T4 controls ===')
di = dec(0x7d60b7)
e8_at_7d60b7 = 1 if (di is not None and di.mnemonic == 'call' and di.operands and di.operands[0].type == X86_OP_IMM) else 0
e8_to_7d60b7 = e8_to(0x7d60b7)
print('T4_1_DECODE', fmt(di) if di else None, 'E8_AT=', e8_at_7d60b7, 'E8_TARGETS=', [hx(x) for x in e8_to_7d60b7])
ck('T4_1_e8_at_7d60b7_zero', e8_at_7d60b7 == 0 and len(e8_to_7d60b7) == 0, (e8_at_7d60b7, len(e8_to_7d60b7)))
cond01 = len(cond) >= 1
back_lt = any(t < 0x7db016 for a, m, t in tail_back + back)
print('T4_2_COND=', cond01, 'BACK_LT_LOWER=', back_lt, 'BACK_IN_SEG=', [(hx(a), m, hx(t)) for a, m, t in back], 'BACK_AFTER_SEG=', [(hx(a), m, hx(t)) for a, m, t in tail_back])
ck('T4_2_cond_and_backedge_lt_lower', cond01 and back_lt, 'cond=%s back_lt=%s measured_back=%s' % (cond01, back_lt, [(hx(a), hx(t)) for a, m, t in back]))
a40 = sorted(G['LC_TIME'])[:40]
b40 = sorted(G['LC_CTYPE'])[:40]
same = sum(1 for x, y in zip(a40, b40) if (G['LC_TIME'][x].mnemonic, G['LC_TIME'][x].op_str) == (G['LC_CTYPE'][y].mnemonic, G['LC_CTYPE'][y].op_str))
samem = sum(1 for x, y in zip(a40, b40) if G['LC_TIME'][x].mnemonic == G['LC_CTYPE'][y].mnemonic)
print('T4_3_SAME_POS=%d SAME_MNEMONIC=%d OF=%d' % (same, samem, min(len(a40), len(b40))))
ck('T4_3_not_identical', not (same == 40), (same, samem))
bw = [(hx(a), m, o) for a, m, o, w in bmem if w]
print('T4_4_B78594_WRITES', bw)
ck('T4_4_b78594_write_ge_1', len(bw) >= 1, bw)

# ---------------- report ----------------
L = []
def rep(s):
    s = str(s).replace('`', "'")
    while len(s) > 199:
        cut = s.rfind(' | ', 0, 200)
        if cut < 40:
            cut = s.rfind(', ', 0, 200)
        if cut < 40:
            cut = s.rfind(' ', 0, 200)
        if cut < 40:
            cut = 199
        L.append(s[:cut])
        s = s[cut:].lstrip(' |,')
    L.append(s)
rep('R215 S2 执行报告 | sha256=' + sha[:16] + ' size=' + str(len(RAW)))
rep('口径: CFG=有界工作队列(访问8000/指令6000); 线性=从入口逐字节解码至首条ret; 跨度=最远末地址-入口。')
rep('T1 CFG 0x7d60b5: n=%d bytes=%d last=%s end=%s span=%d rets=%s' % (T1['n'], T1['by'], T1['last'], T1['end'], T1['span'], T1['rets']))
rep('T1 线性同入口: n=%d bytes=%d ret数=%d ret=%s last=%s' % (T1['lin_n'], T1['lin_by'], len(T1['lin_ret']), T1['lin_ret'], T1['lin_last']))
rep('T1 前6条: ' + ' | '.join(T1['head']))
rep('T1 E8: ' + repr(T1['e8']))
rep('T1 IAT: ' + repr(T1['iat']))
rep('T1 绝对立即数去重: ' + repr(T1['absimm']))
rep('T1 绝对内存位移去重: ' + repr(T1['absdisp']))
rep('T1 [ebp+X] 访问: ' + repr(T1['stk']) if T1['stk'] else 'T1 [ebp+X] 访问: 无')
rep('T2 段 0x7db016..0x7db051 共 %d 条，全部逐条见 stdout.txt SEG 行。' % len(seg))
rep('T2 段内跳转: ' + repr([(hx(a), m, hx(t)) for a, m, t in jumps]))
rep('T2 回边(段内): ' + repr([(hx(a), m, hx(t)) for a, m, t in back]) + ' 回边(段后): ' + repr([(hx(a), m, hx(t)) for a, m, t in tail_back]) + ' 出口条件: 0x7db041 je 0x7db059')
rep('T2 初值: ' + ' | '.join(init[:5]))
rep('T2 步进: ' + ' | '.join(init[5:]))
rep('T2 0xb78594 体内引用: ' + repr(bimm) + ' 全段内存读写: ' + repr([(hx(a), m, 'W' if w else 'R') for a, m, o, w in bmem]))
rep('T2 数字序列(前半): ' + repr([fmt(af[a]) for a in [0x7db043, 0x7db045, 0x7db047, 0x7db049]]))
rep('T2 数字序列(后半): ' + repr([fmt(af[a]) for a in [0x7db04b, 0x7db04d, 0x7db04e, 0x7db04f]]))
rep('T2 校验: cmp 0x30/0x39=%s sub后3条内jcc=%d 门控=%s' % ([hx(a) for a in cmp30], jcc_after_sub, '0x7db03f test eax,eax'))
rep('T2 结论: 无显式 nibble 合法性校验；合法性门控来自 0x7db016 码页字符尺寸分流后的外部分类器结果。')
for nm, bb, start in (('arg1==1', b1, 0x7daf3e), ('arg1==0', b0, 0x7dafee)):
    rep('T2 分支 %s 起点=%s n=%d E8=%s IAT=%s' % (nm, hx(start), len(bb), repr([(hx(a), hx(t)) for a, t in e8_in(bb)]), repr([(hx(a), n) for a, v, n in iat_in(bb)])))
    rep('T2 分支 %s 栈参写=%s' % (nm, repr([(hx(a), txt) for a, rw, txt in sum(ebp_hits(bb).values(), []) if rw == 'W'])))
for off in PARAM_OFFS:
    v = T3P[hx(off)]
    rep('T3 参数 %s %s n=%d 命中=%s' % (hx(off), v['kind'], v['n'], repr([(hx(a), rw) for a, rw, txt in v['hits']])))
    rep('T3 参数 %s 猜测: %s' % (hx(off), v['sem']))
rep('T3 IAT: ' + repr([(hx(a), n) for a, v, n in iat_in(dc)]))
for i, s in enumerate(sites):
    rep('T3 站点 %s 前6条: %s' % (hx(s), ' | '.join(T3S[sites[i]])))
rep('T4 反控1: 0x7d60b7 解码=%s E8站点=%d 全段E8指向=%d' % (fmt(di), e8_at_7d60b7, len(e8_to_7d60b7)))
rep('T4 反控2: 条件跳转=%s 回边目标小于下界=%s 段内回边=%s 段后回边=%s' % (cond01, back_lt, repr([(hx(a), hx(t)) for a, m, t in back]), repr([(hx(a), hx(t)) for a, m, t in tail_back])))
rep('T4 反控3: 前40条同位置文本相同=%d 仅助记符相同=%d 不完全相同=%s' % (same, samem, same != 40))
rep('T4 反控4: 0xb78594 写点数量=%d 列表=%s' % (len(bw), repr(bw)))
rep('断言汇总: PASS=%d FAIL=%d FAIL列表=%s' % (len(PASS), len(FAIL), repr(FAIL)))
rep('与卡面不一致:')
rep('1) 反控2 要求回边目标 < 0x7db016；实测唯一回边 0x7db057 jl 0x7db016，目标等于下界而非小于；且该回边位于 0x7db051 之后。')
rep('2) 反控4 要求 [0xb78594] 写点 >=1；实测全 .text 内存写点 0，0xb78594 仅作 cmp esi,0xb78594 的立即数上界使用。')
rep('3) 卡面称段内被读/写的 0xb78594 界；实测段内是立即数比较而非内存读写，内存读写计数为 0。')
rep('4) T1 线性口径按从入口至首条 ret 计；若按 64KB 全块解码则不是同一口径，已在报告首行声明。')
open(OUT + '/report.txt', 'w').write('\n'.join(L) + '\n')
print('\nSUMMARY PASS=%d FAIL=%d FAILS=%s' % (len(PASS), len(FAIL), FAIL))
print('WROTE', OUT + '/report.txt', 'lines=%d maxlen=%d' % (len(L), max(len(x) for x in L)))
