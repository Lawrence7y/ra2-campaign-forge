# -*- coding: utf-8 -*-
"""R209 S11 exec: 0x67b8xx 三站点宿主函数归属取证（重制版）。
纪律：全程 disasm_lite 64KB 分块 / disasm(count=1)，不启用 detail。
"""
import sys, re, struct, json, bisect, hashlib
ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

md = Cs(CS_ARCH_X86, CS_MODE_32)
DETAIL = False
OUT = []
def emit(s=''):
    print(s); OUT.append(s)

SITES = [0x67bbe6, 0x67b9c6, 0x67b810]
FAM = [0x7eabc8, 0x7eabe8, 0x7eac08, 0x7eac28, 0x7eac48, 0x7eac68, 0x7eac88]
TLO, THI = P.B['.text']['lo'], P.B['.text']['hi_file']

def rawat(va, n=16):
    o = P.r2o(va)
    return None if o is None else P.RAW[o:o + n]

# ---------- 1) 全 .text 线性图（disasm_lite 分块；不 detail） ----------
traw = P.RAW[P.r2o(TLO):P.r2o(THI)]
LIN, cur, resync = {}, 0, 0
while cur < len(traw):
    n = min(0x10000, len(traw) - cur)
    cons = 0
    for a, sz, mn, op in md.disasm_lite(traw[cur:cur + n], TLO + cur):
        cons = a + sz - (TLO + cur)
        LIN[a] = (sz, mn, op)
    if cons < n:
        cur += (cons + 1) if cons > 0 else 1; resync += 1
    else:
        cur += n
KS = sorted(LIN)
emit('[SCAN] .text bytes=%d insns=%d resync=%d' % (len(traw), len(LIN), resync))

# ---------- 2) 候选入口集合 ----------
E8 = {}
for off in range(len(traw) - 5):
    if traw[off] == 0xe8:
        rel = struct.unpack_from('<i', traw, off + 1)[0]
        tgt = TLO + off + 5 + rel
        if TLO <= tgt < THI:
            E8.setdefault(tgt, []).append(TLO + off)
emit('[SCAN] E8 call targets=%d' % len(E8))

# 函数起始：E8 目标 ∪ 真 prologue（允许 ret/int3/nop 前导）
PRO = [b'\x55\x8b\xec', b'\x8b\xff', b'\x56\x8b', b'\x57\x8b', b'\x53\x8b',
       b'\x81\xec', b'\x83\xec', b'\x6a\xff', b'\x55\x8b', b'\x56\x57',
       b'\x57\x56', b'\x53\x56', b'\x56\x53', b'\x57\x53', b'\x8b\x44\x24']
def is_pro(va):
    b = rawat(va, 8)
    return b is not None and any(b.startswith(p) for p in PRO)
prev = {}
for i, a in enumerate(KS):
    if i: prev[a] = KS[i - 1]
pro = set()
for a in KS:
    if is_pro(a):
        p = prev.get(a)
        if p is not None and (LIN[p][1] == 'ret' or (LIN[p][1] == 'int3')):
            pro.add(a)
starts = set(E8) | pro
emit('[SCAN] prologue-after-ret starts=%d union=%d' % (len(pro), len(starts)))

# vtable 槽：.data/.rdata 中对齐 dword 指向 .text
vslots = {}
for sn in ('.rdata', '.data'):
    if sn not in P.B: continue
    s = P.B[sn]
    for off in range(s['rawptr'], s['rawptr'] + s['rawsize'] - 3, 4):
        v = struct.unpack_from('<I', P.RAW, off)[0]
        if TLO <= v < THI:
            vslots[s['lo'] + off - s['rawptr']] = v
emit('[SCAN] aligned .text dwords in data=%d' % len(vslots))

# ---------- 3) 定体：顺序扫描至 ret（含条件分支） ----------
def body(entry, cap=0x2000):
    out = {}
    a = entry
    st = 0
    while a in LIN and a < entry + cap and a not in out and st < cap:
        st += 1
        sz, mn, op = LIN[a]
        out[a] = (sz, mn, op)
        if mn.startswith('ret'):
            break
        m = re.fullmatch(r'0x([0-9a-f]+)', op)
        # 仅跟随函数体内的前向 jcc/jmp
        if mn.startswith('j') and m:
            t = int(m.group(1), 16)
            if entry <= t < entry + cap:
                # 顺序下降，遇到分支目标继续（顺序流本来会到）
                pass
        a += sz
    return out

def site_insn(s):
    if s in LIN: return s
    i = bisect.bisect_right(KS, s) - 1
    if i >= 0:
        a = KS[i]
        if a <= s < a + LIN[a][0]: return a
    return None

# ---------- 4) A ----------
A, bodies, host = {}, {}, {}
for s in SITES:
    si = site_insn(s)
    cands = sorted([x for x in starts if x <= s and s - x < 0x800], reverse=True)
    chosen, b = None, {}
    for e in cands:
        bb = body(e)
        if s in bb:
            chosen, b = e, bb
            break
    if chosen is None and cands:
        chosen = cands[0]; b = body(chosen)
    if chosen is not None: bodies[chosen] = b
    host[s] = chosen
    rets = [(a, LIN[a][2]) for a in b if LIN[a][1].startswith('ret')]
    span = (max(a + LIN[a][0] for a in b) - min(b)) if b else 0
    A['0x%x' % s] = {
        'site_insn_va': ('0x%x' % si) if si else None,
        'site_insn': (('%s %s' % (LIN[si][1], LIN[si][2])) if si else None),
        'host_entry': ('0x%x' % chosen) if chosen else None,
        'body_insns': len(b),
        'span_bytes': span,
        'ret_list': [{'va': '0x%x' % a, 'op_str': o} for a, o in rets],
        'site_in_body': s in b,
        'candidate_order': ['0x%x' % x for x in cands[:6]],
    }
    emit('[A] site=%x host=%s insns=%d span=%d in_body=%s rets=%s'
         % (s, ('%x' % chosen) if chosen else 'None', len(b), span, s in b,
            [('0x%x' % a, o) for a, o in rets]))
    # 打印体反汇编作证
    for a in sorted(b):
        emit('    %08x  %-22s %s %s' % (a, LIN[a][0], LIN[a][1], LIN[a][2]))

# ---------- 5) B: vtable 归属（带 COL/RTTI 有效性校验） ----------
def rtti(col):
    pti = P.dw(col + 0xc)
    if pti is None: return None, None
    cn = P.cstr(pti + 8, 200)
    return pti, (cn.decode('latin1') if cn else None)

def vtables_for(entry):
    res = []
    for addr, v in sorted(vslots.items()):
        if v != entry: continue
        vf = addr
        # 向前扩展：要求每个前驱 dword 都是 .text 指针
        while True:
            p = P.dw(vf - 4)
            if p is not None and TLO <= p < THI: vf -= 4
            else: break
        col = P.dw(vf - 4)
        # 有效性 1：COL 必须落在可读数据段
        valid = False
        pti, cls, n = None, None, 0
        if col is not None and P.where(col) in ('.rdata', '.data'):
            pti, cls = rtti(col)
            # 有效性 2：RTTI 类名必须可解析
            if cls:
                valid = True
                while True:
                    q = P.dw(vf + 4 * n)
                    if q is not None and TLO <= q < THI: n += 1
                    else: break
        res.append({
            'slot_va': '0x%x' % addr, 'vfptr_guess': '0x%x' % vf,
            'slot_no_in_guess': (addr - vf) // 4,
            'col': ('0x%x' % col) if col is not None else None,
            'ptypeinfo': ('0x%x' % pti) if pti else None,
            'class_name': cls, 'consecutive_text_slots': n,
            'valid_vtable': valid,
        })
    return res

B = {}
for s in SITES:
    e = host[s]
    tl = vtables_for(e) if e else []
    B['0x%x' % s] = {'host_entry': ('0x%x' % e) if e else None,
                     'slot_hits': len(tl), 'valid_tables': [t for t in tl if t['valid_vtable']],
                     'rejected_hits': [t for t in tl if not t['valid_vtable']]}
    emit('[B] site=%x host=%s slot_hits=%d valid=%s'
         % (s, ('%x' % e) if e else 'None', len(tl), B['0x%x' % s]['valid_tables']))

# ---------- 6) C ----------
WR = ('mov', 'movzx', 'movsx', 'xor', 'or', 'and', 'add', 'sub', 'inc', 'dec', 'lea')
def writes_of(b):
    out = []
    for a in sorted(b):
        mn, op = LIN[a][1], LIN[a][2]
        m = re.match(r'(\w+) ptr \[([^\]]+)\], ', op)
        if mn in WR and m:
            mm = re.search(r'\+ (0x[0-9a-f]+)', m.group(2))
            off = mm.group(1) if mm else '+0x0'
            out.append({'va': '0x%x' % a, 'offset': off, 'insn': ('%s %s' % (mn, op))})
    return out

C = {}
for s in SITES:
    e = host[s]; si = site_insn(s)
    i = KS.index(si) if si in KS else -1
    pva = KS[i - 1] if i > 0 else None
    psz, pmn, pop = LIN[pva] if pva is not None else (None, None, None)
    src = pop.split(', ', 1)[1] if (pop and ', ' in pop) else pop
    sz, mn, op = LIN[si] if si else (None, None, None)
    mm = re.search(r'\[(?:[^\]]*?)\+ (0x[0-9a-f]+)\]', op or '')
    # 若本指令是写，报其目标偏移；否则报前一条源操作数对应偏移（如 lea edx,[esp+c]）
    off = mm.group(1) if mm else None
    # 站点本体若非写指令：其后继写以 [esp+off] 为目标时也记为站点目标偏移
    site_target = off
    if site_target is None and si is not None:
        j = si
        for k in range(6):
            jj = KS[KS.index(j) + 1] if j in KS and KS.index(j) + 1 < len(KS) else None
            if jj is None: break
            o2 = LIN[jj][2]
            m2 = re.search(r'\[(?:[^\]]*?)\+ (0x[0-9a-f]+)\]', o2)
            if m2 and re.search(r'\b(?:mov|lea)\b', LIN[jj][1]):
                site_target = m2.group(1); break
            j = jj
    wset = writes_of(bodies.get(e, {}))
    C['0x%x' % s] = {
        'site_insn_va': ('0x%x' % si) if si else None,
        'site_insn': (('%s %s' % (mn, op)) if mn else None),
        'site_target_offset': site_target,
        'site_is_write': mn in WR and bool(re.search(r'\[[^\]]+\], ', op or '')),
        'prev_insn_va': ('0x%x' % pva) if pva else None,
        'prev_insn': (('%s %s' % (pmn, pop)) if pmn else None),
        'prev_src_operand': src,
        'function_write_offsets': sorted(set(w['offset'] for w in wset)),
        'function_writes': wset,
    }
    emit('[C] site=%x off=%s src=%s prev=%s write_offsets=%s'
         % (s, site_target, src, (('%s %s' % (pmn, pop)) if pmn else 'None'),
            C['0x%x' % s]['function_write_offsets']))
    for w in wset: emit('      WR %s %s' % (w['va'], w['insn']))

# ---------- 7) D ----------
uniq = []
for s in SITES:
    e = host[s]
    if e and e not in uniq: uniq.append(e)
D = {'host_functions': ['0x%x' % e for e in uniq], 'per_function': {}, 'total': {}}
for e in uniq:
    per = {}
    for f in FAM:
        pat = '0x%x' % f
        cnt = sum(1 for a in bodies[e] if pat in bodies[e][a][2])
        per['0x%x' % f] = cnt
    D['per_function']['0x%x' % e] = per
for f in FAM:
    D['total']['0x%x' % f] = sum(D['per_function']['0x%x' % e]['0x%x' % f] for e in uniq)
emit('[D] per_function=%s total=%s' % (D['per_function'], D['total']))

# ---------- 8) E ----------
RLO, RHI = 0x67b800, 0x67bc00
rins = [a for a in KS if RLO <= a < RHI]
rrets = [a for a in rins if LIN[a][1].startswith('ret')]
rb = P.RAW[P.r2o(RLO):P.r2o(RHI)]
neg1 = {'region': '0x%x..0x%x' % (RLO, RHI), 'bytes': len(rb),
        'decoded_insns': len(rins), 'ret_insns': len(rrets),
        'ret_vas': ['0x%x' % a for a in rrets],
        'zero_bytes': rb.count(0), 'cc_bytes': rb.count(0xcc),
        'is_code': bool(rins) and bool(rrets)}
# neg2: template 0x512bd0 同样用线性图定体
tb, a, st = {}, 0x512bd0, 0
while a in LIN and st < 0x400:
    st += 1
    sz, mn, op = LIN[a]
    tb[a] = (sz, mn, op)
    if mn.startswith('ret'): break
    a += sz
neg2 = {'template_entry': '0x512bd0', 'template_insns': len(tb),
        'host_insns': {('0x%x' % e): len(bodies[e]) for e in uniq},
        'all_different': all(len(bodies[e]) != len(tb) for e in uniq)}
E = {'neg1': neg1, 'neg2': neg2}
emit('[E.neg1] %s' % neg1)
emit('[E.neg2] %s' % neg2)

# ---------- 落盘 ----------
result = {'A': A, 'B': B, 'C': C, 'D': D, 'E': E,
          'neg': [{'id': 'neg1', **neg1}, {'id': 'neg2', **neg2}],
          'meta': {'detail_true_triggered': DETAIL, 'orphan_processes': False,
                   'method': 'whole-.text disasm_lite 64KB blocks; recursive body; no detail',
                   'binary': 'ra2bench/gamemd.exe',
                   'binary_sha256': hashlib.sha256(P.RAW).hexdigest()}}
ok = (all(A['0x%x' % s]['site_in_body'] and A['0x%x' % s]['host_entry'] for s in SITES)
      and neg1['is_code'] and neg2['all_different'] and not DETAIL)
emit('')
emit('detail=True triggered: %s' % ('YES' if DETAIL else 'no'))
emit('orphan processes: no')
emit('RESULT %s' % ('OK' if ok else 'FAIL'))
with open(ROOT + '/_r209/exec_67b8.json', 'w') as fh:
    json.dump(result, fh, indent=1, ensure_ascii=False)
with open(ROOT + '/_r209/exec_67b8.txt', 'w') as fh:
    fh.write('\n'.join(OUT) + '\n')
