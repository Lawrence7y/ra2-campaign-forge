# -*- coding: utf-8 -*-
"""R212 审计 B v5：修正 .text 文件偏移；全局 E8/imm32 扫描 + 调用者窗口 + C12 CFG 变体。"""
import sys, struct, json
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r211/s0')
import pe_x as X
RAW = X.RAW
dw = lambda va: X.dw(va)
T = X.B['.text']
LO, HI = T['lo'], T['hi_file']
OFF0 = X.r2o(LO)
TEXT = RAW[OFF0:OFF0 + (HI - LO)]
print('text LO=%x HI=%x bytes=%d OFF0=%d r2o_check=%s' % (LO, HI, len(TEXT), OFF0,
      X.r2o(LO + 0x10) == OFF0 + 0x10), flush=True)

def dec_l(a):
    o = X.r2o(a)
    if o is None: return None
    for i in X.md_l.disasm(RAW[o:o+16], a): return i
    return None
def dec_d(a):
    o = X.r2o(a)
    if o is None: return None
    for i in X.md_d.disasm(RAW[o:o+16], a): return i
    return None

OUT = {}

# ---- A) 全局 E8 扫描（仅保留命中 INTEREST 的站点，并核验解码） ----
INTEREST = {0x7d5ac0, 0x7d5b79, 0x7cbe1c, 0x6be0cb, 0x6be1c0}
cand = {}
pos = TEXT.find(b'\xe8'); n_e8 = 0
while pos >= 0:
    n_e8 += 1
    va = LO + pos
    tgt = va + 5 + struct.unpack_from('<i', TEXT, pos+1)[0]
    if tgt in INTEREST: cand.setdefault(tgt, []).append(va)
    pos = TEXT.find(b'\xe8', pos+1)
valid, bad = {}, []
for tgt, sites in cand.items():
    for s in sites:
        i = dec_d(s)
        if i is None or i.mnemonic != 'call' or int(i.op_str, 16) != tgt:
            bad.append((hex(s), hex(tgt), None if i is None else (i.mnemonic, i.op_str)))
        else:
            valid.setdefault(tgt, []).append(s)
OUT['A_e8'] = {'n_e8_bytes': n_e8,
               'valid': {hex(k): [hex(x) for x in sorted(v)] for k, v in valid.items()}, 'bad': bad}
print('A', OUT['A_e8'], flush=True)

# 反查 0x7cd8a5..0x7cd8c0 窗口
def win(a, n=8):
    r = []; cur = a
    for _ in range(n):
        i = dec_l(cur)
        if i is None: break
        r.append([hex(cur), i.mnemonic, i.op_str, i.size]); cur += i.size
    return r
OUT['B_win_7cd8a0'] = win(0x7cd8a0, 10)
OUT['B_win_7cbde0'] = win(0x7cbde0, 22)
print('B', OUT['B_win_7cd8a0'], flush=True); print('B2', OUT['B_win_7cbde0'], flush=True)

# ---- C) imm32 dword 引用扫描 ----
def imm_refs(val):
    pat = struct.pack('<I', val); hits = []
    p = TEXT.find(pat)
    while p >= 0:
        for site in range(LO + p - 8, LO + p + 1):
            i = dec_d(site)
            if i is None: continue
            if site + i.size != LO + p + 4: continue
            ops = [(int(o.imm) & 0xffffffff) for o in i.operands if o.type == 2 and o.size == 4]
            if val in ops:
                hits.append([hex(site), i.mnemonic, i.op_str]); break
        p = TEXT.find(pat, p+1)
    return hits
OUT['C_imm_6be0cb'] = imm_refs(0x6be0cb)
OUT['C_imm_6be1c0'] = imm_refs(0x6be1c0)
print('C', OUT['C_imm_6be0cb'], OUT['C_imm_6be1c0'], flush=True)

# ---- D) CFG 及变体 ----
JC = {'je','jne','jz','jnz','jb','jbe','ja','jae','jl','jle','jg','jge','js','jns','jo','jno',
      'jp','jnp','jpe','jpo','jcxz','jecxz','loop','loope','loopne'}
def cfg(entry, cap=80000, follow_all_jmp=False):
    body = {}; work = [entry]; maxend = entry; rets = 0; far = []
    while work and len(body) < cap:
        a = work.pop()
        if a in body: continue
        i = dec_l(a)
        if i is None: continue
        body[a] = (i.size, i.mnemonic, i.op_str)
        if a + i.size > maxend: maxend = a + i.size
        m = i.mnemonic
        if m.startswith('ret'): rets += 1; continue
        op = i.op_str.strip(); tgt = None
        if op.startswith('0x'):
            try: tgt = int(op, 16)
            except ValueError: tgt = None
        if m == 'jmp':
            if tgt is not None:
                if follow_all_jmp:
                    work.append(tgt)
                elif entry <= tgt < maxend and tgt not in body:
                    work.append(tgt)
                else:
                    far.append([hex(a), hex(tgt)])
            continue
        if m in JC:
            if tgt is not None: work.append(tgt)
            work.append(a + i.size); continue
        work.append(a + i.size)
    return body, maxend, rets, far
def info(entry, **kw):
    b, me, rt, far = cfg(entry, **kw)
    return {'n_insn': len(b), 'nbytes': sum(v[0] for v in b.values()), 'ret': rt,
            'maxend': hex(me), 'far_jmps': far[:12], 'n_far': len(far)}, b
d0, b0 = info(0x6bb9a0)
OUT['D_c12_rule_card'] = d0
print('D0', d0, flush=True)
d1, b1 = info(0x6bb9a0, follow_all_jmp=True)
OUT['D_c12_follow_all'] = {k: v for k, v in d1.items()}
print('D1', d1, flush=True)
for ea in (0x7d3482, 0x7d3679, 0x7d362f, 0x7d5ac0, 0x7d5b79, 0x7dabac, 0x7cbe1c):
    d, _ = info(ea)
    OUT['D_%x' % ea] = d
    print(hex(ea), d, flush=True)

# ---- E) C13 邻近窗口 ----
OUT['E_win_6be0b0'] = win(0x6be0b0, 12)
OUT['E_win_6be140'] = win(0x6be140, 6)
OUT['E_bytes_6be0c1_16'] = RAW[X.r2o(0x6be0c1):X.r2o(0x6be0c1)+16].hex()
print('E', OUT['E_win_6be0b0'], flush=True)

json.dump(OUT, open('/home/t628/projects/ra2-campaign-forge/_r212/auditb_r212.raw2.json', 'w'), indent=1)
print('DONE', flush=True)
