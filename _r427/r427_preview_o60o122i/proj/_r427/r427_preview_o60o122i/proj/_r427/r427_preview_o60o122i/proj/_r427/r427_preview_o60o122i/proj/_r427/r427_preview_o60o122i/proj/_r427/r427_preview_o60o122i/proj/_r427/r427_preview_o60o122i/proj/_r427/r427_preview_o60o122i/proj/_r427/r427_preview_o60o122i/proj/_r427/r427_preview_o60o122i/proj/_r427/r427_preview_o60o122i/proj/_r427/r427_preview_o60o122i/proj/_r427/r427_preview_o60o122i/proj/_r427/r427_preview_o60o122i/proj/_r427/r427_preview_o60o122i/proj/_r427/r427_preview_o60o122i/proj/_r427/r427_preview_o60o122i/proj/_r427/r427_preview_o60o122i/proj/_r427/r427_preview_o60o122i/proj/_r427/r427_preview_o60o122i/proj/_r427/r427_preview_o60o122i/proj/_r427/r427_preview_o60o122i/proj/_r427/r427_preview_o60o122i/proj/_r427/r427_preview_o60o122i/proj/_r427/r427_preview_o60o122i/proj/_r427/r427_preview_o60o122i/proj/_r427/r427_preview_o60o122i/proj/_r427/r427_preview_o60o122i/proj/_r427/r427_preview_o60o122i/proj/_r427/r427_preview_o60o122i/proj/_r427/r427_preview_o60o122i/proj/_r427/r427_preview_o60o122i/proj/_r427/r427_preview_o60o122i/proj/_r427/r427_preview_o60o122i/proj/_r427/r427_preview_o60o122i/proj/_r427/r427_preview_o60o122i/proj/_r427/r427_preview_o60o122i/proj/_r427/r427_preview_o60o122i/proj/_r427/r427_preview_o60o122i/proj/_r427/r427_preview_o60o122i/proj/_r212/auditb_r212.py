# -*- coding: utf-8 -*-
"""R212 审计 B (deepseek) 独立复算 v4：字节锚点扫描（无全段反汇编），低内存。
只读。"""
import sys, struct, json
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r211/s0')
import pe_x as X
RAW = X.RAW
dw = lambda va: X.dw(va)
T = X.B['.text']; LO, HI = T['lo'], T['hi_file']; BASE = X.r2o(LO) - LO
TEXT = RAW[BASE:BASE + (HI - LO)]
print('text', hex(LO), hex(HI), HI-LO, 'BASE', BASE, flush=True)

def bytes_at(va, n):
    o = X.r2o(va); assert o is not None, hex(va); return RAW[o:o+n]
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

# ---- 1) 全局 E8 rel32 直接调用扫描（字节级） ----
INTEREST = {0x7d5ac0, 0x7d5b79, 0x7cbe1c, 0x6be0cb, 0x7d3482, 0x7d3679, 0x7d362f,
            0x7dabac, 0x7d5408, 0x7c9430, 0x7cbed3, 0x7cd8af, 0x7cd917, 0x7cd8aa}
callers8 = {}
pos = TEXT.find(b'\xe8')
tot_e8 = 0
while pos >= 0:
    va = LO + pos
    rel = struct.unpack_from('<i', TEXT, pos+1)[0]
    tgt = va + 5 + rel
    tot_e8 += 1
    if tgt in INTEREST:
        callers8.setdefault(tgt, []).append(va)
    pos = TEXT.find(b'\xe8', pos+1)
print('E8 byte hits:', tot_e8, flush=True)

# 校验：候选站点确实解码为 call 且目标一致
valid = {}
bad = []
for tgt, sites in callers8.items():
    for s in sites:
        i = dec_d(s)
        if i is None or i.mnemonic != 'call':
            bad.append((hex(s), hex(tgt), None)); continue
        if int(i.op_str, 16) != tgt:
            bad.append((hex(s), hex(tgt), i.op_str)); continue
        valid.setdefault(tgt, []).append(s)
print('valid call9 sites:', {hex(k): [hex(x) for x in sorted(v)] for k, v in valid.items()}, 'bad:', bad, flush=True)

# ---- 2) 全局 dword 立即数模式扫描 ----
PAT = {0x6be0cb: b'\xcb\xe0\x6b\x00', 0x6be1c0: b'\xc0\xe1\x6b\x00'}
pat_hits = {}
for val, pat in PAT.items():
    hits = []
    p = TEXT.find(pat)
    while p >= 0:
        # 候选指令起始点：site-1..site-8（imm32 距指令尾 0..3 字节）
        for site in range(LO + p - 8, LO + p + 1):
            i = dec_d(site)
            if i is None: continue
            if site + i.size != LO + p + 4: continue
            if any(op.type == 2 and op.size == 4 and (op.imm & 0xffffffff) == val for op in i.operands):
                hits.append((site, i.mnemonic, i.op_str, i.size)); break
        p = TEXT.find(pat, p+1)
    pat_hits[val] = hits
print('imm32 refs:', {hex(k): [(hex(a), m, o) for a, m, o, _ in v] for k, v in pat_hits.items()}, flush=True)

# ---- 3) CFG ----
JC = {'je','jne','jz','jnz','jb','jbe','ja','jae','jl','jle','jg','jge','js','jns','jo','jno',
      'jp','jnp','jpe','jpo','jcxz','jecxz','loop','loope','loopne'}
def cfg(entry, cap=80000):
    body = {}; work = [entry]; maxend = entry; rets = 0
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
            if tgt is not None and entry <= tgt < maxend and tgt not in body: work.append(tgt)
            continue
        if m in JC:
            if tgt is not None: work.append(tgt)
            work.append(a + i.size); continue
        work.append(a + i.size)
    return body, maxend, rets
def cfginfo(entry, cap=80000):
    body, maxend, rets = cfg(entry, cap)
    return {'n_insn': len(body), 'nbytes': sum(v[0] for v in body.values()), 'ret': rets,
            'maxend': maxend, 'body': body}

print('cfg 0x7d3482', flush=True); f4 = cfginfo(0x7d3482)
print('cfg 0x7d3679', flush=True); f5 = cfginfo(0x7d3679)
print('cfg 0x7d362f', flush=True); f6 = cfginfo(0x7d362f)
print('cfg 0x7d5ac0', flush=True); f7 = cfginfo(0x7d5ac0)
print('cfg 0x7d5b79', flush=True); f8 = cfginfo(0x7d5b79)
print('cfg 0x7dabac', flush=True); f9 = cfginfo(0x7dabac)
print('cfg 0x7cbe1c', flush=True); f10 = cfginfo(0x7cbe1c)
print('cfg 0x6bb9a0 (WinMain)', flush=True); f12 = cfginfo(0x6bb9a0)

C_ = {}
items = [0x87c958 + i*0x30 for i in range(5)]
C_['C1'] = {'first_dwords': [dw(a) for a in items], 'end': hex(0x87c958 + 5*0x30),
            'dw_at_end': dw(0x87c958+5*0x30), 'raw_at_end': bytes_at(0x87c958+5*0x30, 4).hex()}
C_['C2'] = {'b_87c950': list(bytes_at(0x87c950, 4)), 'dw_87c954': dw(0x87c954),
            'b_87c954': list(bytes_at(0x87c954, 4))}
C_['C3'] = [{'item': hex(a), 'plus0x10_8b': bytes_at(a+0x10, 8).hex()} for a in items]
C_['C4'] = {k: v for k, v in f4.items() if k != 'body'}
C_['C5'] = {'nbytes': f5['nbytes'], 'n_insn': f5['n_insn'], 'ret': f5['ret'], 'const_map': {}}
for a in (0x7d36a6, 0x7d36a0, 0x7d369a, 0x7d3694):
    i = dec_l(a); C_['C5']['const_map'][hex(a)] = [i.mnemonic, i.op_str, a in f5['body']]
C_['C6'] = {'nbytes': f6['nbytes'], 'n_insn': f6['n_insn'], 'ret': f6['ret'],
            'cmp_insns': [[hex(a), v[2]] for a, v in sorted(f6['body'].items()) if v[1] == 'cmp'],
            'condjmp': [[hex(a), v[1], v[2]] for a, v in sorted(f6['body'].items()) if v[1] in JC],
            'jmp_mem': [[hex(a), v[2]] for a, v in sorted(f6['body'].items()) if v[1] == 'jmp' and '[' in v[2]],
            'iat_7e12d8': X.iatn(0x7e12d8), 'iat_7e12dc': X.iatn(0x7e12dc)}
C_['C7'] = {'nbytes': f7['nbytes'], 'n_insn': f7['n_insn'], 'ret': f7['ret'],
            'e8_callers': [hex(x) for x in sorted(valid.get(0x7d5ac0, []))]}
C_['C8'] = {'nbytes': f8['nbytes'], 'n_insn': f8['n_insn'], 'ret': f8['ret'],
            'e8_callers': [hex(x) for x in sorted(valid.get(0x7d5b79, []))]}
C_['C9'] = {'nbytes': f9['nbytes'], 'n_insn': f9['n_insn'], 'ret': f9['ret'],
            'calls': [[hex(a), v[2]] for a, v in sorted(f9['body'].items()) if v[1] == 'call'],
            'at_7dabe8': (lambda i: [i.mnemonic, i.op_str, i.size])(dec_l(0x7dabe8)),
            'in_body': 0x7dabe8 in f9['body']}
C_['C10'] = {'nbytes': f10['nbytes'], 'n_insn': f10['n_insn'], 'ret': f10['ret'],
             'e8_callers': [hex(x) for x in sorted(valid.get(0x7cbe1c, []))],
             'n_call_7cbed3': sum(1 for a, v in f10['body'].items() if v[1] == 'call' and v[2].strip() == '0x7cbed3'),
             'sites_7cbed3': [hex(a) for a, v in sorted(f10['body'].items()) if v[1] == 'call' and v[2].strip() == '0x7cbed3']}
def tab(lo, hi): return [dw(a) for a in range(lo, hi, 4)]
C_['C11'] = {}
for name, lo, hi in (('t1', 0x812000, 0x815da4), ('t2', 0x815da8, 0x815dbc),
                     ('t3', 0x815dc0, 0x815dd0), ('t4', 0x815dd4, 0x815ddc)):
    v = tab(lo, hi)
    d = {'lo': hex(lo), 'hi': hex(hi), 'slots': len(v), 'zeros': sum(1 for x in v if x == 0),
         'first8': [hex(x) for x in v[:8]]}
    if name == 't2': d['all'] = [hex(x) for x in v]
    C_['C11'][name] = d
t1 = tab(0x812000, 0x815da4); nz = [x for x in t1 if x]
C_['C11']['t1_min'] = hex(min(nz)); C_['C11']['t1_max'] = hex(max(nz))
C_['C11']['t1_all_in'] = all(0x401000 <= x < 0x7e038d for x in nz)
C_['C11']['t1_out'] = [hex(x) for x in nz if not (0x401000 <= x < 0x7e038d)][:20]
b12 = f12['body']
C_['C12'] = {'n_insn': f12['n_insn'], 'nbytes': f12['nbytes'], 'ret': f12['ret'],
             'maxend': hex(f12['maxend']), 'has_6be0cb': 0x6be0cb in b12, 'has_6be14e': 0x6be14e in b12}
b = bytes_at(0x6be0c6, 5)
C_['C13'] = {'pre5_6be0c6': b.hex(), 'pre5_eq': b.hex() == 'e8758cd4ff',
             'pre5_target': hex(0x6be0c6 + 5 + struct.unpack('<i', b[1:5])[0]),
             'bytes_6be0cb': bytes_at(0x6be0cb, 8).hex(),
             'bytes_6be1c0': bytes_at(0x6be1c0, 8).hex(),
             'lits_6be0cb': [[hex(a), m, o_] for a, m, o_, _s in pat_hits[0x6be0cb]],
             'lits_6be1c0': [[hex(a), m, o_] for a, m, o_, _s in pat_hits[0x6be1c0]],
             'inbody_6be0cb': 0x6be0cb in b12, 'inbody_6be1c0': 0x6be1c0 in b12,
             'e8sites_6be0cb': [hex(x) for x in sorted(valid.get(0x6be0cb, []))]}
base = 0x87cba8
ents = [(dw(base+i*8), dw(base+i*8+4)) for i in range(18)]
C_['C14'] = {'codes': [e[0] for e in ents], 'ptr': [hex(e[1]) for e in ents],
             'raw_first72': bytes_at(base, 72).hex(), 'strings': {}}
for i, (c, p) in enumerate(ents):
    s = X.cstr_at(p, 160) if 0x400000 <= p < 0x900000 else None
    C_['C14']['strings'][i] = {'code': c, 'ptr': hex(p), 'str': s}
out = {'R': {'sweep_e8': tot_e8, 'secs': {k: {kk: v[kk] for kk in ('lo','hi_file','hi_virt','vsize','rawptr','rawsize')} for k, v in X.B.items()}},
       'C': C_}
json.dump(out, open('/home/t628/projects/ra2-campaign-forge/_r212/auditb_r212.raw.json', 'w'), indent=1)
print(json.dumps(out, ensure_ascii=False, indent=1), flush=True)
print('DONE', flush=True)
