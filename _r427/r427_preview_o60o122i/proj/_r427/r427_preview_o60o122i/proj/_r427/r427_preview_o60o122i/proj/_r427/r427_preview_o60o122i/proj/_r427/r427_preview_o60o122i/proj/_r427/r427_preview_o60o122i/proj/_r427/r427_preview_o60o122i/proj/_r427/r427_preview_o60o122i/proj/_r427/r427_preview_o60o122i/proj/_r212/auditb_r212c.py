# -*- coding: utf-8 -*-
"""R212 审计 B v6：C12 两种 CFG 语义下的成员判定 + 小函数在两语义下的稳定性。"""
import sys, json
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r211/s0')
import pe_x as X
RAW = X.RAW
def dec_l(a):
    o = X.r2o(a)
    if o is None: return None
    for i in X.md_l.disasm(RAW[o:o+16], a): return i
    return None
JC = {'je','jne','jz','jnz','jb','jbe','ja','jae','jl','jle','jg','jge','js','jns','jo','jno',
      'jp','jnp','jpe','jpo','jcxz','jecxz','loop','loope','loopne'}
def cfg(entry, mode, cap=80000):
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
            if tgt is None: continue
            if mode == 'all': work.append(tgt)
            elif entry <= tgt < maxend and tgt not in body: work.append(tgt)
            continue
        if m in JC:
            if tgt is not None: work.append(tgt)
            work.append(a + i.size); continue
        work.append(a + i.size)
    return body, maxend, rets
O = {}
for name, ea in (('winmain', 0x6bb9a0), ('f7d3482', 0x7d3482), ('f7d3679', 0x7d3679),
                 ('f7d362f', 0x7d362f), ('f7d5ac0', 0x7d5ac0), ('f7d5b79', 0x7d5b79),
                 ('f7dabac', 0x7dabac), ('f7cbe1c', 0x7cbe1c)):
    r = {}
    for mode in ('card', 'all'):
        b, me, rt = cfg(ea, mode)
        r[mode] = {'n_insn': len(b), 'nbytes': sum(v[0] for v in b.values()), 'ret': rt,
                   'maxend': hex(me),
                   'has_6be0cb': 0x6be0cb in b, 'has_6be14e': 0x6be14e in b}
    O[name] = r
    print(name, json.dumps(r), flush=True)
json.dump(O, open('/home/t628/projects/ra2-campaign-forge/_r212/auditb_r212.raw3.json', 'w'), indent=1)
print('DONE')
