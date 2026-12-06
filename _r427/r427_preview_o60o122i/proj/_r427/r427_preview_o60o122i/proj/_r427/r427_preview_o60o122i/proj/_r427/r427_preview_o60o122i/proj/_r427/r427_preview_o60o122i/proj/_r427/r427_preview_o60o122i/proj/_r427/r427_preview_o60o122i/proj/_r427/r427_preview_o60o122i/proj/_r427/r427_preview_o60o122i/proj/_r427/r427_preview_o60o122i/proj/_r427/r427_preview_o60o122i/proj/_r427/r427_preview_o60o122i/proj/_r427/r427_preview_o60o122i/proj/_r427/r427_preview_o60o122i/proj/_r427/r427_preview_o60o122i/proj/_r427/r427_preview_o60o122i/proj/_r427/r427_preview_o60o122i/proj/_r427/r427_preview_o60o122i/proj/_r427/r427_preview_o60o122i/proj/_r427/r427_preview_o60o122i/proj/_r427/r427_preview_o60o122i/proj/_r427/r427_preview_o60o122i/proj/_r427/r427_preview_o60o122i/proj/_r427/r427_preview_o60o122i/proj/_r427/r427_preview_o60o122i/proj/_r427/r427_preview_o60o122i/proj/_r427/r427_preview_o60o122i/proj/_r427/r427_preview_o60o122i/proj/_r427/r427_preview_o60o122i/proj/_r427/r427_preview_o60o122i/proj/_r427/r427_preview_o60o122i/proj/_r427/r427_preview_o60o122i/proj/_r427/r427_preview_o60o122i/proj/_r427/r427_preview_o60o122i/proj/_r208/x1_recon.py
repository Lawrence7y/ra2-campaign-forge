# -*- coding: utf-8 -*-
"""R208 主攻 recon：Side 名转 id 家族（0x6a46d0/0x6a4550 + 0x8b4124/0x8b4130）
与三个 Veteran helper（0x512dc0/0x513190/0x513560）的体界/站点/字符串证据。
口径：全 .text 用 disasm_lite 64KB 分块 + 逐字节重同步；体用 md.disasm(count=1) 递归可达。
红线：不对整段 .text 开 detail=True。一次输出全部证据。"""
import sys, re, json, hashlib, struct
ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

md = Cs(CS_ARCH_X86, CS_MODE_32)
S = [x for x in P.SECS if x['name'] == '.text'][0]
TLO = S['lo']; TRAW = P.RAW[S['rawptr']:S['rawptr'] + S['rawsize']]; THI = TLO + S['rawsize']

# ---------- 线性全段（重同步）
LIN = {}; cur = 0; rst = 0
while cur < len(TRAW):
    n = min(0x10000, len(TRAW) - cur)
    buf = TRAW[cur:cur + n]; consumed = 0
    for a, sz, mn, op in md.disasm_lite(buf, TLO + cur):
        consumed = a + sz - (TLO + cur)
        LIN[a] = (sz, mn, op)
    if consumed < n:
        cur += consumed + 1 if consumed > 0 else 1; rst += 1
    else:
        cur += n
KS = sorted(LIN)

def refs_imm(t):
    s = '0x%x' % t
    return [a for a in KS if s in LIN[a][2]]

def calls_of(t):
    s = '0x%x' % t
    return [a for a in KS if LIN[a][1] in ('call', 'jmp') and LIN[a][2] == s]

def rec(entry, cap=0x1000):
    seen = set(); work = [entry]; ins = {}
    while work:
        a = work.pop()
        while a < entry + cap:
            if a in seen: break
            o = P.r2o(a)
            if o is None: break
            b = list(md.disasm(P.RAW[o:o + 16], a, count=1))
            if not b: break
            i = b[0]; seen.add(a); ins[a] = i; mn = i.mnemonic
            if mn.startswith('ret'): break
            if mn == 'jmp' and re.match(r'^0x[0-9a-f]+$', i.op_str):
                t = int(i.op_str, 16)
                if entry <= t < entry + cap: work.append(t)
                break
            if mn.startswith('j'):
                m = re.match(r'^0x([0-9a-f]+)$', i.op_str)
                if m and entry <= int(m.group(1), 16) < entry + cap: work.append(int(m.group(1), 16))
            a += i.size
    return ins

def meta(ins):
    if not ins: return None
    ks = sorted(ins)
    rets = [(a, ins[a].bytes.hex(), (struct.unpack('<H', ins[a].bytes[1:3])[0] if ins[a].bytes[:1] == b'\xc2' else 0)) for a in ks if ins[a].mnemonic.startswith('ret')]
    return {'lo': ks[0], 'hi': ins[ks[-1]].address + ins[ks[-1]].size, 'n': len(ins), 'rets': rets}

def strings_in(ins, lo, hi):
    out = []
    for a in sorted(ins):
        i = ins[a]
        if i.mnemonic == 'push' and re.match(r'^0x[0-9a-f]+$', i.op_str):
            v = int(i.op_str, 16)
            s = P.cstr(v, 120)
            if s: out.append((a, hex(v), s.decode('latin1')))
        if i.mnemonic == 'mov' and 'ptr [' in i.op_str:
            m = re.search(r',\s*0x([0-9a-f]+)$', i.op_str)
            if m:
                v = int(m.group(1), 16)
                s = P.cstr(v, 120)
                if s: out.append((a, hex(v), s.decode('latin1')))
    return out

RES = {'sha256': hashlib.sha256(P.RAW).hexdigest(), 'lin_ins': len(KS), 'lin_restarts': rst, 'targets': {}}

TARGETS = [0x6a46d0, 0x6a4550, 0x512dc0, 0x513190, 0x513560, 0x4756f0, 0x528a10]
for t in TARGETS:
    cap = 0x1800 if t >= 0x512000 else 0x1000
    ins = rec(t, cap)
    m = meta(ins)
    site_call = calls_of(t)
    site_imm = [a for a in refs_imm(t) if a not in site_call]
    RES['targets']['%x' % t] = {
        'meta': m, 'calls': site_call, 'imm_refs': site_imm,
        'strings': strings_in(ins, m['lo'], m['hi']) if m else [],
    }

# ---------- 两个全局数组的写点与结构
for gv in (0x8b4124, 0x8b4130, 0x8b4134, 0x8b4138, 0x8b412c, 0x8b4128):
    RES['targets']['g%x' % gv] = {'imm_refs': refs_imm(gv), 'calls': []}

# ---------- 0x8b4124 全部引用的上下文（前后 2 条）
ctx = {}
for gv in (0x8b4124, 0x8b4130):
    s = '%x' % gv
    rows = []
    for a in refs_imm(gv):
        i = KS.index(a)
        win = KS[max(0, i - 2):i + 3]
        rows.append([('%08x' % w, LIN[w][1] + ' ' + LIN[w][2]) for w in win])
    ctx[s] = rows
RES['gctx'] = ctx

open(ROOT + '/_r208/x1_recon.json', 'w').write(json.dumps(RES, indent=1))
print(json.dumps({k: RES[k] for k in ('sha256', 'lin_ins', 'lin_restarts')}, indent=1))
for k, v in RES['targets'].items():
    if k.startswith('g'): print('GLOBAL', k, 'refs', len(v['imm_refs']), v['imm_refs'][:20]); continue
    m = v['meta']
    print('TARGET %s meta=%s calls=%s imm=%s' % (k, m, v['calls'][:12], v['imm_refs'][:12]))
    for s in v['strings']:
        print('   STR %08x %s %r' % (s[0], s[1], s[2]))
