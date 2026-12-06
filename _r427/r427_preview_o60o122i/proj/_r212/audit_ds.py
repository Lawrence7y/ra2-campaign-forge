# -*- coding: utf-8 -*-
# R212 deepseek 独立复算：不复用 s1_FINAL.py 的任何实现，仅用 pe_x 的映射原语
import sys, struct, json, hashlib
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r211/s0')
import pe_x as X
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
RAW = X.RAW
R = {}
R['sha256'] = hashlib.sha256(RAW).hexdigest()
R['size'] = len(RAW)

def rd32(va):
    o = X.r2o(va)
    return struct.unpack_from('<I', RAW, o)[0] if o is not None else None
def rdn(va, n):
    o = X.r2o(va)
    return RAW[o:o+n]

T = X.B['.text']; D = X.B['.data']
R['sec'] = {k: {kk: vv for kk, vv in v.items()} for k, v in X.B.items()}

# ---- capstone 实例：lite 用于线性扫描，detail 仅用于小函数 ----
mdl = Cs(CS_ARCH_X86, CS_MODE_32); mdl.detail = False; mdl.skipdata = True
mdd = Cs(CS_ARCH_X86, CS_MODE_32); mdd.detail = True;  mdd.skipdata = False
mdl0 = Cs(CS_ARCH_X86, CS_MODE_32); mdl0.detail = False; mdl0.skipdata = False

def dis_from(va, maxb, eng=mdd):
    o = X.r2o(va)
    if o is None: return []
    return list(eng.disasm(RAW[o:o+maxb], va))

def cfg(entry, follow_jmp=False, follow_calls=False, cap=40000):
    """递归 CFG：jcc 跟目标+落穿；ret/indirect jmp 终止；返回 (insn列表, 字节跨度, 末端)"""
    seen = {}
    stack = [entry]
    lo, hi = entry, entry
    n = 0
    while stack and n < cap:
        a = stack.pop()
        while True:
            if a in seen: break
            o = X.r2o(a)
            if o is None: break
            got = list(mdd.disasm(RAW[o:o+16], a))
            if not got: break
            i = got[0]
            seen[a] = i; n += 1
            end = a + i.size
            if end > hi: hi = end
            if a < lo: lo = a
            m = i.mnemonic
            if m == 'ret': break
            if m == 'jmp':
                if i.operands and i.operands[0].type == 1 and follow_jmp:
                    t = i.operands[0].imm; a = t; continue
                break
            if m.startswith('j'):
                if i.operands and i.operands[0].type == 1:
                    stack.append(i.operands[0].imm)
                a = end; continue
            if m == 'call' and follow_calls:
                if i.operands and i.operands[0].type == 1:
                    stack.append(i.operands[0].imm)
                a = end; continue
            a = end
    return seen, hi - entry, hi

def lin_until_ret(entry, cap=5000):
    o = X.r2o(entry); out = []
    for i in mdd.disasm(RAW[o:o+cap*8], entry):
        out.append(i)
        if i.mnemonic == 'ret': break
    return out

def summ(insn_dict):
    addrs = sorted(insn_dict)
    return len(addrs), sum(insn_dict[a].size for a in addrs), (addrs[-1]+insn_dict[addrs[-1]].size if addrs else None)

# ================= 全 .text 线性扫描（64KB 分块，一次跑完所有需要的东西） =================
TGTS = [0x7d3482, 0x7d386a, 0x7d36ac, 0x7d36d5, 0x7d3679, 0x7d5f31, 0x7cd917, 0x6be0cb, 0x7d9fac]
cnt = {t: 0 for t in TGTS}
sites = {t: [] for t in TGTS}
total_lite = 0; total_lite0 = 0
ts = T['va']; te = tsel = None
fstart = T['rawptr']; fend = T['rawptr'] + T['rawsize']
CH = 0x10000
off = fstart
while off < fend:
    chunk = RAW[off:min(off+CH, fend)]
    va = T['va'] + (off - fstart)
    for i in mdl.disasm_lite(chunk, va):
        total_lite += 1
        if i[2] == 'call':
            try: t = int(i[3].split()[0], 16)
            except Exception: continue
            if t in cnt:
                cnt[t] += 1; sites[t].append(i[0])
    off += CH
R['text_linear_lite_skipdata'] = total_lite
R['call_sites'] = {hex(k): [hex(x) for x in v] for k, v in sites.items()}
R['call_counts'] = {hex(k): v for k, v in cnt.items()}
R['text_range_file'] = [hex(fstart), hex(fend), hex(ts), hex(T['vsize']), hex(T['hi_virt'])]

# ================= C1 =================
base = 0x87c958
d = [rd32(base + i*0x30) for i in range(5)]
R['C1'] = {'vals': [hex(x) for x in d], 'expect': [hex(x) for x in [0x3a4,0x3a8,0x3b5,0x3b6,0x551]],
           'eq': d == [0x3a4,0x3a8,0x3b5,0x3b6,0x551],
           'upper': hex(base + 5*0x30), 'upper_eq': (base + 5*0x30) == 0x87ca48}
# ================= C2 =================
b4 = rdn(0x87c950, 4)
R['C2'] = {'bytes': b4.hex(), 'eq': b4 == bytes([1,2,4,8]), 'at_87c954': rd32(0x87c954), 'zero': rd32(0x87c954) == 0}
# ================= C3 =================
f = 0x7d3482
l1 = lin_until_ret(f)
lin = {'n': len(l1), 'bytes': sum(i.size for i in l1), 'ret': sum(1 for i in l1 if i.mnemonic == 'ret'), 'end': hex(l1[-1].address+l1[-1].size)}
cf = cfg(f); s3 = summ(cf[0])
cfj = cfg(f, follow_jmp=True); s3j = summ(cfj[0])
R['C3'] = {'linear_until_ret': lin, 'cfg_nofollowjmp': {'n': s3[0], 'bytes': s3[1], 'end': hex(s3[2])},
           'cfg_followjmp': {'n': s3j[0], 'bytes': s3j[1], 'end': hex(s3j[2])},
           'ret_cnt_in_linear': lin['ret']}
# ================= C4 (在 C3 linear 体内) =================
body = l1
movsd = [i for i in body if i.mnemonic == 'movsd']
call679 = [i for i in body if i.mnemonic == 'call' and '0x7d3679' in i.op_str]
indcall = [i for i in body if i.mnemonic == 'call' and i.op_str.startswith('dword ptr [0x7e12d4]')]
R['C4'] = {'movsd': len(movsd), 'movsd_at': [hex(i.address) for i in movsd],
           'call_7d3679': len(call679), 'at': [hex(i.address) for i in call679],
           'ind_call_7e12d4': len(indcall), 'iat_7e12d4': X.iatn(0x7e12d4),
           'all_calls': [(hex(i.address), i.op_str) for i in body if i.mnemonic == 'call']}
# ================= C5 =================
g = 0x7d3679
lg = lin_until_ret(g)
cg = cfg(g); sg = summ(cg[0])
R['C5'] = {'linear': {'n': len(lg), 'bytes': sum(i.size for i in lg), 'end': hex(lg[-1].address+lg[-1].size)},
           'cfg': {'n': sg[0], 'bytes': sg[1], 'end': hex(sg[2])},
           'disasm': [(hex(i.address), i.mnemonic, i.op_str) for i in lg]}
# ================= C7 =================
tb = 0x87cba8
exp = [2,8,9,10,16,17,18,19,24,25,26,27,28,120,121,122,252,255]
got = [rd32(tb + i*8) for i in range(18)]
R['C7'] = {'vals': got, 'eq': got == exp, 'upper_diff': hex(0x87cc38 - 0x87cba8), 'eq18x8': (0x87cc38-0x87cba8) == 18*8,
           'second_dwords': [hex(rd32(tb+i*8+4)) for i in range(18)]}
# ================= C8 =================
h = 0x7d5f31
lh = lin_until_ret(h); ch = cfg(h); sh = summ(ch[0])
hconsts = sorted(set(i.operands[0].imm for i in lh if i.operands and i.operands[0].type == 2))
R['C8'] = {'linear': {'n': len(lh), 'bytes': sum(i.size for i in lh), 'end': hex(lh[-1].address+lh[-1].size)},
           'cfg': {'n': sh[0], 'bytes': sh[1], 'end': hex(sh[2])},
           'has_87cba8': any(i.operands and i.operands[0].type == 2 and i.operands[0].imm == 0x87cba8 for i in lh),
           'has_87cc38': any(i.operands and i.operands[0].type == 2 and i.operands[0].imm == 0x87cc38 for i in lh),
           'imm_consts': [hex(x) for x in hconsts]}
# ================= C9 =================
k = 0x7cd917
lk = lin_until_ret(k); ck = cfg(k); sk = summ(ck[0])
calls_k = [(idx, hex(i.address), i.mnemonic, i.op_str) for idx, i in enumerate(lk) if i.mnemonic == 'call']
third = [i for i in lk if i.mnemonic == 'call']
R['C9'] = {'linear': {'n': len(lk), 'bytes': sum(i.size for i in lk), 'end': hex(lk[-1].address+lk[-1].size)},
           'cfg': {'n': sk[0], 'bytes': sk[1], 'end': hex(sk[2])},
           'n_calls': len(third), 'third_call': (hex(third[2].address), third[2].op_str) if len(third) >= 3 else None,
           'ind_eq': len(third) >= 3 and third[2].op_str.startswith('dword ptr [0x87c2a0]'),
           'val_87c2a0': hex(rd32(0x87c2a0)), 'eq_7cbded': rd32(0x87c2a0) == 0x7cbded,
           'disasm': [(hex(i.address), i.mnemonic, i.op_str) for i in lk]}
# ================= C10 =================
def prev_cands(addr, back=15):
    out = []
    for L in range(1, back+1):
        s = addr - L
        o = X.r2o(s)
        if o is None: continue
        got = list(mdd.disasm(RAW[o:o+L], s))
        if len(got) == 1 and got[0].address + got[0].size == addr:
            out.append((L, s, got[0].mnemonic, got[0].op_str, RAW[o:o+L].hex()))
    return out
sitesk = sites[0x7cd917]
info = []
for a in sitesk:
    info.append((hex(a), prev_cands(a)))
R['C10'] = {'n_sites': len(sitesk), 'sites': [hex(a) for a in sitesk], 'prev': info}
# ================= C11 =================
t1 = (0x815da4 - 0x812000)//4
slots = [rd32(0x812000 + i*4) for i in range(t1)]
nz = [s for s in slots if s != 0]
R['C11'] = {'slots': t1, 'first0': slots[0] if slots else None, 'nonzero': len(nz),
            'min': hex(min(nz)) if nz else None, 'max': hex(max(nz)) if nz else None,
            'all_in_text': all(0x401000 <= s < 0x7e038d for s in nz),
            't2': [hex(x) for x in (rd32(0x815da8 + i*4) for i in range(5))], 't2_bytes': hex(0x815dbc-0x815da8)}
# ================= C12 =================
reg = dis_from(0x7cbd90, 0x120)
calls_bed3 = [(hex(i.address)) for i in reg if i.mnemonic == 'call' and '0x7cbed3' in i.op_str]
pushes = [(hex(i.address), i.op_str) for i in reg if i.mnemonic == 'push']
R['C12'] = {'call_7cbed3_at': calls_bed3, 'pushes': pushes,
            'push_imms': [i.op_str for i in reg if i.mnemonic == 'push' and i.op_str.startswith('0x8')],
            'region': [(hex(i.address), i.mnemonic, i.op_str) for i in reg]}
# ================= C13 =================
w = 0x6bb9a0
cw = cfg(w); sw = summ(cw[0])
cwj = cfg(w, follow_jmp=True); swj = summ(cwj[0])
lw = lin_until_ret(w)
for t in (0x6be0cb, 0x6be14e, 0x6be15b):
    pass
R['C13'] = {'cfg': {'n': sw[0], 'bytes': sw[1], 'end': hex(sw[2])},
            'cfg_followjmp': {'n': swj[0], 'bytes': swj[1], 'end': hex(swj[2])},
            'cover': {hex(t): (t in cw[0]) for t in (0x6be0cb, 0x6be14e, 0x6be15b)},
            'cover_fj': {hex(t): (t in cwj[0]) for t in (0x6be0cb, 0x6be14e, 0x6be15b)},
            'linear_first_ret': {'n': len(lw), 'end': hex(lw[-1].address+lw[-1].size) if lw else None},
            'cfg_max_addr': hex(sw[2])}
# ================= C14 =================
tgt = 0x6be0cb
e8 = sites[tgt]
# 全文件 dword 立即数引用（4 对齐 + 非对齐全扫）
hits = []
pat = struct.pack('<I', tgt)
p = RAW.find(pat, 0)
while p != -1:
    va = X.sec_of  # noqa  (pe_x 未提供 file->va 直接反查，下面自算)
    hits.append((hex(p), 'aligned' if p % 4 == 0 else 'unaligned'))
    p = RAW.find(pat, p+1)
R['C14'] = {'e8_sites': [hex(x) for x in e8], 'n_e8': len(e8),
            'imm32_hits_file_off': hits[:60], 'n_imm32': len(hits)}
# 附带：把命中偏移映射到 VA（按段表）
def f2v(fo):
    for name, s in X.B.items():
        if s['rawptr'] <= fo < s['rawptr'] + s['rawsize']:
            return name, hex(s['va'] + (fo - s['rawptr']))
    return '?', None
R['C14']['imm32_va'] = [(f2v(int(h,16))) for h, _ in hits[:60]]

print(json.dumps(R, ensure_ascii=False, indent=1, default=str))
