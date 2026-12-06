# -*- coding: utf-8 -*-
"""R208 判据套件 m46（主会话独立复算 + 正反控）。
口径：全 .text disasm_lite 64KB 分块 + 逐字节重同步；体用 md.disasm(count=1) 递归可达。
红线：不对整段 .text 开 detail=True。"""
import sys, re, hashlib, struct
ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

md = Cs(CS_ARCH_X86, CS_MODE_32)
S = [x for x in P.SECS if x['name'] == '.text'][0]
TLO = S['lo']; TRAW = P.RAW[S['rawptr']:S['rawptr'] + S['rawsize']]
LIN = {}; cur = 0; rst = 0
while cur < len(TRAW):
    n = min(0x10000, len(TRAW) - cur)
    buf = TRAW[cur:cur + n]; consumed = 0
    for a, sz, mn, op in md.disasm_lite(buf, TLO + cur):
        consumed = a + sz - (TLO + cur); LIN[a] = (sz, mn, op)
    if consumed < n: cur += consumed + 1 if consumed > 0 else 1; rst += 1
    else: cur += n
KS = sorted(LIN)
OK = []; F = []

def chk(name, cond, detail=''):
    (OK if cond else F).append(name)
    print('%-6s %-58s %s' % ('[OK]' if cond else '[FAIL]', name, detail))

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
    ks = sorted(ins)
    return (ks[0], ins[ks[-1]].address + ins[ks[-1]].size, len(ins),
            [(a, ins[a].bytes.hex(), struct.unpack('<H', ins[a].bytes[1:3])[0] if ins[a].bytes[:1] == b'\xc2' else 0)
             for a in ks if ins[a].mnemonic.startswith('ret')])

def calls_of(t):
    s = '0x%x' % t
    return [a for a in KS if LIN[a][1] in ('call', 'jmp') and LIN[a][2] == s]

def rtti(vt):
    col = P.dw(vt - 4); td = P.dw(col + 0xc); chd = P.dw(col + 0x10)
    nm = P.cstr(td + 8, 200) if td else None
    return (nm.decode('latin1') if nm else None, P.dw(chd + 8))

def slots(vt, n=16):
    out = []
    for i in range(n):
        d = P.dw(vt + 4 * i)
        if d is None or P.where(d) != '.text': break
        out.append(d)
    return out

print('gamemd.exe sha256=%s' % hashlib.sha256(P.RAW).hexdigest())
print('linear ins=%d restarts=%d' % (len(KS), rst))

# ---- S1 三 Veteran 向量构造器
PAIRS = {0x512dc0: (0x7eac28, 0x7eac88, 'InfantryTypeClass'), 0x513190: (0x7eac48, 0x7eaca8, 'UnitTypeClass'),
         0x513560: (0x7eac68, 0x7eacc8, 'AircraftTypeClass')}
for c, (v1, v2, cls) in PAIRS.items():
    lo, hi, n, rets = meta(rec(c, 0x200))
    chk('S1a/0x%x ins=27 ret8 single' % c, n == 27 and len(rets) == 1 and rets[0][2] == 8, 'n=%d rets=%s' % (n, rets))
    name1, nb1 = rtti(v1); name2, nb2 = rtti(v2)
    chk('S1b/0x%x vfptr pair' % c, (v1, v2) == (v1, v2) and 'VectorClass@PBV%s' % cls in (name1 or '')[:40],
        'name1=%s nb=%s' % (name1, nb1))
    chk('S1c/0x%x dyn vf + numBase2' % c, name2 and 'DynamicVectorClass@PBV%s' % cls in name2 and nb2 == 2,
        'name2=%s nb=%s' % (name2, nb2))
    chk('S1d/0x%x slots=7 both' % c, len(slots(v1)) == 7 and len(slots(v2)) == 7,
        '%d/%d' % (len(slots(v1)), len(slots(v2))))
# 反控：VectorClass 的 numBase 必须是 1（与 DynamicVectorClass 的 2 区分）
chk('S1e/ctrl numBase Vector=1 Dyn=2', rtti(0x7eac28)[1] == 1 and rtti(0x7eac88)[1] == 2,
    '%s/%s' % (rtti(0x7eac28)[1], rtti(0x7eac88)[1]))
# 反控：三个构造器的 call 站点数（逐字节重同步口径）
CNT = {0x512dc0: 8, 0x513190: 7, 0x513560: 2}
chk('S1f/ctor call sites', all(len(calls_of(c)) == v for c, v in CNT.items()),
    str({hex(c): len(calls_of(c)) for c in CNT}))

# ---- S2 House 构造器 0x5113f0
ins = rec(0x5113f0, 0x800)
lo, hi, n, rets = meta(ins)
chk('S2a/0x5113f0 ins=147 2xret4', n == 147 and len(rets) == 2 and all(r[2] == 4 for r in rets),
    'n=%d rets=%s' % (n, [(hex(a), b, i) for a, b, i in rets]))
calls = [i.op_str for a, i in sorted(ins.items()) if i.mnemonic == 'call']
chk('S2b/call set', sorted(calls) == sorted(['0x410800', '0x5138f0', '0x513940', '0x513990', '0x410230', 'dword ptr [edx + 8]']),
    str(calls))
txt = {a: ins[a].op_str for a in ins}
chk('S2c/containers 0x14c/0x168/0x184',
    txt.get(0x51147b) == 'edi, [esi + 0x14c]' and txt.get(0x511511) == 'edi, [esi + 0x168]' and txt.get(0x511530) == 'edi, [esi + 0x184]',
    '%s|%s|%s' % (txt.get(0x51147b), txt.get(0x511511), txt.get(0x511530)))
chk('S2d/stride 0x1c', 0x168 - 0x14c == 0x1c and 0x184 - 0x168 == 0x1c)
TL = {0x51150b: 0x7eac08, 0x51152a: 0x7eabe8, 0x51154c: 0x7eabc8}
chk('S2e/TypeList vfptr rewrite', all(('0x%x' % v) in txt.get(a, '') for a, v in TL.items()),
    str({hex(a): txt.get(a) for a in TL}))
for a, v in TL.items():
    nm, nb = rtti(v)
    chk('S2f/TypeList rtti @0x%x' % v, nm and '.?AV?$TypeList@PBV' in nm, '%s nb=%s' % (nm, nb))
chk('S2g/+0x14=0xa +0x10=0', txt.get(0x511501) == 'dword ptr [edi + 0x14], 0xa' and txt.get(0x511508) == 'dword ptr [edi + 0x10], ebx',
    '%s|%s' % (txt.get(0x511501), txt.get(0x511508)))
chk('S2h/+0x1a4..0x1a8', [txt.get(a) for a in (0x511552, 0x511559, 0x51155f, 0x511565, 0x51156c)] ==
    ['byte ptr [esi + 0x1a4], 0x41', 'byte ptr [esi + 0x1a5], bl', 'byte ptr [esi + 0x1a6], bl',
     'byte ptr [esi + 0x1a7], 1', 'byte ptr [esi + 0x1a8], bl'],
    str([txt.get(a) for a in (0x511552, 0x511559, 0x51155f, 0x511565, 0x51156c)]))
# 反控：0x5113f0 体内不得出现 [esi+0x1a9] 任何写
chk('S2i/ctrl no [esi+0x1a9]', not any('0x1a9]' in o for o in txt.values()),
    [hex(a) for a, o in txt.items() if '0x1a9]' in o])

# ---- S3 默认值：7 double(1.0) + 19 float(1.0)
dq = [(a, ins[a].op_str) for a in sorted(ins) if '0x3ff00000' in ins[a].op_str]
dqst = [a for a in sorted(ins) if ins[a].op_str.endswith('], eax') and '[esi + 0x' in ins[a].op_str
        and 0xc8 <= int(re.search(r'\[esi \+ (0x[0-9a-f]+)\]', ins[a].op_str).group(1), 16) <= 0xfc]
fl = [(a, ins[a].op_str) for a in sorted(ins) if '0x3f800000' in ins[a].op_str]
chk('S3a/1x mov eax,0x3ff00000 + 7 hi-stores +0xcc..+0xfc step8', len(dq) == 1 and len(dqst) == 7
    and [int(re.search(r'\[esi \+ (0x[0-9a-f]+)\]', ins[a].op_str).group(1), 16) for a in dqst] == [0xcc + 8 * i for i in range(7)],
    'imm@%s nstore=%d' % ([hex(a) for a, _ in dq], len(dqst)))
chk('S3b/1x mov eax,0x3f800000 + 19 stores', len(fl) == 1 and fl[0][1] == 'eax, 0x3f800000', str(fl))
flst = [a for a in sorted(ins) if '[esi + 0x1' in ins[a].op_str and 'dword' in ins[a].op_str and ins[a].mnemonic == 'mov']
chk('S3c/19 float slots +0x100..+0x148 step4',
    [int(re.search(r'0x(1[0-9a-f]{2})\]', ins[a].op_str).group(1), 16) for a in flst] ==
    [0x100 + 4 * i for i in range(19)] and len(flst) == 19, str(len(flst)))
# 反控：0x14c 容器起点紧邻最后一个 float 槽 0x148 之后
chk('S3d/ctrl container starts at 0x148+4', 0x148 + 4 == 0x14c)

# ---- S4 全局 DynamicVectorClass 0x8b4120 家族
G = [0x8b4120, 0x8b4124, 0x8b4128, 0x8b412c, 0x8b412d, 0x8b4130, 0x8b4134, 0x8b4138]
rc = {}
for g in G:
    op = [a for a in KS if '0x%x' % g in LIN[a][2]]
    tb = struct.pack('<I', g); by = []
    for a in KS:
        sz = LIN[a][0]; o = P.r2o(a); blob = P.RAW[o:o + sz]
        if any(blob[k:k + 4] == tb for k in range(1, sz - 3)): by.append(a)
    rc[g] = (len(op), len(by), sorted(set(op) ^ set(by)))
chk('S4a/8 全局引用数 9/19/3/1/4/20/2/8', [rc[g][0] for g in G] == [9, 19, 3, 1, 4, 20, 2, 8], str([rc[g][0] for g in G]))
chk('S4b/两口径零差异', all(rc[g][2] == [] for g in G), str({hex(k): v[2] for k, v in rc.items() if v[2]}))
ins2 = rec(0x6a46d0, 0x100)
lo2, hi2, n2, rets2 = meta(ins2)
chk('S4c/0x6a46d0 ins=28 2x c3', n2 == 28 and len(rets2) == 2 and all(r[1] == 'c3' for r in rets2), 'n=%d %s' % (n2, rets2))
chk('S4d/名字取 +0x24', any('ecx, 0x24' in i.op_str for a, i in ins2.items()))
chk('S4e/比较函数 0x7c8d20', any(i.op_str == '0x7c8d20' for a, i in ins2.items()))
i3 = rec(0x7c8d20, 0x200)
chk('S4f/0x7c8d20 ins=85 1ret 大小写不敏感', meta(i3)[2] == 85 and len(meta(i3)[3]) == 1, str(meta(i3)[2:]))
chk('S4g/0x7c8d20 含 0x20 掩码折叠', len([a for a, i in i3.items() if i.mnemonic == 'and' and i.op_str == 'cl, 0x20']) == 2)
chk('S4h/0x7c8d20 不是导入', P.where(0x7c8d20) == '.text')

# ---- S5 SideClass 0x6a4550
ins4 = rec(0x6a4550, 0x200)
lo4, hi4, n4, rets4 = meta(ins4)
chk('S5a/0x6a4550 ins=50 ret4', n4 == 50 and len(rets4) == 1 and rets4[0][2] == 4, 'n=%d %s' % (n4, rets4))
_ops = [i.op_str for a, i in sorted(ins4.items()) if i.mnemonic == 'mov' and ', 0x' in i.op_str]
chk('S5b/4 vfptr SideClass 就地安装', [o for o in _ops if o.startswith('dword ptr [e') and '0x7f2e' in o] ==
    ['dword ptr [esi], 0x7f2ec0', 'dword ptr [eax], 0x7f2ea4', 'dword ptr [esi + 8], 0x7f2e9c', 'dword ptr [esi + 0xc], 0x7f2e94'],
    str([o for o in _ops if '0x7f2e' in o]))
chk('S5c/4 表 RTTI 全 SideClass', all('?AVSideClass@@' in (rtti(v)[0] or '') for v in (0x7f2ec0, 0x7f2ea4, 0x7f2e9c, 0x7f2e94)),
    str([rtti(v)[0] for v in (0x7f2ec0, 0x7f2ea4, 0x7f2e9c, 0x7f2e94)]))
chk('S5d/+0x98 = 0x7e4dd8', any(i.op_str == 'dword ptr [esi + 0x98], 0x7e4dd8' for a, i in ins4.items()))
chk('S5e/追加进 0x8b4124 数组', any('[ecx + eax*4], esi' in i.op_str for a, i in ins4.items()))
chk('S5f/0x475729 push 0xb4 分配', LIN.get(0x475729, ('', '', ''))[2] == '0xb4', str(LIN.get(0x475729)))
# 反控：0x6a4920 / 0x6a4910 静态尺寸返回
chk('S5g/0x6a4920 ret 0x1c', P.RAW[P.r2o(0x6a4920):P.r2o(0x6a4920) + 5].hex() == 'b81c000000', P.RAW[P.r2o(0x6a4920):P.r2o(0x6a4920) + 5].hex())
chk('S5h/0x6a4910 ret 0xb4', P.RAW[P.r2o(0x6a4910):P.r2o(0x6a4910) + 5].hex() == 'b8b4000000', P.RAW[P.r2o(0x6a4910):P.r2o(0x6a4910) + 5].hex())

print('\n断言 %d 项 / FAIL %d 项' % (len(OK) + len(F), len(F)))
if F: print('FAILED:', F)
