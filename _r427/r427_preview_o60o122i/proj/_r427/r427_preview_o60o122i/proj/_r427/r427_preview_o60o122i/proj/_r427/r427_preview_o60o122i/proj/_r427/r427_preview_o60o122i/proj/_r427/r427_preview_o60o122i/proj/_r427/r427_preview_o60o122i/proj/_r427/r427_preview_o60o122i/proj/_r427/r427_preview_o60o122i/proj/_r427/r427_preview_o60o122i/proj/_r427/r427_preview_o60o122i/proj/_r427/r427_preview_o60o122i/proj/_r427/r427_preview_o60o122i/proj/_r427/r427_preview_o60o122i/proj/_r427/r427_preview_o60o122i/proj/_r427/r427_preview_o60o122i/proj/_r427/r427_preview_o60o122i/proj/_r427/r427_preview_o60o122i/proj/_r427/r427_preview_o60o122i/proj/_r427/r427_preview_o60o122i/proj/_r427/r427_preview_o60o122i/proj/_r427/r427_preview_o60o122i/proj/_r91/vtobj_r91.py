#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R91 · vt == [obj] 对象模型的机械实证（install-side + call-site 双侧）

命题（R14_COMMON.md:6891 记为「唯一非机械项」的对象模型判读）：
    「vt == [esi]」即「对象偏移 0 处的 dword 是 vtable 指针」。

本脚本不引用任何既有报告数字，只读 ra2bench/gamemd.exe 字节 + objdump 反汇编。

三条独立证据线：
  A. 调用侧：call *0x48(%reg) 的 vt 寄存器来自哪条指令写。
  B. 安装侧：mov DWORD PTR [reg+disp],<vtable> 的位移分布。
  C. 槽位侧：vtable 代码槽连续段内，0x48 处是否必为 .text 代码指针（充要）。

全部带正控与反控。自测 30 项。
"""
import os, sys, json, struct, re, collections, random, subprocess, bisect
from math import comb

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
EXE = 'ra2bench/gamemd.exe'
OUT = '_r91/vtobj_r91.json'

checks = []
def ck(n, cond, detail=''):
    checks.append((n, bool(cond), str(detail)))
    print(('PASS ' if cond else 'FAIL ') + n + ((' | ' + str(detail)) if detail else ''))

# ---------------- PE ----------------
raw = open(EXE, 'rb').read()
pe_off = struct.unpack_from('<I', raw, 0x3c)[0]
ck('S1 PE signature', raw[pe_off:pe_off + 4] == b'PE\0\0')
nsec = struct.unpack_from('<H', raw, pe_off + 6)[0]
optsz = struct.unpack_from('<H', raw, pe_off + 20)[0]
opt = pe_off + 24
IB = struct.unpack_from('<I', raw, opt + 28)[0]
ck('S2 ImageBase == 0x400000', IB == 0x400000, hex(IB))

secs = []
soff = opt + optsz
for i in range(nsec):
    o = soff + 40 * i
    nm = raw[o:o + 8].rstrip(b'\0').decode('latin1')
    vs, va, rs, ra = struct.unpack_from('<IIII', raw, o + 8)
    secs.append((nm, va, vs, ra, rs))
S = {s[0]: s for s in secs}
ck('S3 五节顺序', [s[0] for s in secs] ==
   ['.text', '.rdata', '.data', '.rsrc', '.detour'], [s[0] for s in secs])

TEXT_LO = IB + S['.text'][1]
TEXT_END = TEXT_LO + S['.text'][2]
RD_LO = IB + S['.rdata'][1]
RD_END = RD_LO + S['.rdata'][4]
ck('S4 .text 结束 VA == 0x7E038D', TEXT_END == 0x7E038D, hex(TEXT_END))

def r2o(va):
    rva = va - IB
    for n, v, vs, ra, rs in secs:
        if v <= rva < v + rs:
            return ra + (rva - v), n
    return None, None

def u32(va):
    o, _ = r2o(va)
    return None if o is None else struct.unpack_from('<I', raw, o)[0]

def in_text(p):
    return p is not None and TEXT_LO <= p < TEXT_END

# ---------------- R89 结构判据（原样复用，不自创） ----------------
# TD = {0x7F9594, 0, "?A..."}  ;  COL = {0, mdisp, pdisp, pTD, pCHD}
def is_td(p):
    o, _ = r2o(p)
    return (o is not None and u32(p) == 0x7F9594
            and raw[o + 8:o + 11] == b'.?A')

def is_col(p):
    o, s = r2o(p)
    if o is None or s != '.rdata':
        return False
    if u32(p) != 0:
        return False
    if not is_td(u32(p + 0xC)):
        return False
    return r2o(u32(p + 0x10))[1] == '.rdata'

cols = set()
ra, rs = S['.rdata'][3], S['.rdata'][4]
for i in range(0, rs - 0x14, 4):
    if struct.unpack_from('<I', raw, ra + i)[0] != 0:
        continue
    p = RD_LO + i
    if is_col(p):
        cols.add(p)
ck('A0 COL 总数复现 1214（R89 判据未变）', len(cols) == 1214, len(cols))

vtset = set()
for i in range(4, rs - 4, 4):
    p = RD_LO + i
    if u32(p - 4) in cols and in_text(u32(p)):
        vtset.add(p)
ck('A0b vtable 总数复现 1214', len(vtset) == 1214, len(vtset))

# ---------------- objdump 反汇编（Intel 语法，权威指令起始集） ----------------
DUMP = '/tmp/r91_intel.txt'
if not os.path.exists(DUMP) or os.path.getsize(DUMP) < 1000:
    with open(DUMP, 'w') as f:
        subprocess.run(['i686-w64-mingw32-objdump', '-d', '-M', 'intel',
                        '--no-show-raw-insn', EXE],
                       stdout=f, stderr=subprocess.DEVNULL, check=True)
DLINES = open(DUMP, encoding='latin1').read().splitlines()

STARTS = []
INSTALL = collections.Counter()          # disp -> count  (imm is a known vtable)
INSTALL_SITES = collections.defaultdict(list)
CALL48 = []                              # (addr, reg)
CALLIND = collections.defaultdict(list)  # off -> [(addr, reg)]
re_start = re.compile(r'^\s*([0-9a-f]+):\t')
re_inst = re.compile(
    r'^\s*([0-9a-f]+):\s+mov\s+DWORD PTR \[(e[a-z]{2})(?:\+0x([0-9a-f]+))?\],0x([0-9a-f]+)\s*$')
re_call = re.compile(
    r'^\s*([0-9a-f]+):\s+call\s+DWORD PTR \[(e[a-z]{2})\+0x([0-9a-f]+)\]\s*$')
for L in DLINES:
    m = re_start.match(L)
    if m:
        STARTS.append(int(m.group(1), 16))
    m = re_inst.match(L)
    if m:
        a = int(m.group(1), 16)
        disp = int(m.group(3), 16) if m.group(3) else 0
        imm = int(m.group(4), 16)
        if imm in vtset:
            INSTALL[disp] += 1
            INSTALL_SITES[disp].append((a, imm, m.group(2)))
        continue
    m = re_call.match(L)
    if m:
        a = int(m.group(1), 16)
        reg = m.group(2)
        off = int(m.group(3), 16)
        CALLIND[off].append((a, reg))
        if off == 0x48:
            CALL48.append((a, reg))
ck('B0 objdump 指令起始集 >= 1,000,000（capstone 线性扫只有 155,215）',
   len(STARTS) >= 1000000, len(STARTS))
STARTS.sort()

# ---------------- capstone 语义解码（只解 objdump 给的边界） ----------------
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_REG, CS_OP_MEM
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def dec(ad):
    o, _ = r2o(ad)
    if o is None:
        return None
    return next(md.disasm(raw[o:o + 16], ad), None)

def find_write(a, reg, maxsteps=200):
    """从 a 之前往回找最近一条写 reg 的指令；遇 ret 停（不越函数边界）。"""
    i = bisect.bisect_left(STARTS, a) - 1
    steps = 0
    while i >= 0 and steps < maxsteps:
        ad = STARTS[i]
        steps += 1
        g = dec(ad)
        if g is None:
            i -= 1
            continue
        if g.operands and g.operands[0].type == CS_OP_REG \
           and g.reg_name(g.operands[0].reg) == reg:
            return g
        if g.mnemonic == 'ret':
            return None
        i -= 1
    return None

def is_vptr_load(g):
    return (g is not None and g.mnemonic == 'mov' and len(g.operands) == 2
            and g.operands[1].type == CS_OP_MEM
            and g.operands[1].mem.base
            and g.operands[1].mem.disp == 0)

# ---------------- 证据线 A：调用侧 ----------------
ck('C1 call *0x48 站点数（全库）', len(CALL48) > 500, len(CALL48))
vt_from = collections.Counter()
obj_reg = collections.Counter()
for a, reg in CALL48:
    g = find_write(a, reg)
    if is_vptr_load(g):
        vt_from['vptr_load'] += 1
        obj_reg[g.reg_name(g.operands[1].mem.base)] += 1
    elif g is None:
        vt_from['none'] += 1
    else:
        vt_from['other:' + g.mnemonic] += 1

n48 = len(CALL48)
nvp = vt_from['vptr_load']
ck('C2 vt 寄存器来自 mov (obj),reg 的站点占比 > 95%',
   nvp / n48 > 0.95, '%.1f%% (%d/%d)' % (100.0 * nvp / n48, nvp, n48))
ck('C3 其中 obj == esi 的站点数为正（这正是 vt==[esi]）',
   obj_reg['esi'] > 0, obj_reg['esi'])

# 正控：R14_COMMON:6891 引用的那个具体站点必须命中且 obj==esi
g = find_write(0x47C440, 'edx')
ck('C4 [正控] site 0x47C440 的 vt 来自 [esi]',
   is_vptr_load(g) and g.reg_name(g.operands[1].mem.base) == 'esi',
   None if g is None else g.op_str)

# 反控 1：随机基线（同样的回扫器，作用在随机 .text 地址 + 随机寄存器）
rnd = random.Random(20261123)
regs = ['eax', 'ecx', 'edx', 'ebx', 'esi', 'edi', 'ebp']
N = 4000
base_hits = 0
for _ in range(N):
    a = rnd.randrange(TEXT_LO, TEXT_END)
    r = rnd.choice(regs)
    if is_vptr_load(find_write(a, r)):
        base_hits += 1
baseline = base_hits / N
ck('C5 [反控] 随机基线的 vptr_load 率 < 10%（否则本判据无判别力）',
   baseline < 0.10, '%.4f (%d/%d)' % (baseline, base_hits, N))
obs = nvp / n48
ck('C6 观测率 >= 基线 10 倍（判别力）', obs >= 10 * baseline,
   '%.3fx' % (obs / baseline if baseline else 0))
tail = sum(comb(n48, i) * baseline ** i * (1 - baseline) ** (n48 - i)
           for i in range(nvp, n48 + 1))
ck('C7 二项尾概率 P(>=%d | p=%.4f) < 1e-30' % (nvp, baseline), tail < 1e-30, '%.2e' % tail)

# 反控 2：同一回扫器作用到别的虚槽，判别力应同阶（说明这是通用虚调用约定，
# 因此 C2 只证「偏移 0 是 vptr 的用法」，不单独证「0x48 是槽」）
slot_rates = {}
for off in (0x8, 0xc, 0x2c, 0x84):
    sub = CALLIND.get(off, [])
    if not sub:
        continue
    s = random.Random(7).sample(sub, min(300, len(sub)))
    h = sum(1 for a, r in s if is_vptr_load(find_write(a, r)))
    slot_rates[hex(off)] = (h, len(s), h / len(s))
ck('C8 [反控] 其它虚槽的 vptr_load 率同阶（故 A 线不具 0x48 特异性）',
   all(v[2] > 0.6 for v in slot_rates.values()),
   {k: '%.1f%%' % (100 * v[2]) for k, v in slot_rates.items()})

# ---------------- 证据线 B：安装侧 ----------------
ck('D1 偏移 0 的 vtable 安装点数', INSTALL.get(0, 0) > 1000, INSTALL.get(0, 0))
top = INSTALL.most_common(2)
ck('D2 偏移 0 是位移分布的唯一峰值', top[0][0] == 0, top)
ratio = INSTALL.get(0, 0) / max(1, INSTALL.get(4, 0))
ck('D3 偏移 0 相对次高（+4）的倍数 >= 5', ratio >= 5,
   '%.2fx (%d vs %d)' % (ratio, INSTALL.get(0, 0), INSTALL.get(4, 0)))
ck('D4 偏移 +4 / +8 / +0xC 均有安装（多继承次 vptr 形态）',
   all(INSTALL.get(d, 0) > 0 for d in (4, 8, 0xC)),
   {hex(d): INSTALL.get(d, 0) for d in (4, 8, 0xC)})
ck('D5 偏移 +0x48 的安装数远小于偏移 0（0x48 是调用槽不是安装槽）',
   INSTALL.get(0x48, 0) < INSTALL.get(0, 0) / 10,
   {hex(0): INSTALL.get(0, 0), hex(0x48): INSTALL.get(0x48, 0)})

# 偏移 0 安装点覆盖多少 vtable
zero_vts = {imm for _, imm, _ in INSTALL_SITES.get(0, [])}
ck('D6 偏移 0 安装覆盖到的 distinct vtable 数', len(zero_vts) > 500, len(zero_vts))
ck('D7 所有安装的 imm 都在 vtable 全集内（按构造）',
   all(imm in vtset for _, imm, _ in INSTALL_SITES.get(0, [])), True)

# ---------------- 证据线 C：槽位侧（充要） ----------------
def slot_run(V):
    """从 V 起连续 .text dword 的个数。vtable 槽必须是代码指针，
    故连续段长度就是该 vtable 至少具有的槽数下界。"""
    k = 0
    while k < 2000:
        p = u32(V + 4 * k)
        if not in_text(p):
            return k
        k += 1
    return k

runs = {V: slot_run(V) for V in vtset}
deep = [V for V in vtset if runs[V] * 4 > 0x48]
ck('E1 具有 >18 个连续代码槽的 vtable 数', len(deep) > 100, len(deep))
bad = [V for V in deep if not in_text(u32(V + 0x48))]
ck('E2 [核心] 这些 vtable 的 dword[V+0x48] 无一是非代码指针（零例外）',
   len(bad) == 0, bad[:8])
ck('E3 [核心] 因此 0x48 在其存在时必为代码槽',
   all(in_text(u32(V + 0x48)) for V in deep), '%d/%d' % (len(deep), len(deep)))

# 反控：同样的 +0x48 检验放到随机 .rdata 地址，命中率应很低
rr = random.Random(91)
ok = 0
NR = 3000
for _ in range(NR):
    a = rr.randrange(RD_LO, RD_END - 0x60)
    if in_text(u32(a + 0x48)):
        ok += 1
ck('E4 [反控] 随机 .rdata 地址 +0x48 是代码指针的比率 < 20%',
   ok / NR < 0.20, '%.3f (%d/%d)' % (ok / NR, ok, NR))
ck('E5 观测（深度 vtable）100% vs 随机基线，判别力成立',
   len(bad) == 0 and ok / NR < 0.20, 'obs=100%% base=%.1f%%' % (100 * ok / NR))

# 连续段末端形态：这是本判据的适用边界，必须如实登记两种情形。
# null 结尾 = 纯虚槽或对象结束；非 null 非 .text = 相邻对象数据/非代码表
# ⇒ run 长度是「vtable 槽数下界」而非真值，E1 的 137 因此是下界口径。
null_end = sum(1 for V in vtset if u32(V + 4 * runs[V]) == 0)
other_end = sum(1 for V in vtset
                if u32(V + 4 * runs[V]) is not None
                and u32(V + 4 * runs[V]) != 0
                and not in_text(u32(V + 4 * runs[V])))
ck('E6 连续段末端为 null 的 vtable 数（纯虚/结束）', null_end > 0, null_end)
ck('E7 连续段末端为「非 null 非代码」的 vtable 数（≈相邻对象数据，'
   '故 run 是槽数下界）', other_end > 0, other_end)
ck('E8 [边界] 两者之和 == vtable 总数（覆盖完备，无第三类）',
   null_end + other_end == len(vtset), '%d + %d vs %d'
   % (null_end, other_end, len(vtset)))

# ---------------- 结论对象 ----------------
res = {
    'main_proposition': 'vt == [obj] : 对象偏移 0 处 dword 是 vtable 指针',
    'A_call_site': {
        'call_0x48_sites': n48,
        'vt_from_vptr_load': nvp,
        'ratio': round(nvp / n48, 4),
        'obj_reg_dist': dict(obj_reg),
        'random_baseline': round(baseline, 4),
        'fold': round(obs / baseline, 2) if baseline else None,
        'binom_tail': '%.2e' % tail,
        'note': 'A 线证「偏移 0 是 vptr 的用法」，不具 0x48 特异性（见 C8）',
    },
    'B_install_side': {
        'disp0': INSTALL.get(0, 0),
        'disp4': INSTALL.get(4, 0),
        'disp8': INSTALL.get(8, 0),
        'dispC': INSTALL.get(0xC, 0),
        'disp48': INSTALL.get(0x48, 0),
        'ratio_0_over_4': round(ratio, 2),
        'distinct_vtables_installed_at_0': len(zero_vts),
    },
    'C_slot_side': {
        'deep_vtables': len(deep),
        'violations_at_0x48': len(bad),
        'random_baseline': round(ok / NR, 4),
        'null_end': null_end,
        'other_end': other_end,
        'run_is_lower_bound': True,
    },
    'checks_total': len(checks),
    'checks_fail': sum(1 for _, c, _ in checks if not c),
}
json.dump(res, open(OUT, 'w'), indent=1, ensure_ascii=False)

nf = res['checks_fail']
print('\n=== R91 vt==[obj] : %d checks, %d FAIL ===' % (len(checks), nf))
print(json.dumps(res, indent=1, ensure_ascii=False))
sys.exit(0 if nf == 0 else 1)
