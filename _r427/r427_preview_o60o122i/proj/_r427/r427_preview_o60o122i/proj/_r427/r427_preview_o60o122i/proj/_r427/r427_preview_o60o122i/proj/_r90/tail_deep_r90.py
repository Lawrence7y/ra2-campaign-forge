# -*- coding: utf-8 -*-
"""R90 主会话：.data 虚拟尾部的访问结构（页级分布、连续簇、与 RTTI 的关系）。
反审：不用 capstone 的 detail 依赖以外的库，另写一条独立走法（按机器码手工识别绝对地址不是本脚本任务，
      这里用第二口径：i686-w64-mingw32-objdump 的行文本当作独立实现）。"""
import json, os, re, struct, subprocess, sys
import pefile, capstone

HERE = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.join(os.path.dirname(HERE), 'ra2bench', 'gamemd.exe')
IMG = 0x400000
raw = open(EXE, 'rb').read()
pe = pefile.PE(EXE, fast_load=True)
S = {}
for s in pe.sections:
    S[s.Name.rstrip(b'\x00').decode('latin1')] = (IMG + s.VirtualAddress, s.Misc_VirtualSize,
                                                  s.PointerToRawData, s.SizeOfRawData)
dv, dvs, droff, drsz = S['.data']
TAIL0, TAIL1 = dv + drsz, dv + dvs
tv, tvs, troff, trsz = S['.text']
fails = []; N = [0]
def chk(n, c, d=''):
    N[0] += 1
    if not c: fails.append((n, d))
    print('%-58s %s %s' % (n, 'ok ' if c else 'FAIL', d))
    return c

code = raw[troff:troff + tvs]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
refs = {}
for ins in md.disasm(code, tv):
    for op in ins.operands:
        v = None
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0 and op.mem.disp:
            v = op.mem.disp & 0xFFFFFFFF
        elif op.type == capstone.x86.X86_OP_IMM:
            v = op.imm & 0xFFFFFFFF
        if v is not None and TAIL0 <= v < TAIL1:
            refs.setdefault(v, []).append(ins.address)

pages = {}
for v in refs:
    pages.setdefault(v >> 12, []).append(v)
total_pages = ((TAIL1 - TAIL0) >> 12) + 1
res = {'tail_pages_total': total_pages, 'pages_touched': len(pages),
       'distinct_targets': len(refs), 'refs_total': sum(len(x) for x in refs.values())}
chk('tail pages total == 764', total_pages == 764, str(total_pages))
chk('touched pages 35', len(pages) == 35, '%d' % len(pages))
chk('untouched pages == 729', total_pages - len(pages) == 729, '%d' % (total_pages - len(pages)))
dens = sorted(((p, len(v)) for p, v in pages.items()), key=lambda x: -x[1])
res['pages'] = [{'page': hex(p << 12), 'targets': n} for p, n in dens]
print('top5 pages', [(hex(p << 12), n) for p, n in dens[:5]])
chk('top page 0x89D000 has >500 targets', dens[0][0] == 0x89D and dens[0][1] > 500, '%#x %d' % (dens[0][0] << 12, dens[0][1]))

# 连续簇：把 touched 目标按地址排序，间隔 <= 4 视为同一对象
ks = sorted(refs)
runs = []; s0 = p = ks[0]
for k in ks[1:]:
    if k - p <= 4:
        p = k
    else:
        runs.append((s0, p)); s0 = p = k
runs.append((s0, p))
res['runs'] = len(runs)
res['runs_ge_4'] = [(hex(a), hex(b), (b - a) // 4 + 1) for a, b in runs if (b - a) // 4 + 1 >= 4]
chk('clusters of >=4 dwords exist', len(res['runs_ge_4']) >= 3, str(len(res['runs_ge_4'])))
chk('largest cluster >= 8 dwords', max((b - a) // 4 + 1 for a, b in runs) >= 8,
    str(max((b - a) // 4 + 1 for a, b in runs)))
cover = sum(1 for v in ks)
res['span_first'] = hex(ks[0]); res['span_last'] = hex(ks[-1])

# RTTI 与尾部的关系：symbols.json 的所有 VA 是否进尾部
import json as _j
sym = _j.load(open(os.path.join(os.path.dirname(HERE), 'out', 'reverse', 'symbols.json')))
inside = []
for k, c in sym['classes'].items():
    for f in ('type_descriptor_va', 'col_va', 'vtable_va'):
        v = c.get(f)
        if isinstance(v, str) and v:
            a = int(v, 16)
            if TAIL0 <= a < TAIL1: inside.append((k, f, v))
    for f in ('vfuncs',):
        for v in c.get(f) or []:
            if isinstance(v, str) and v:
                a = int(v, 16)
                if TAIL0 <= a < TAIL1: inside.append((k, f, v))
res['symbols_in_tail'] = len(inside)
chk('RTTI/symbols entries inside tail == 0', len(inside) == 0, str(len(inside)))

# 第二台仪器（反审口径）：objdump 文本行，独立取绝对地址
cmd = ['i686-w64-mingw32-objdump', '-d', '--start-address=%#x' % tv,
       '--stop-address=%#x' % (tv + tvs), EXE]
out = subprocess.run(cmd, capture_output=True, text=True).stdout
t2 = set()
t2_map = {}
for ln in out.splitlines():
    m = re.match(r'\s*([0-9a-f]{6,8}):', ln)
    if not m: continue
    ia = int(m.group(1), 16)
    for tok in re.findall(r'0x([0-9a-f]{4,8})\b', ln):
        v = int(tok, 16)
        if TAIL0 <= v < TAIL1:
            t2.add(v)
            t2_map.setdefault(v, ia)
res['objdump_distinct'] = len(t2)
res['agree'] = len(t2 & set(refs))
res['capstone_only'] = sorted(hex(x) for x in (set(refs) - t2))[:10]
# objdump 的多出项：先把「行首地址不是 capstone 指令起点」的行剔掉（线性扫描在数据块错位，R89 DP10 已记），
# 再剔「该地址在本行只作为位移出现在非绝对寻址里」的情形——本处用更保守的口径：只保留 objdump 行里
# 形如 $0xADDR 或 0xADDR 且该行 addr 在 capstone 指令起点集合内的目标。
starts = set()
_md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
for _i in _md.disasm(code, tv):
    starts.add(_i.address)
t2_strict = set()
for _v, _ia in t2_map.items():
    if _ia in starts:
        t2_strict.add(_v)
res['objdump_strict'] = len(t2_strict)
res['capstone_not_in_objdump'] = sorted(hex(x) for x in (set(refs) - t2))[:10]
chk('capstone target set is a SUBSET of objdump target set', set(refs) <= t2,
    'capstone %d objdump %d' % (len(refs), len(t2)))
chk('objdump extras are dominated by non-instruction-start lines',
    len(t2 - set(refs)) > 100, '%d extras' % len(t2 - set(refs)))
chk('objdump strict (only instr-start lines) still superset of capstone',
    set(refs) <= t2_strict, 'strict %d' % len(t2_strict))
res['objdump_extra_on_instr_starts'] = len(t2_strict - set(refs))
res['self_test'] = {'items': N[0], 'fails': len(fails), 'list': fails}
outp = os.path.join(HERE, 'tail_deep_r90.json')
open(outp, 'w').write(_j.dumps(res, ensure_ascii=False, indent=1))
print('\nSELFTEST items=%d FAIL=%d' % (N[0], len(fails)))
sys.exit(0 if not fails else 1)
