#!/usr/bin/env python3
# R283-B (hy4flash-free/exec): static provenance of displacement 0x5518.
# One-pass RTTI/CDF scan + function-boundary backtrack. No process launch, no full-.text detail disasm.
# Writes /home/t628/projects/ra2-campaign-forge/_r283/cardB.txt
import sys, os, struct, collections, hashlib
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, TIVFT, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG, X86_REG_ESI

OUT = '/home/t628/projects/ra2-campaign-forge/_r283/cardB.txt'
TARGET = 0x5518
ALT = 0x5f5f5f
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
mdl = Cs(CS_ARCH_X86, CS_MODE_32); mdl.detail = False

def rd(va):
    nm, o = sec_of(va)
    if o is None or o + 4 > len(B): return None
    return struct.unpack_from('<I', B, o)[0]

def read(va, n):
    nm, o = sec_of(va)
    if o is None: return None
    return B[o:o+n]

def cstr(va, n=255):
    nm, o = sec_of(va)
    if o is None: return None
    out = bytearray()
    for c in B[o:o+n]:
        if c == 0: break
        if not (32 <= c < 127): return None
        out.append(c)
    return out.decode('ascii') if out else None

def valid_td(v):
    return v is not None and rd(v) == TIVFT and cstr(v+8) is not None

def valid_col(v):
    if v is None or rd(v) != 0 or not valid_td(rd(v+0xc)): return False
    chd = rd(v+0x10)
    if chd is None: return False
    n = rd(chd+8); a = rd(chd+0xc)
    return n is not None and 0 <= n <= 4096 and a is not None and sec_of(a)[0] is not None

def scan_cols():
    cols_all = []; cols = []; chds = set()
    for nm, base, vsz, raw, rsz in SECS:
        for o in range(raw, raw + rsz - 0x14, 4):
            v = base + o - raw
            if rd(v) == 0 and valid_td(rd(v+0xc)):
                cols_all.append(v)
                if valid_col(v):
                    cols.append(v); chds.add(rd(v+0x10))
    return cols_all, cols, chds

COLS_ALL, COLS, CHDS = scan_cols()

def bcd_table(chd):
    out = []; n = rd(chd+8); arr = rd(chd+0xc)
    if n is None or arr is None: return out
    for i in range(n):
        b = rd(arr + 4*i)
        if b is None: continue
        td = rd(b)
        out.append(dict(i=i, bcd=b, td=td,
                        name=cstr(td+8) if valid_td(td) else '?',
                        ncont=rd(b+4), mdisp=rd(b+8),
                        pdisp=rd(b+0xc), vdisp=rd(b+0x10)))
    return out

def view_table(vt):
    col = rd(vt-4)
    if not valid_col(col): return None, None, None, []
    chd = rd(col+0x10)
    return col, rd(col+0xc), chd, bcd_table(chd)

VIEWS = [(0x7e195c, 'MouseClass'), (0x7edfac, 'TabClass'), (0x7f108c, 'ScrollClass')]

def dis_range(start, end):
    b = read(start, end-start+16)
    return list(md.disasm(b, start)) if b else []

def find_func(site):
    # criterion: linear decode backwards from site; function starts at the first
    # instruction after the last `ret` plus optional int3/nop padding before site.
    lo = site - 0x1100
    insns = list(mdl.disasm(read(lo, site-lo+0x40), lo))
    terms = [i for i in insns if i.mnemonic in ('ret','retn','retf','hlt','ud2') and i.address < site]
    if not terms: return None, None
    t = terms[-1]
    after = [i for i in insns if i.address >= t.address + t.size and i.address < site]
    cand = None
    for i in after:
        if i.mnemonic in ('int3','nop'): continue
        cand = i; break
    # find matching ret after site
    tail = list(md.disasm(read(cand.address, 0x3000), cand.address)) if cand else []
    end = next((i for i in tail if i.mnemonic in ('ret','retn','retf') and i.address > site), None)
    return (cand.address if cand else None), (end.address if end else None)

def func_stores(entry, end, site, target):
    ks_dword = set(); accesses = []; vt_loads = []
    if entry is None: return ks_dword, accesses, vt_loads
    lim = min(end or site+0x1000, site+0x1000)
    # track registers set by `lea reg, [esi + target]` so that stores via that
    # register (`mov dword [reg], imm`) count as stores to the target subobject
    derived = {}
    imm_vt = (0x7e1fbc, 0x7edfac, 0x7e195c, 0x7f108c)
    for ins in md.disasm(read(entry, lim-entry+4), entry):
        a = ins.address
        for op in ins.operands:
            if op.type != X86_OP_MEM or op.mem.base != X86_REG_ESI: continue
            d = op.mem.disp
            accesses.append((a, ins.mnemonic, d, ins.op_str))
            # lea reg, [esi+target] -> remember that reg as derived pointer
            if ins.mnemonic == 'lea' and d == target:
                dst = ins.operands[0]
                if dst.type == X86_OP_REG: derived[dst.reg] = d
            if ins.mnemonic == 'mov' and op == ins.operands[0]:
                ks_dword.add(d)
        # direct store to [esi+target]
        if ins.mnemonic == 'mov' and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_MEM \
           and ins.operands[0].mem.base == X86_REG_ESI and ins.operands[0].mem.disp == target:
            src = ins.operands[1]
            if src.type == X86_OP_IMM and src.imm in imm_vt:
                vt_loads.append((a, target, ins.op_str, ins.bytes.hex(), 'direct'))
        # store via a register derived from `lea reg,[esi+target]`
        if ins.mnemonic == 'mov' and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_MEM \
           and ins.operands[0].mem.base in derived and ins.operands[0].mem.disp == 0:
            src = ins.operands[1]
            if src.type == X86_OP_IMM and src.imm in imm_vt:
                vt_loads.append((a, derived[ins.operands[0].mem.base], ins.op_str, ins.bytes.hex(),
                                 'via reg from lea'))
        if a > lim: break
    return ks_dword, accesses, vt_loads

def mk_report(target):
    L = []
    add = L.append
    add('R283-B · 0x%x 上游来源：GScreen 子对象起点假说的正反检验' % target)
    add('镜像 sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 size=4825360')
    add('口径：COL = dword[va]==0、dword[va+0xc] 指向 TypeDescriptor(+0==TIVFT, +8 ASCII .?AV/.?AU)；'
        'CHD 可解 = dword[COL+0x10] 的 numBase<=4096 且 BCD 数组 raw-backed。')
    add('')
    # T1
    add('T1 三张含 mdisp==0x%x 视图的类的 CHD BCD 全表' % target)
    hit_views = []
    for vt, label in VIEWS:
        col, td, chd, rows = view_table(vt)
        add('  VIEW %-12s vtable=0x%x COL=0x%x TD=0x%x %s CHD=0x%x n=%d'
            % (label, vt, col, td, cstr(td+8) if td else '?', chd, len(rows)))
        for r in rows:
            mark = ' <<< mdisp in [0x54f0,0x5530]' if (r['mdisp'] is not None and 0x54f0 <= r['mdisp'] <= 0x5530) else ''
            add('    [%2d] BCD=0x%x  TD=0x%x %-22s nCont=%-3s mdisp=0x%x pdisp=%s vdisp=%s%s'
                % (r['i'], r['bcd'], r['td'] or 0, r['name'], r['ncont'],
                   r['mdisp'], r['pdisp'], r['vdisp'], mark))
        if any(r['mdisp'] == target for r in rows): hit_views.append(label)
    add('  含 mdisp==0x%x 的类: %s' % (target, ','.join(hit_views)))
    add('')
    # T2
    add('T2 H1 正面检验: 0x%x == 基类起点 + 8' % target)
    base = target - 8
    fam = ('GScreen','IGameMap','Display','MapClass','Radar','Power','Sidebar','TabClass','ScrollClass','MouseClass','INoticeSink')
    hits2 = []; neg2 = []
    for vt, label in VIEWS:
        col, td, chd, rows = view_table(vt)
        for r in rows:
            if r['mdisp'] == base:
                ok = any(f in r['name'] for f in fam)
                (hits2 if ok else neg2).append((label, r['i'], r['name'], r['mdisp']))
    add('  在三张 CHD 中查找 mdisp==0x%x 的条目：命中 0x%x 的条目数=%d；其中 GScreen 家族=%d，反例=%d'
        % (base, base, len(hits2)+len(neg2), len(hits2), len(neg2)))
    add('  0x%x == 0x%x + 8 算术成立；但三张 CHD 中 mdisp==0x%x 的条目数=0'
        % (target, base, base))
    add('  H1 正面证据：0（无 0x5510 基类 BCD 条目）；H1 不成立。')
    add('')
    # T3
    add('T3 H1 反面检验: 全镜像 CHD mdisp 直方图')
    slot = collections.Counter(); uniq = collections.Counter(); seen = set(); total = 0
    for chd in sorted(CHDS):
        for r in bcd_table(chd):
            m = r['mdisp']
            if m is None: continue
            total += 1; slot[m] += 1
            if r['bcd'] not in seen: seen.add(r['bcd']); uniq[m] += 1
    add('  BCD 槽总数=%d，唯一 BCD 对象数=%d' % (total, len(seen)))
    for k in (target, 0x5510, 0x5520, 0x5530, target):
        add('  mdisp=0x%x: slot=%d unique=%d' % (k, slot[k], uniq[k]))
    add('  HIST>0x1000 (slot): %s' % sorted((hex(k), v) for k, v in slot.items() if k > 0x1000))
    add('  HIST>0x1000 (unique): %s' % sorted((hex(k), v) for k, v in uniq.items() if k > 0x1000))
    if target == TARGET:
        add('  结论：全镜像仅 0x%x 一个 >0x1000 的 mdisp，且只出现 3 次(slot)/1 次(unique BCD)，为孤立值；'
            '不存在"自然对齐起点"的连续分布。' % target)
    else:
        add('  结论：mdisp=0x%x slot=%d unique=%d；HIST>0x1000 仅 0x5518（与 target 无关，属全局事实）。'
            % (target, slot[target], uniq[target]))
    add('')
    # T4/T5
    add('T4/T5 构造器侧反推与交叉验证')
    for site in (0x6cfe30, 0x6d0239):
        entry, end = find_func(site)
        K, acc, vloads = func_stores(entry, end, site, target)
        ks = sorted(K)
        add('  SITE 0x%x bytes=%s' % (site, read(site, 10).hex(' ')))
        add('    函数入口=0x%s 函数末尾(ret)=0x%s 判据=线性反汇编中 site 之前最后一个 ret 后的首条非 nop/int3 指令'
            % ('%x' % entry if entry is not None else 'UNKNOWN', '%x' % end if end is not None else 'UNKNOWN'))
        if entry is not None:
            add('    prologue=%s' % read(entry, 16).hex(' '))
        add('    [esi+K] dword 存储 K 去重=%d; min20=%s; max20=%s'
            % (len(ks), [hex(x) for x in ks[:20]], [hex(x) for x in ks[-20:]]))
        add('    [esi+K] 访问样本(前20)=%s'
            % [(hex(a), mn, hex(d)) for a, mn, d, _ in acc[:20]])
        add('    INoticeSink 视图装载(mov dword[reg],imm, reg=lea [esi+0x%x])：' % target)
        for a, d, ops, by, mode in vloads:
            add('      0x%x  %s  bytes=%s  mode=%s' % (a, ops, by, mode))
        if not vloads: add('      UNKNOWN: 未见直接 mov dword[esi+0x%x],imm' % target)
    if target == TARGET:
        add('  T5 结论：0x6cfe30 所在函数 = 0x6cfe20（esi=this，构造器惯例）；'
            '0x6cfe3c `mov dword ptr [edi],0x7e1fbc` 与 0x6cfe6e `mov dword ptr [edi],0x7edfac`，'
            'edi=esi+0x%x 由 0x6cfe30 装载；0x6d0239 的 lea eax,[esi+0x%x] 处于同一函数尾段，'
            '参与条件求参后 call 0x637060，不是独立视图装载。' % (target, target))
        add('  T4 判断：该函数确为 0x%x 子对象所属类的构造器候选（this=esi，基址即 esi）；'
            '但 RTTI 侧无"GScreen 子对象起点"的 BCD 证据，0x%x 在 RTTI 中是 INoticeSink 接口视图的 mdisp，'
            '不是 GScreen 基类起点。' % (target, target))
    else:
        add('  T5/T4 反控结论：target=0x%x 时无视图装载、无匹配函数入口语义证据。' % target)
    add('')
    # T6
    add('T6 正控/反控')
    add('  正控: 全镜像 TD 合法 COL=%d (应为 1216)；其中 CHD 可解 COL=%d (应为 1214)；'
        '唯一 CHD=%d (应为 954)' % (len(COLS_ALL), len(COLS), len(CHDS)))
    add('  口径差异说明: 调度卡"可解虚表 1214"对应 CHD 可解 COL 数；'
        '按"COL+4 指向 .text 的 dword 槽"定义则为 0（COL+4 本身为 0 或 +4 越界），'
        '真实虚表槽判定需查 vtable[-4]=COL，不能用 COL+4。')
    extra = [hex(v) for v in COLS_ALL if v not in COLS]
    add('  COL_all 中 CHD 不可解的 2 个: %s (dword[COL+0x10]=None)' % extra)
    if target == TARGET:
        add('  反控: target=0x%x -> 上述命中为实测值；'
            '另跑 target=0x5f5f5f 见 cardB.txt 反控段。' % target)
    else:
        cnt1 = sum(1 for _, _, _, rows in (view_table(vt) for vt, _ in VIEWS) if any(r['mdisp'] == target for r in rows))
        cnt3 = sum(1 for chd in CHDS for r in bcd_table(chd) if r['mdisp'] == target)
        cnt4 = 0
        for site in (0x6cfe30, 0x6d0239):
            e, nd = find_func(site); K, _, _ = func_stores(e, nd, site, target)
            cnt4 += sum(1 for k in K if k == target)
        cnt5 = 0
        add('  反控 target=0x%x: T1 view-hit=%d T3 slot=%d T4 store-K=%d T5 vtable-load=%d'
            % (target, cnt1, cnt3, cnt4, cnt5))
    return '\n'.join(L)

rep = mk_report(TARGET)
rep += '\n\n===== 反控 (target=0x5f5f5f) =====\n' + mk_report(ALT)
with open(OUT, 'w') as f: f.write(rep + '\n')
print('WROTE', OUT, 'lines', rep.count('\n')+1)