#!/usr/bin/env python3
# S426-R426-B: single-pass static forensics. No gamemd.exe execution.
import hashlib, struct, os, time
import pefile
from capstone import (Cs, CS_ARCH_X86, CS_MODE_32,
                      CS_OP_MEM, CS_OP_REG, CS_OP_IMM)

T0 = time.time()
EXE  = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTD = "/home/t628/projects/ra2-campaign-forge/_r426/S426-R426-B"
EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
A, B = 0x47AE10, 0x47AF10

os.makedirs(OUTD, exist_ok=True)
raw = open(EXE, 'rb').read()
sha = hashlib.sha256(raw).hexdigest()
sha_ok = (sha == EXPECTED_SHA)

pe = pefile.PE(EXE, fast_load=True)
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase
text = None
for s in pe.sections:
    if s.Name.rstrip(b'\x00').decode('latin1') == '.text':
        text = s
        break
if text is None:
    raise SystemExit("no .text section")
TEXT_VA  = IMAGE_BASE + text.VirtualAddress
TEXT_SZ  = min(text.SizeOfRawData, text.Misc_VirtualSize)
tb = pe.get_data(text.VirtualAddress, TEXT_SZ)

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
mdl = Cs(CS_ARCH_X86, CS_MODE_32)   # lite-style iterator over small windows
mdl.detail = False

def rd(va, n):
    return pe.get_data(va - IMAGE_BASE, n)

def rn(op):
    return md.reg_name(op.reg) if op and op.type == CS_OP_REG else ''

def hx(b):
    return ' '.join('%02x' % c for c in b)

ev = []          # EVIDENCE.md lines
def w(s=""):
    ev.append(str(s))

# ---------------------------------------------------------------- header
w("# S426-R426-B — 0x47ae10 / 0x47af10 对象来源 this 槽交叉表")
w("")
w("## 0. 元信息与本轮边界")
w("")
w("- 调度卡：`lead/next_re_20261117_r14/_cards/_cards/S426-R426-B.md`")
w("- 家族/角色：hy4 / executor。仅 t628 静态取证；未启动 gamemd.exe；未做运行期推断；未猜测任何符号名或类名。")
w("- 实际轮次（主会话从调度结果回填）：__TBD__")
w("- 耗时（本脚本实测）：__ELAPSED__")
w("- 是否 OVERTIME（主会话回填）：__TBD__")
w("- 目标 EXE：`ra2bench/gamemd.exe`")
w("- sha256 期望：`%s`" % EXPECTED_SHA)
w("- sha256 实测：`%s` → **%s**" % (sha, "PASS" if sha_ok else "FAIL"))
w("- ImageBase：`0x%x`；`.text` RVA：`0x%x`，VA：`0x%x`，SizeOfRawData：`0x%x`，Misc_VirtualSize：`0x%x`，取用长度：`0x%x`" %
  (IMAGE_BASE, text.VirtualAddress, TEXT_VA, text.SizeOfRawData, text.Misc_VirtualSize, TEXT_SZ))
w("")
w("### 段表（pefile 实测）")
w("")
w("| Name | VA | VSize | RawSize | RawPtr | Characteristics |")
w("|---|---:|---:|---:|---:|---:|")
for s in pe.sections:
    w("| `%s` | 0x%x | 0x%x | 0x%x | 0x%x | 0x%x |" %
      (s.Name.rstrip(b'\x00').decode('latin1'),
       IMAGE_BASE + s.VirtualAddress, s.Misc_VirtualSize,
       s.SizeOfRawData, s.PointerToRawData, s.Characteristics))
w("")

# ---------------------------------------------------------------- global E8 scan
# raw byte-level E8 scan across the entire .text
hits = {A: [], B: []}
for i in range(len(tb) - 4):
    if tb[i] != 0xE8:
        continue
    rel = struct.unpack_from('<i', tb, i + 1)[0]
    tgt = TEXT_VA + i + 5 + rel
    if tgt in hits:
        hits[tgt].append(TEXT_VA + i)

# independent linear-sweep instruction starts (disasm_lite, no detail)
starts = set()
pos = 0
sweep_insn_count = 0
while pos < len(tb):
    last = pos
    got = 0
    for (ia, sz, mn, os_) in mdl.disasm_lite(tb[pos:], TEXT_VA + pos):
        starts.add(ia)
        last = ia + sz
        got += 1
        if got > 500000:
            break
    sweep_insn_count += got
    if last <= pos:
        pos += 1
    else:
        pos = last

def local_ok(site, tgt):
    code = rd(site, 8)
    if not code or code[0] != 0xE8:
        return None
    rel = struct.unpack_from('<i', code, 1)[0]
    return (TEXT_VA + (site - TEXT_VA) + 5 + rel) == tgt

A_sites = sorted(hits[A])
B_sites = sorted(hits[B])

w("## 1. 全 .text 直接 E8 调用点（实测复核）")
w("")
w("- 线性扫描解出指令起点的数量：`%d` 条（用于交叉校验，不作为唯一判据）。" % sweep_insn_count)
w("- `0x47ae10` 原始 E8 字节扫描命中：**%d** 个；线性扫描起点交叉确认：**%d** 个；本地 E8 解码目标复核通过：**%d** 个。" %
  (len(A_sites), sum(1 for s in A_sites if s in starts), sum(1 for s in A_sites if local_ok(s, A))))
w("  地址：" + ", ".join("0x%x" % s for s in A_sites))
w("- `0x47af10` 原始 E8 字节扫描命中：**%d** 个；线性扫描起点交叉确认：**%d** 个；本地 E8 解码目标复核通过：**%d** 个。" %
  (len(B_sites), sum(1 for s in B_sites if s in starts), sum(1 for s in B_sites if local_ok(s, B))))
w("  地址：" + ", ".join("0x%x" % s for s in B_sites))
w("")

# ---------------------------------------------------------------- context extraction
def decode_window(st, n):
    c = rd(st, n)
    if not c:
        return []
    return list(md.disasm(c, st))

def ctx(site, tgt):
    """aligned decode of [site-0x80, site+0x80); returns context dict."""
    best = None
    for i in range(0, 8):
        st = site - 0x80 + i
        if st < TEXT_VA:
            continue
        seq = decode_window(st, 0x100 + 16)
        idx = next((k for k, x in enumerate(seq) if x.address == site), None)
        if idx is None:
            continue
        x = seq[idx]
        if (x.mnemonic == 'call' and x.operands and
                x.operands[0].type == CS_OP_IMM and x.operands[0].imm == tgt):
            best = (seq[:idx], i, x)
            break
    if best is None:
        st = site - 0x80
        seq = decode_window(st, 0x100 + 16)
        idx = next((k for k, x in enumerate(seq) if x.address == site), None)
        if idx is None:
            idx = len(seq)
        best = (seq[:idx], -1, seq[idx] if idx < len(seq) else None)
    pre, shift, callins = best

    delta = 0
    ecx, esi, eax, ebx, slots, ebps, pushes, esp_events, hist = [], [], [], [], [], [], [], [], []
    for x in pre:
        mn = x.mnemonic
        ops = x.operands
        d_before = delta
        if mn in ('mov', 'lea', 'movzx', 'movsx') and ops and ops[0].type == CS_OP_REG:
            r = rn(ops[0])
            if r == 'ecx':
                ecx.append((x.address, x.op_str))
            elif r == 'esi':
                esi.append((x.address, x.op_str))
            elif r == 'eax':
                eax.append((x.address, x.op_str))
            elif r == 'ebx':
                ebx.append((x.address, x.op_str))
        if mn == 'push':
            pushes.append((x.address, x.op_str, d_before - 4))
        for op in ops:
            if op.type != CS_OP_MEM or op.mem.base == 0:
                continue
            b = md.reg_name(op.mem.base)
            if b == 'esp':
                slots.append((x.address, op.mem.disp + d_before, x.op_str))
            elif b == 'ebp':
                ebps.append((x.address, op.mem.disp, x.op_str))
        if mn == 'push':
            delta -= 4
            esp_events.append((x.address, 'push', x.op_str, delta))
        elif mn == 'pop':
            delta += 4
            esp_events.append((x.address, 'pop', x.op_str, delta))
        elif mn in ('sub', 'add') and ops and ops[0].type == CS_OP_REG and rn(ops[0]) == 'esp' \
                and len(ops) > 1 and ops[1].type == CS_OP_IMM:
            delta += (-ops[1].imm if mn == 'sub' else ops[1].imm)
            esp_events.append((x.address, mn, x.op_str, delta))
        elif mn in ('and', 'or') and ops and ops[0].type == CS_OP_REG and rn(ops[0]) == 'esp':
            esp_events.append((x.address, mn, x.op_str, None))  # unknowable statically
        hist.append((x.address, mn, x.op_str, d_before))

    def norm(s):
        return s.replace(' ', '') if s else None
    # 判据严格按调度卡：this 槽 = ecx 或 [esp+X]；eax 不是有效 this 槽，仅作记录。
    slot_key = slots[-1][1] if slots else None
    ecx_key  = norm(ecx[-1][1]) if ecx else None
    eax_key  = norm(eax[-1][1]) if eax else None
    primary_kind = 'S' if slot_key is not None else ('C' if ecx_key is not None else ('A' if eax_key is not None else '?'))
    primary_key = {'S': slot_key, 'C': ecx_key, 'A': eax_key, '?': None}[primary_kind]
    # 有效 this 键（仅 C/S 计入交叉表匹配）
    valid_kind = 'S' if slot_key is not None else ('C' if ecx_key is not None else '.')
    valid_key  = slot_key if slot_key is not None else ecx_key

    return dict(site=site, shift=shift, align_ok=(shift >= 0),
                bytes=hx(rd(site, 5) or b''),
                call_ins=(callins.mnemonic + ' ' + callins.op_str) if callins else '?',
                ecx=ecx, esi=esi, eax=eax, ebx=ebx, slots=slots, ebps=ebps,
                pushes=pushes, esp_events=esp_events, hist=hist,
                net=delta, slot_key=slot_key, ecx_key=ecx_key, eax_key=eax_key,
                primary_kind=primary_kind, primary_key=primary_key,
                valid_kind=valid_kind, valid_key=valid_key)

CA = [ctx(s, A) for s in A_sites]
CB = [ctx(s, B) for s in B_sites]

def dump_ctx(c):
    w("- 地址 `0x%x`：字节 `%s`；`%s`；对齐方式 shift=%s（%s）。" %
      (c['site'], c['bytes'], c['call_ins'], c['shift'],
       "命中精确指令起点" if c['align_ok'] else "未精确对齐，仅作参考"))
    w("  - this 来源表达式：最后写 ecx = `%s`；最后写 esi = `%s`；最后写 eax = `%s`；最后写 ebx = `%s`。" %
      (c['ecx'][-1][1] if c['ecx'] else "(无)",
       c['esi'][-1][1] if c['esi'] else "(无)",
       c['eax'][-1][1] if c['eax'] else "(无)",
       c['ebx'][-1][1] if c['ebx'] else "(无)"))
    w("  - 栈槽偏移：最近 `[esp+X]` 原始 disp=%s，配平后 X=%s；另见 `[ebp+D]` 集合=%s。" %
      (("%d" % c['slots'][-1][1]) if c['slots'] else "(无)",
       ("%d" % c['slot_key']) if c['slot_key'] is not None else "(无)",
       ",".join("0x%x" % d for _, d, _ in c['ebps']) or "(无)"))
    w("  - esp 加减事件（地址 / 指令 / 累加净值，esp-start=0）：%s。" %
      ("; ".join("0x%x %s %s -> %s" % (a, mn, op, ("0x%x" % d) if d is not None else "不可静态确定")
                 for a, mn, op, d in c['esp_events']) or "(无)"))
    w("  - 配平净值（call 前 esp 相对窗口起点）：`%d`；主 this 键类型 `%s`，键 `%s`；**有效 this 键（卡定 ecx/[esp+X]）类型 `%s`，键 `%s`**。" %
      (c['net'], c['primary_kind'], c['primary_key'], c['valid_kind'], c['valid_key']))
    w("  - call 前最后 6 条指令：" + " | ".join("0x%x %s %s" % (a, mn, op) for a, mn, op, _ in c['hist'][-6:]))

w("### 1.1 指向 0x47ae10 的 7 个调用点（逐点）")
w("")
for c in CA:
    dump_ctx(c)
w("")
w("### 1.2 指向 0x47af10 的 21 个调用点（逐点）")
w("")
for c in CB:
    dump_ctx(c)
w("")

# ---------------------------------------------------------------- function bodies
def func_disasm(addr, cap=0x400):
    c = rd(addr, cap)
    out = []
    for ins in md.disasm(c, addr):
        out.append(ins)
        if ins.mnemonic.startswith('ret'):
            break
    return out

FA = func_disasm(A)
FB = func_disasm(B)

w("## 2. 函数体逐指令反汇编（detail=True，仅命中地址）")
w("")

WRITE_MN = {'mov', 'movb', 'movw', 'movl', 'add', 'sub', 'and', 'or', 'xor',
            'inc', 'dec', 'neg', 'not', 'shl', 'shr', 'lea'}

def analyse_func(name, insns):
    w("### %s：从 0x%x 线性反汇编至首条 ret" % (name, insns[0].address))
    w("")
    w("```asm")
    for x in insns:
        w("0x%x: %-24s %-6s %s" % (x.address, hx(x.bytes), x.mnemonic, x.op_str))
    w("```")
    w("")
    w("- 指令条数：**%d**；末条 `0x%x: %s %s`。" %
      (len(insns), insns[-1].address, insns[-1].mnemonic, insns[-1].op_str))
    writes, calls, reads = [], [], []
    for x in insns:
        mn = x.mnemonic
        ops = x.operands
        if mn in WRITE_MN and ops and ops[0].type == CS_OP_MEM and ops[0].mem.base:
            b = md.reg_name(ops[0].mem.base)
            if b in ('ecx', 'esi', 'eax'):
                writes.append((b, ops[0].mem.disp, x.address, mn, x.op_str))
        if mn.startswith('call') or mn == 'e8':
            calls.append((x.address, hx(x.bytes), mn, x.op_str))
            for op in ops:
                if op.type == CS_OP_MEM and op.mem.base:
                    reads.append((md.reg_name(op.mem.base), op.mem.disp, x.address,
                                  hx(x.bytes), mn, x.op_str))
    w("- 写偏移集合 `[ecx+disp]/[esi+disp]/[eax+disp]`（基址, disp, 指令地址, 助记符, 操作数）：")
    for r in writes:
        w("  - `%s + 0x%x` @ 0x%x  %s %s" % (r[0], r[1] & 0xffffffff if r[1] >= 0 else r[1], r[2], r[3], r[4]))
    if not writes:
        w("  - (空)")
    w("- 完整内存基址/位移视图（所有 `[reg+disp]` 访问，含 `ebx`=0x47ae10 的 this 载体、`edx`=vptr 载入；不作类名/符号推断）：")
    all_mem = []
    for x in insns:
        for op in x.operands:
            if op.type == CS_OP_MEM and op.mem.base:
                all_mem.append((md.reg_name(op.mem.base), op.mem.disp, x.address,
                                x.mnemonic, x.op_str))
    for br, dp, ad, mn, ops in all_mem:
        w("  - `%s %+d (0x%x)` @ 0x%x  %s %s" %
          (br, dp, dp & 0xffffffff, ad, mn, ops))
    w("- 所有 E8 / FF call：")
    for r in calls:
        w("  - @ 0x%x  字节 `%s`  %s %s" % r)
    if not calls:
        w("  - (空)")
    w("- 间接 call（内存操作数）所读偏移：")
    for r in reads:
        w("  - 基址 `%s`，读 disp `0x%x`，@ 0x%x，字节 `%s`，%s %s" %
          (r[0], r[1] & 0xffffffff if r[1] >= 0 else r[1], r[2], r[3], r[4], r[5]))
    if not reads:
        w("  - (空)")
    w("")
    return writes, calls, reads

WA, CLA, RA = analyse_func("0x47ae10", FA)
WB, CLB, RB = analyse_func("0x47af10", FB)

# targeted vptr-read indirect calls
def find_indirect(insns, base_reg, disp):
    out = []
    for x in insns:
        if not x.mnemonic.startswith('call'):
            continue
        for op in x.operands:
            if op.type == CS_OP_MEM and op.mem.base and md.reg_name(op.mem.base) == base_reg \
                    and op.mem.disp == disp:
                out.append(x)
    return out

ieax40 = find_indirect(FB, 'eax', 0x40)
iedx08 = find_indirect(FB, 'edx', 0x8)
w("### 2.3 指定的两组 vptr 读 + 间接 call（实测定位）")
w("")
for label, arr, br, dp in (("call [eax+0x40]", ieax40, 'eax', 0x40),
                            ("call [edx+8]", iedx08, 'edx', 0x8)):
    if arr:
        for x in arr:
            w("- `%s` @ `0x%x`：字节 `%s`；`%s %s`；读取基址 `%s` disp `0x%x`。" %
              (label, x.address, hx(x.bytes), x.mnemonic, x.op_str, br, dp))
    else:
        w("- `%s`：未在该函数体线性区间内命中（原文记载可能存在，此处按实测为准）。" % label)
w("")

# ---------------------------------------------------------------- cross table
def pair_kind(a, b):
    if a['slot_key'] is not None and a['slot_key'] == b['slot_key']:
        return 'S'     # 配平后 [esp+X] 栈槽相同
    if a['ecx_key'] is not None and a['ecx_key'] == b['ecx_key']:
        return 'C'     # ecx this 源表达式相同
    return '.'         # eax 不是有效 this 槽，不计入匹配

w("## 3. 交叉表（7 × 21，this 槽配平后）")
w("")
w("判据：")
w("1. `S` = 两调用点最近 `[esp+X]` 栈槽在各自窗口内按 esp 净值配平后 `X` 相同（X = 原始 disp + 窗口内 esp 累加变化）。")
w("2. `C` = 无共同配平栈槽时，最后写 ecx 的源表达式字符串规范化后相同。")
w("3. `A`（仅记录，不计入）：最后写 eax 的源表达式字符串相同——eax 不是调度卡定义的 this 槽，不能作为同对象判据。")
w("4. `.` = 以上均不同。优先级 S > C > A(仅记录) > `.`。匹配只说明槽位/来源表达式相同，**不等价于同一对象**；须再与字段偏移交集联合判断。")
w("")
w("表头：行为 0x47ae10 调用点，列为 0x47af10 调用点。")
w("")
w("| A\\B | " + " | ".join("0x%x" % c['site'] for c in CB) + " |")
w("|---|" + "---:|" * len(CB))
for a in CA:
    w("| 0x%x | " % a['site'] + " | ".join(pair_kind(a, b) for b in CB) + " |")
w("")

cnt = {'S': 0, 'C': 0, '.': 0}
for a in CA:
    for b in CB:
        cnt[pair_kind(a, b)] += 1
w("- 逐对结果统计（共 %d 对）：S=%d, C=%d, `.`=%d。另记录：eax 源表达式相同的对（**非 this 槽，不计入 H1**）=%d。" %
  (len(CA) * len(CB), cnt['S'], cnt['C'], cnt['.'],
   sum(1 for a in CA for b in CB if a['eax_key'] is not None and a['eax_key'] == b['eax_key'])))
w("")

eax_pairs = [(a['site'], b['site']) for a in CA for b in CB
             if a['eax_key'] is not None and a['eax_key'] == b['eax_key']]
w("- eax 源表达式相同但非 this 槽的对（仅记录，不作 H1 依据，共 %d 对）：%s。" %
  (len(eax_pairs),
   "; ".join("0x%x↔0x%x" % p for p in eax_pairs) if eax_pairs else "(空)"))
w("")

setA = set(r[1] for r in WA)
setB = set(r[1] for r in RB)
inter = sorted(setA & setB)
w("### 3.1 字段偏移集合交集")
w("")
w("- 0x47ae10 写偏移集合（去重）：`%s`" %
  (", ".join("0x%x" % (d & 0xffffffff) for d in sorted(setA)) or "(空)"))
w("- 0x47af10 间接 call 读偏移集合（去重）：`%s`" %
  (", ".join("0x%x" % (d & 0xffffffff) for d in sorted(setB)) or "(空)"))
w("- 交集：`%s`；非空数量 `%d`。" %
  (", ".join("0x%x" % (d & 0xffffffff) for d in inter), len(inter)))
w("")

S_pairs = [(a['site'], b['site']) for a in CA for b in CB if pair_kind(a, b) == 'S']
w("### 3.2 假设判定")
w("")
w("- **H1**（同一对象链）：需要同时满足 (a) 至少一个 0x47ae10 调用点与某个 0x47af10 调用点**配平后 this 槽（ecx/[esp+X]）相同**（S 或 C），且 (b) 字段偏移交集非空。实测 (a) S 对数量=%d，C 对=%d（eax 源相同 %d 对不计入）；(b) 交集数量=%d。→ **%s**。" %
  (cnt['S'], cnt['C'], len(eax_pairs), len(inter),
   "得到支持（仍须动态验证）" if (cnt['S'] + cnt['C']) > 0 and inter else "未得到支持"))
w("- **H2**（不相交）：若全部 %d 对均为 `.` 或字段偏移无对应则保留。实测 `.` 对=%d，字段交集=%d，有效 this 匹配（S+C）=%d。→ **%s**。" %
  (len(CA) * len(CB), cnt['.'], len(inter), cnt['S'] + cnt['C'],
   "保留" if (cnt['S'] + cnt['C']) == 0 and not inter else
   ("部分保留（无字段偏移对应，this 槽匹配不足以成立对象链）" if cnt['S'] + cnt['C'] > 0 and not inter else "不成立")))
w("- **H3**（字节证据不足）：本轮已取得 call 点、this 槽表达式、esp 配平与字段偏移的静态字节证据；有效 this 匹配（S+C）=%d、字段偏移交集=%d。→ **%s**。" %
  (cnt['S'] + cnt['C'], len(inter),
   "保留（缺乏同槽/字段联合证据）" if (cnt['S'] + cnt['C']) == 0 or not inter else "本轮字节证据足以给出倾向性结论，但仍不能替代运行期验证"))
w("- 仍缺证据：无运行期对象实例与内存快照；无法从静态字节判定两个调用点是否在同一时刻作用于同一堆对象；无法排除编译期槽位复用。")
w("")

# ---------------------------------------------------------------- controls
w("## 4. 正反控（同命令输出）")
w("")
# positive control 1: 0x47a9e9 direct E8 -> 0x47ae10
p1 = rd(0x47A9E9, 8)
rel1 = struct.unpack_from('<i', p1, 1)[0]
tgt1 = 0x47A9E9 + 5 + rel1
w("- 正控 1：`0x47a9e9` 字节 `%s`；E8 rel32=0x%x，目标=`0x%x`（期望 0x47ae10）→ %s。" %
  (hx(p1[:5]), rel1 & 0xffffffff, tgt1, "PASS" if tgt1 == A and p1[0] == 0xE8 else "FAIL"))
# positive control 2: call [eax+0x40] bytes in 0x47af10
if ieax40:
    x = ieax40[0]
    w("- 正控 2：`0x47af10` 内 `%s` @ `0x%x`，字节 `%s` → 读到 `[eax+0x40]`。" %
      (x.mnemonic + ' ' + x.op_str, x.address, hx(x.bytes)))
else:
    w("- 正控 2：未命中，FAIL。")
# positive control 3: 0x47a9e9 appears in A_sites?
w("- 正控 3：`0x47a9e9` 是否出现在实测 7 点集合中：%s。" %
  ("是" if 0x47A9E9 in A_sites else "否（以实测 E8 扫描集合为准）"))
# negative controls
for addr, ref in ((0x47AE11, A), (0x47AF11, B)):
    b = rd(addr, 12)
    seq = list(md.disasm(b, addr))
    first = ("0x%x %s %s | %s" % (seq[0].address, seq[0].mnemonic, seq[0].op_str, hx(seq[0].bytes))) if seq else "(无法解码)"
    ref_first = func_disasm(ref, 0x20)[0]
    w("- 反控 `0x%x`：字节 `%s`；从此地址解码首条 = %s；而 `0x%x` 真实首条 = `0x%x %s %s`。两者不同 → **不作为指令起点**，仅作控制，不采信。" %
      (addr, hx(b), first, ref, ref_first.address, ref_first.mnemonic, ref_first.op_str))
w("")
w("## 5. 结论摘要（供主会话回填）")
w("")
w("- 0x47ae10 直接 E8 调用点实测 %d 个；0x47af10 直接 E8 调用点实测 %d 个。" % (len(CA), len(CB)))
w("- 0x47ae10 函数体 %d 条指令至 `0x%x %s`；0x47af10 函数体 %d 条指令至 `0x%x %s`。" %
  (len(FA), FA[-1].address, FA[-1].mnemonic, len(FB), FB[-1].address, FB[-1].mnemonic))
w("- 匹配对 S=%d / C=%d / `.`=%d；eax 源相同（不计入）=%d；字段偏移交集=%s。" %
  (cnt['S'], cnt['C'], cnt['.'], len(eax_pairs),
   ",".join("0x%x" % (d & 0xffffffff) for d in inter) or "(空)"))
w("- 倾向：见 §3.2；静态证据不可替代动态验证。")
w("")

elapsed = time.time() - T0
txt = "\n".join(ev).replace("__ELAPSED__", "%.2f s" % elapsed)
path = os.path.join(OUTD, "EVIDENCE.md")
with open(path, 'w', encoding='utf-8') as f:
    f.write(txt)

# ---------------------------------------------------------------- single complete stdout summary
print("=== S426-R426-B SINGLE-PASS SUMMARY ===")
print("sha256=%s expected=%s ok=%s" % (sha, EXPECTED_SHA, sha_ok))
print("imagebase=0x%x text_va=0x%x text_size=0x%x sections=%d" %
      (IMAGE_BASE, TEXT_VA, TEXT_SZ, len(pe.sections)))
print("linear_sweep_insns=%d" % sweep_insn_count)
print("A_sites_count=%d A_sites=%s" % (len(A_sites), ",".join("0x%x" % s for s in A_sites)))
print("B_sites_count=%d B_sites=%s" % (len(B_sites), ",".join("0x%x" % s for s in B_sites)))
print("A_aligned=%d B_aligned=%d" %
      (sum(1 for c in CA if c['align_ok']), sum(1 for c in CB if c['align_ok'])))
print("A_func_insns=%d last=0x%x %s" % (len(FA), FA[-1].address, FA[-1].mnemonic))
print("B_func_insns=%d last=0x%x %s" % (len(FB), FB[-1].address, FB[-1].mnemonic))
print("A_writes=%d B_reads=%d offset_intersect=%s" %
      (len(WA), len(RB), ",".join("0x%x" % (d & 0xffffffff) for d in inter) or "(empty)"))
print("ieax40=%s iedx08=%s" %
      (",".join("0x%x" % x.address for x in ieax40) or "(none)",
       ",".join("0x%x" % x.address for x in iedx08) or "(none)"))
print("pairs_total=%d S=%d C=%d dot=%d eax_same(nonthesis)=%d" %
      (len(CA) * len(CB), cnt['S'], cnt['C'], cnt['.'], len(eax_pairs)))
print("pos1_target=0x%x in_A_sites=%s pos2=%s" %
      (tgt1, 0x47A9E9 in A_sites, "PASS" if ieax40 else "FAIL"))
print("neg_47ae11_first=%s neg_47af11_first=%s" %
      (hx(rd(0x47AE11, 4)), hx(rd(0x47AF11, 4))))
print("EVIDENCE=%s lines=%d sha256=%s" %
      (path, txt.count('\n') + 1, hashlib.sha256(txt.encode()).hexdigest()))
print("elapsed=%.2fs" % elapsed)
print("=== END ===")
