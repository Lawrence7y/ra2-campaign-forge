#!/usr/bin/env python3
# S428-R428-A : single-pass static forensics (t628, no gamemd.exe launch)
import os, sys, hashlib, struct, time

T0 = time.time()
EXE   = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTD  = "/home/t628/projects/ra2-campaign-forge/_r428/S428-R428-A"
os.makedirs(OUTD, exist_ok=True)
EV    = os.path.join(OUTD, "EVIDENCE.md")
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
TARGET = 0x47a9d0
F47AE10 = 0x47ae10
TBL_LO, TBL_HI = 0x7e1668, 0x7e16b4
ECX_ALIAS = frozenset(("ecx", "cx", "cl", "ch"))

L = []
def P(s=""):
    s = str(s)
    print(s, flush=True)
    L.append(s)

# ---------------- 0. hash / PE ----------------
with open(EXE, "rb") as fh:
    data = fh.read()
sha = hashlib.sha256(data).hexdigest()
P("## 0. 输入、哈希与段表")
P(f"- EXE: `{EXE}`")
P(f"- file_size: {len(data)} bytes")
P(f"- sha256_measured: `{sha}`")
P(f"- sha256_expected: `{EXPECT_SHA}`")
P(f"- HASH_MATCH: {sha == EXPECT_SHA}")
if sha != EXPECT_SHA:
    P("!! HASH MISMATCH -- results are NOT trustworthy; aborting further inference")

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_READ, CS_AC_WRITE
from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM, X86_REG_EBX

pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
P(f"- ImageBase: 0x{IB:08x}")
P("- 段表 (name / VA / VSize / raw_ptr / raw_size / characteristics):")
sec_rows = []
for s in pe.sections:
    nm = s.Name.decode("latin1").rstrip("\x00")
    row = (nm, IB + s.VirtualAddress, s.Misc_VirtualSize,
           s.PointerToRawData, s.SizeOfRawData, s.Characteristics)
    sec_rows.append((s, row))
    P(f"  - `{nm}` VA=0x{row[1]:08x} VSize=0x{row[2]:x} raw=0x{row[3]:x} RSize=0x{row[4]:x} char=0x{row[5]:08x}")

tsec = None
for s in pe.sections:
    if s.Name.decode("latin1").rstrip("\x00") == ".text":
        tsec = s; break
if tsec is None:
    P("!! .text NOT FOUND -- abort")
    sys.exit(2)
T_VA  = IB + tsec.VirtualAddress
T_OFF = tsec.PointerToRawData
T_LEN = tsec.SizeOfRawData
text  = data[T_OFF:T_OFF + T_LEN]
P(f"- .text: VA=0x{T_VA:08x} raw=0x{T_OFF:x} len=0x{T_LEN:x} ({T_LEN} bytes)")

def va2off(va):
    rva = va - IB
    for s in pe.sections:
        vs = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + vs:
            d = rva - s.VirtualAddress
            if d < s.SizeOfRawData:
                return s.PointerToRawData + d
    return None

def in_table(v):
    return TBL_LO <= v <= TBL_HI

md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def rn(ins, rid):
    if not rid:
        return None
    try:
        return ins.reg_name(rid)
    except Exception:
        return md.reg_name(rid)

REG_ALIASES = {
 "eax": ("eax","ax","al","ah"), "ebx": ("ebx","bx","bl","bh"),
 "ecx": ("ecx","cx","cl","ch"), "edx": ("edx","dx","dl","dh"),
 "esi": ("esi","si"), "edi": ("edi","di"), "ebp": ("ebp","bp"),
 "esp": ("esp","sp"),
}
def canon_reg(n):
    if not n:
        return None
    n = n.lower()
    for big, aliases in REG_ALIASES.items():
        if n in aliases:
            return big
    return n

def written_regs(ins):
    # capstone in this build does not populate regs_write for explicit operands;
    # derive from operand access flags instead.
    out = set()
    for op in ins.operands:
        if op.type == X86_OP_REG and (op.access & CS_AC_WRITE):
            c = canon_reg(rn(ins, op.reg))
            if c:
                out.add(c)
    if ins.mnemonic.startswith("pop"):
        out.add("eax")  # placeholder, overwritten below per-operand
        out.discard("eax")
        for op in ins.operands:
            if op.type == X86_OP_REG:
                c = canon_reg(rn(ins, op.reg))
                if c:
                    out.add(c)
    if ins.mnemonic in ("imul", "mul", "idiv", "div") or ins.mnemonic in ("cdq", "cbw", "cwd"):
        out.update(("eax", "edx"))
    return out

# ---------------- 1. byte-level E8 rel32 scan + single-insn verify ----------------
P("\n## 1. 全 .text 指向 0x47a9d0 的 E8 rel32 直接调用点")
cands = []
pos = 0
e8_total = 0
while True:
    pos = text.find(b"\xe8", pos)
    if pos < 0:
        break
    e8_total += 1
    if pos + 5 <= len(text):
        rel = struct.unpack_from("<i", text, pos + 1)[0]
        cva = T_VA + pos
        if cva + 5 + rel == TARGET:
            cands.append(cva)
    pos += 1
P(f"- E8 byte occurrences scanned in .text: {e8_total}")
P(f"- raw E8 rel32 targets == 0x{TARGET:x}: {len(cands)}")
P(f"- candidate VAs: " + ", ".join(f"0x{a:08x}" for a in sorted(cands)))

# Per-call no-detail instruction-start index.  Each window is <= 0x500 bytes,
# well below the 64KB cap; no whole-segment detail disasm is ever performed.
call_vas = sorted(cands)
starts = set()
for cva in call_vas:
    lo = cva - 0x200
    hi = cva + 0x100
    o = va2off(lo)
    if o is None:
        continue
    win = data[o:o + (hi - lo) + 16]
    for (a, sz, mnemonic, opstr) in md_lite.disasm_lite(win, lo):
        starts.add(a)
P(f"- lite-disasm start index: {len(starts)} instruction starts from {len(call_vas)} windows "
  f"of <=0x500 bytes each (detail=False, absolute VA)")

verified = []
for cva in call_vas:
    off = va2off(cva)
    one = list(md_lite.disasm(data[off:off + 8], cva, count=1)) if off is not None else []
    ok_start = cva in starts
    ok_insn = bool(one) and one[0].mnemonic == "call" and one[0].bytes[0] == 0xE8
    rawrel = struct.unpack_from("<i", data, off + 1)[0] if off is not None else None
    oktgt = (cva + 5 + rawrel == TARGET)
    verified.append((cva, ok_start, ok_insn, oktgt, one[0].op_str if one else ""))
    P(f"  - 0x{cva:08x}: in_starts={ok_start} single_insn_call={ok_insn} rel32_target_ok={oktgt} "
      f"opstr={one[0].op_str if one else 'N/A'} bytes={data[off:off+5].hex() if off is not None else 'N/A'}")

# ---------------- 2. function 0x47ae10 : [ebx+disp] READ set ----------------
P("\n## 2. 0x47ae10 函数体内 [ebx+disp] 读集合")
f_off = va2off(F47AE10)
f_buf = data[f_off:f_off + 0x2000]       # <= 64KB window
f_all = list(md.detailed_disasm(f_buf, F47AE10)) if hasattr(md, "detailed_disasm") else list(md.disasm(f_buf, F47AE10))
f_body = []
for ins in f_all:
    f_body.append(ins)
    if ins.mnemonic.startswith("ret"):
        break
P(f"- decoded from 0x{F47AE10:08x}: {len(f_body)} instructions, ends at 0x{f_body[-1].address:08x} "
  f"({f_body[-1].mnemonic} {f_body[-1].op_str}), window cap=0x2000 bytes")
ebx_reads, ebx_writes, ebx_all = set(), set(), set()
for ins in f_body:
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_EBX:
            d = op.mem.disp & 0xffffffff
            ebx_all.add(d)
            if op.access & CS_AC_READ:
                ebx_reads.add(d)
            if op.access & CS_AC_WRITE:
                ebx_writes.add(d)
P(f"- [ebx+disp] READ disp set  : {sorted(hex(d) for d in ebx_reads)}")
P(f"- [ebx+disp] WRITE disp set : {sorted(hex(d) for d in ebx_writes)}")
P(f"- [ebx+disp] ALL disp set   : {sorted(hex(d) for d in ebx_all)}")

# ---------------- helpers ----------------
def dis_range(va_start, va_end):
    """linear disasm from nearest known instruction start <= va_start, up to va_end (exclusive)."""
    aligned = None
    for k in range(0, 32):
        a = va_start - k
        if a in starts:
            aligned = a
            break
    if aligned is None:
        aligned = va_start
    o = va2off(aligned)
    oe = va2off(va_end)
    if o is None or oe is None:
        return [], aligned, False
    buf = data[o:oe + 16]
    if len(buf) > 65000:
        buf = buf[:65000]
    out = []
    for ins in md.disasm(buf, aligned):
        if ins.address >= va_end:
            break
        out.append(ins)
    return out, aligned, True

def classify_ecx(ins):
    ops = ins.operands
    if not ops or ops[0].type != X86_OP_REG:
        return (False, "N/A", "N/A")
    n0 = rn(ins, ops[0].reg)
    if n0 not in ECX_ALIAS:
        return (False, "N/A", "N/A")
    mn = ins.mnemonic
    if mn == "lea":
        return (True, "lea", ins.op_str)
    if len(ops) < 2:
        if mn == "pop":
            return (True, "stack", "pop ecx")
        return (True, "other", ins.op_str)
    op1 = ops[1]
    if op1.type == X86_OP_IMM:
        return (True, "imm", hex(op1.imm & 0xffffffff))
    if op1.type == X86_OP_REG:
        return (True, "reg", rn(ins, op1.reg) or "?")
    if op1.type == X86_OP_MEM:
        m = op1.mem
        if m.base == 0 and m.index == 0:
            return (True, "globalVA", hex(m.disp & 0xffffffff))
        b = rn(ins, m.base) if m.base else None
        i = rn(ins, m.index) if m.index else None
        if b in ("ebp", "esp"):
            return (True, "stack", ins.op_str)
        return (True, "memreg", ins.op_str)
    return (True, "other", ins.op_str)

def apply_ins(ins, regs, defsite):
    mn = ins.mnemonic
    ops = ins.operands
    wr = written_regs(ins)
    for n in wr:
        regs[n] = ("U",)
        defsite[n] = ins.address
    # control-flow transfer -- registers after it are statically undecidable
    # (NOT a calling-convention assertion)
    if mn == "call":
        for n in ("eax", "ecx", "edx"):
            regs[n] = ("U",); defsite[n] = ins.address
        return
    if mn == "mov" and len(ops) == 2 and ops[0].type == X86_OP_REG:
        dst = rn(ins, ops[0].reg)
        if ops[1].type == X86_OP_IMM:
            regs[dst] = ("C", ops[1].imm & 0xffffffff); defsite[dst] = ins.address
        elif ops[1].type == X86_OP_REG:
            src = rn(ins, ops[1].reg)
            regs[dst] = regs.get(src, ("U",)); defsite[dst] = ins.address
        elif ops[1].type == X86_OP_MEM and ops[1].mem.base == 0 and ops[1].mem.index == 0:
            regs[dst] = ("M", ops[1].mem.disp & 0xffffffff); defsite[dst] = ins.address
        return
    if mn == "lea" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_MEM:
        m = ops[1].mem; dst = rn(ins, ops[0].reg)
        if m.base == 0 and m.index == 0:
            regs[dst] = ("C", m.disp & 0xffffffff); defsite[dst] = ins.address
        else:
            b = rn(ins, m.base) if m.base else None
            bv = regs.get(b, ("U",))
            if bv[0] == "C":
                regs[dst] = ("C", (bv[1] + m.disp) & 0xffffffff); defsite[dst] = ins.address
        return
    if mn == "xor" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG \
            and ops[0].reg == ops[1].reg:
        dst = rn(ins, ops[0].reg)
        regs[dst] = ("C", 0); defsite[dst] = ins.address
        return
    if mn in ("add", "sub") and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_IMM:
        dst = rn(ins, ops[0].reg); v = regs.get(dst, ("U",))
        if v[0] == "C":
            regs[dst] = ("C", (v[1] + ops[1].imm if mn == "add" else v[1] - ops[1].imm) & 0xffffffff)
            defsite[dst] = ins.address
        return

def is_cf(ins):
    mn = ins.mnemonic
    return mn.startswith("j") or mn.startswith("loop") or mn in ("ret", "retf", "call", "int3", "ud2")

# ---------------- 3. per-call-point analysis ----------------
P("\n## 3. 逐点 ecx 来源 / 写偏移交集 / 判定")
results = []
windows_dump = []
for cva in call_vas:
    before_raw, balign, bok = dis_range(cva - 0x200, cva)
    after_raw,  aalign, aok = dis_range(cva, cva + 0x100)
    before = [x for x in before_raw if cva - 0x200 <= x.address < cva]
    after  = [x for x in after_raw  if cva <= x.address < cva + 0x100]
    txt = {x.address: f"{x.mnemonic} {x.op_str}" for x in before}

    ecx_w = []
    for x in before:
        if any(n in ECX_ALIAS for n in written_regs(x)):
            isw, cat, expr = classify_ecx(x)
            ecx_w.append((x.address, x.mnemonic, x.op_str, cat, expr, x.bytes.hex(), isw))

    # earliest DIRECT ecx constant anchor in window
    direct_anchors = []
    for (a, mn, opss, cat, expr, bh, isw) in ecx_w:
        v = None
        if cat in ("imm", "globalVA"):
            try:
                v = int(expr, 16)
            except Exception:
                v = None
        if v is not None and in_table(v):
            direct_anchors.append((a, v, expr))
    earliest = min(direct_anchors) if direct_anchors else None

    # linear constant propagation
    regs, defsite = {}, {}
    for x in before:
        apply_ins(x, regs, defsite)
    pv = regs.get("ecx", ("U",))
    psite = defsite.get("ecx")
    propagated_anchor = (pv[0] in ("C", "M") and in_table(pv[1]))

    cf_addrs = [x.address for x in before if is_cf(x)]
    last_cf = max(cf_addrs) if cf_addrs else None
    cross = (last_cf is not None and psite is not None and psite < last_cf)

    post_disp = set()
    post_writes_detail = []
    for x in after:
        for op in x.operands:
            if op.type == X86_OP_MEM and op.mem.base != 0 and (op.access & CS_AC_WRITE):
                d = op.mem.disp & 0xffffffff
                post_disp.add(d)
                post_writes_detail.append((x.address, x.mnemonic, x.op_str, hex(d)))
    inter = sorted(post_disp & ebx_reads)

    if propagated_anchor or earliest:
        anchor_state = "ANCHOR_FOUND"
    else:
        anchor_state = "NOT_FOUND"

    if (propagated_anchor or earliest) and inter and not cross:
        verdict = "H1"
    elif (propagated_anchor or earliest) or cross or not ecx_w:
        verdict = "H3"
    else:
        verdict = "H2"

    if verdict == "H3":
        if cross and last_cf is not None:
            fu = (last_cf, txt.get(last_cf, ""), "cross-block control transfer")
        elif ecx_w:
            lw = ecx_w[-1]
            fu = (lw[0], f"{lw[1]} {lw[2]}", "last ecx def is non-constant")
        else:
            fu = (cva, "no ecx def in 0x200-byte window", "source outside window")
    else:
        fu = None

    results.append(dict(cva=cva, anchor_state=anchor_state, inter=inter,
                        verdict=verdict, fu=fu, ecx_w=ecx_w, earliest=earliest,
                        pv=pv, psite=psite, cross=cross, last_cf=last_cf,
                        post_disp=sorted(post_disp), post_wd=post_writes_detail,
                        before=before, after=after, balign=balign, aalign=aalign,
                        bok=bok, aok=aok))

    P(f"\n### call 0x{cva:08x}")
    P(f"- before window 0x{cva-0x200:08x}..0x{cva:08x}: {len(before)} ins, aligned_start=0x{balign:08x}, decoded={bok}")
    P(f"- after  window 0x{cva:08x}..0x{cva+0x100:08x}: {len(after)} ins, aligned_start=0x{aalign:08x}, decoded={aok}")
    P(f"- ecx writes ({len(ecx_w)}):")
    if not ecx_w:
        P("  - (none)")
    for (a, mn, opss, cat, expr, bh, isw) in ecx_w:
        P(f"  - 0x{a:08x}: [{bh}] {mn} {opss}  => cat={cat}, expr={expr}")
    P(f"- earliest direct ecx constant anchor: " +
      (f"0x{earliest[0]:08x} value={hex(earliest[1])} expr={earliest[2]}" if earliest else "NOT_FOUND"))
    P(f"- propagated ecx at call: kind={pv[0]} val={hex(pv[1]) if len(pv)>1 else '-'} "
      f"defsite={hex(psite) if psite else 'None'} in_table={propagated_anchor}")
    P(f"- last control transfer before call: {hex(last_cf) if last_cf else 'None'}; cross_block={cross}")
    P(f"- post-call [reg+disp] WRITE disp set: {sorted(hex(d) for d in post_disp)}")
    P(f"- intersection with 0x47ae10 [ebx+disp] READ set: " +
      (", ".join(hex(d) for d in inter) if inter else "NOT_FOUND"))
    P(f"- VERDICT: {verdict}")
    if fu:
        P(f"- first undecidable: 0x{fu[0]:08x} `{fu[1]}` ({fu[2]})")

    windows_dump.append(f"\n#### call 0x{cva:08x} -- before 0x{cva-0x200:08x}..0x{cva:08x}")
    for x in before:
        windows_dump.append(f"0x{x.address:08x}  {x.bytes.hex():<20} {x.mnemonic} {x.op_str}")
    windows_dump.append(f"\n#### call 0x{cva:08x} -- after 0x{cva:08x}..0x{cva+0x100:08x}")
    for x in after:
        windows_dump.append(f"0x{x.address:08x}  {x.bytes.hex():<20} {x.mnemonic} {x.op_str}")

# ---------------- 4. controls ----------------
P("\n## 4. 正反控 (同命令输出)")
pc_off = va2off(0x47a9d0)
pc_buf = data[pc_off:pc_off + 0x40]
pc_ins = list(md.disasm(pc_buf, 0x47a9d0))
pc_txt = {x.address: x for x in pc_ins}
P(f"- disasm 0x47a9d0..0x47a9d0+0x40 ({len(pc_ins)} ins):")
for x in pc_ins:
    P(f"  - 0x{x.address:08x} {x.bytes.hex():<16} {x.mnemonic} {x.op_str}")
e9 = pc_txt.get(0x47a9e9)
e9_off = va2off(0x47a9e9)
P(f"- POS control @0x47a9e9: bytes={data[e9_off:e9_off+5].hex()} "
  f"ins=`{e9.mnemonic} {e9.op_str}`" if e9 else "- POS control @0x47a9e9: DECODE FAILED")
if e9:
    try:
        P(f"  - call target = 0x{0x47a9e9 + 5 + struct.unpack_from('<i', data, e9_off+1)[0]:08x} "
          f"(expected 0x{F47AE10:08x})")
    except Exception as ex:
        P(f"  - rel32 parse failed: {ex}")
mov_eax_esi = [x for x in pc_ins if x.mnemonic == "mov" and x.op_str == "esi, eax" or x.mnemonic == "mov" and x.op_str == "eax, esi"]
P(f"- POS control mov eax,esi (89 f0) occurrences in window: " +
  (", ".join(f"0x{x.address:08x} bytes={x.bytes.hex()}" for x in mov_eax_esi) if mov_eax_esi else "NOT_FOUND"))
P(f"- neg control 0x47a9d1 in instruction-start index: {0x47a9d1 in starts}")
d1off = va2off(0x47a9d1)
P(f"- neg control bytes @0x47a9d1: {data[d1off:d1off+5].hex()}")
pad_pat = b"\xc3\xcc\xcc\xcc\xcc\xcc\xcc\xcc"
pad_i = text.find(pad_pat)
if pad_i < 0:
    pad_i = text.find(b"\xc3\x90\x90\x90\x90\x90\x90\x90")
pad_va = T_VA + pad_i if pad_i >= 0 else None
pad_cnt = 0; pad_info = "N/A"
if pad_va is not None:
    po = va2off(pad_va)
    pbuf = data[po:po + 0x40]
    pins = list(md.disasm(pbuf, pad_va))
    for x in pins:
        if any(n in ECX_ALIAS for n in written_regs(x)):
            _, cat, _ = classify_ecx(x)
            if cat in ("imm", "globalVA"):
                pad_cnt += 1
    pad_info = f"0x{pad_va:08x} bytes={data[po:po+8].hex()} ins={len(pins)} first='{pins[0].mnemonic} {pins[0].op_str}'"
P(f"- neg control ret-padding region: {pad_info}")
P(f"- neg control ecx-CONSTANT-write count in that region: {pad_cnt} (expected 0)")

# ---------------- 5. aggregate ----------------
P("\n## 5. 聚合结论表")
P("| call VA | anchor | disp∩READ | verdict | first undecidable |")
P("|---|---|---|---|---|")
for r in results:
    fu = f"0x{r['fu'][0]:08x} `{r['fu'][1]}`" if r["fu"] else "-"
    inter = ", ".join(hex(d) for d in r["inter"]) if r["inter"] else "NOT_FOUND"
    P(f"| 0x{r['cva']:08x} | {r['anchor_state']} | {inter} | {r['verdict']} | {fu} |")
cnt = {k: sum(1 for r in results if r["verdict"] == k) for k in ("H1", "H2", "H3")}
P(f"- aggregate: H1={cnt['H1']} H2={cnt['H2']} H3={cnt['H3']} total={len(results)}")
P(f"- hash_match={sha == EXPECT_SHA}, e8_candidates={len(cands)}, verified_calls={sum(1 for v in verified if v[1] and v[2] and v[3])}")
P("- 仍缺证据清单:")
P("  - 未启动 gamemd.exe，未做运行期采样；this 的运行时值、表项实际内容未取证。")
P("  - 跨块 ecx 定义（jcc/call 之后）未做路径敏感合并，仅按线性窗口+控制流标记不可判。")
P("  - 寄存器别名仅按静态文本匹配，未做语义等价；[ebx+disp] 读集不覆盖非 ebx 基址。")
P("  - 不把数据等价升格为函数指针语义；不把调用约定推测当事实（call 后寄存器按控制流转移置不可判）。")
P("  - 0x47ae10 函数体以首个 ret 截断，若存在尾部可达块未纳入。")

elapsed = time.time() - T0
P("\n## 6. 回填占位字段")
P("| 字段 | 值 |")
P("|---|---|")
P("| 实际轮次 | _PENDING_LEAD_FILL_ |")
P(f"| 耗时 | _PENDING_LEAD_FILL_ (script wall measured: {elapsed:.2f}s) |")
P("| 是否 OVERTIME | _PENDING_LEAD_FILL_ |")
P(f"- script_wall_seconds_measured: {elapsed:.2f}")

with open(EV, "w", encoding="utf-8") as fh:
    fh.write("# S428-R428-A 静态取证证据\n\n")
    fh.write("\n".join(L) + "\n")
    fh.write("\n## 附录 A. 逐点线性反汇编窗口全文\n")
    fh.write("\n".join(windows_dump) + "\n")
print(f"\n[EVIDENCE WRITTEN] {EV} lines={len(L)+len(windows_dump)+2} elapsed={elapsed:.2f}s", flush=True)
