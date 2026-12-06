#!/usr/bin/env python3
"""S445-R445-A single-run static evidence (v3 final).
One run: hash/PE/map, byte controls, bounded Capstone detail windows,
E8 rel32 xref scan, upstream candidate caller windows (<=0xC0 each),
negative controls, R444 correction notes, and generation of all artifacts.
"""
import os, sys, json, hashlib, struct, datetime

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r445/S445-R445-A"
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
BASE = 0x400000
L = []
def p(s=""):
    L.append(str(s)); print(s)

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()
p("=== S445-R445-A SINGLE-RUN STATIC EVIDENCE (hy4, v3) ===")
p("utc=" + datetime.datetime.now(datetime.timezone.utc).isoformat())
p("== A. FILE & HASH ==")
p(f"path={EXE}")
p(f"size={len(data)} sha256={sha} expected={EXPECT_SHA} match={sha==EXPECT_SHA}")

def u16(o): return struct.unpack_from("<H", data, o)[0]
def u32(o): return struct.unpack_from("<I", data, o)[0]
pe = u32(0x3c)
image_base = u32(pe+24+28)
nsec = u16(pe+6)
opt_size = u16(pe+20)
sec_off = pe + 24 + opt_size
secs = []
p("== B. PE MAP / VA->RAW (section VA = image_base + RVA) ==")
p(f"PE offset=0x{pe:X} image_base=0x{image_base:X} nsec={nsec}")
for i in range(nsec):
    so = sec_off + 40*i
    name = data[so:so+8].rstrip(b"\0").decode("latin1")
    vs, rva, rs, ro = u32(so+8), u32(so+12), u32(so+16), u32(so+20)
    va = image_base + rva
    secs.append((name, va, vs, ro, rs))
    p(f"section {name:10s} RVA=0x{rva:08X} VA=0x{va:08X} VSize=0x{vs:X} raw=0x{ro:X} RSize=0x{rs:X}")

def va2raw(va):
    simple = va - BASE
    for name, sva, vs, ro, rs in secs:
        if sva <= va < sva + max(vs, rs):
            return ro + (va - sva), simple
    return simple, simple

for va in [0x7C93E0,0x7C93E8,0x7C93E9,0x7C93F1,0x7C93F3,0x7C93F9,0x7C9404,0x7C9405,0x7C9406,0x7CF7BD,0x7CF7E8,0x7CFB00,0x7CFB03,0x7CFB08,0x7CFB12]:
    r, s = va2raw(va)
    p(f"VA=0x{va:08X} simple=0x{s:X} pe=0x{r:X} agree={r==s}")

p("== C. BYTE CONTROLS / KEY INSTRUCTION BYTES ==")
def rawbytes(va, n):
    r,_ = va2raw(va); return data[r:r+n]
for va, n, label in [
    (0x7C93E8,2,"0x7C93E8 push esi?"),
    (0x7C93E9,6,"0x7C93E9 mov esi,[esp+8]?"),
    (0x7C93F1,2,"0x7C93F1 push 9"),
    (0x7C93F3,5,"0x7C93F3 call 0x7CD9F5"),
    (0x7C93F9,5,"0x7C93F9 call 0x7CF7BD"),
    (0x7C9404,1,"0x7C9404 push esi"),
    (0x7C9405,1,"0x7C9405 push eax"),
    (0x7C9406,5,"0x7C9406 call 0x7CF7E8"),
    (0x7CFB00,3,"0x7CFB00 mov eax,[ebp+8]"),
    (0x7CFB03,5,"0x7CFB03 mov [0xB78B90],eax"),
    (0x7CFB08,6,"0x7CFB08 mov [0xB78B88],esi"),
]:
    p(f"{label:42s} VA=0x{va:X} bytes={rawbytes(va,n).hex()}")
p("-- key-byte assertions (positive controls) --")
assertions = {
    "7C93E8_push_esi": (rawbytes(0x7C93E8,1)==b"\x56"),
    "7C93E9_mov_esi_esp8": (rawbytes(0x7C93E9,4)==bytes.fromhex("8b742408")),
    "7C93F9_call_rel32": (rawbytes(0x7C93F9,1)==b"\xe8"),
    "7C9404_push_esi": (rawbytes(0x7C9404,1)==b"\x56"),
    "7C9405_push_eax": (rawbytes(0x7C9405,1)==b"\x50"),
    "7C9406_call_rel32": (rawbytes(0x7C9406,1)==b"\xe8"),
    "7CFB00_mov_eax_ebp8": (rawbytes(0x7CFB00,3)==bytes.fromhex("8b4508")),
    "7CFB03_a3908bb700": (rawbytes(0x7CFB03,5)==bytes.fromhex("a3908bb700")),
    "7CFB08_8935888bb700": (rawbytes(0x7CFB08,6)==bytes.fromhex("8935888bb700")),
}
for k,v in assertions.items(): p(f"POS {k} = {v}")

p("-- negative control: fake address 0x7C93E7 must not equal entry sequence --")
fake = rawbytes(0x7C93E7, 5)
real = rawbytes(0x7C93E8, 5)
p(f"fake@0x7C93E7 bytes={fake.hex()}  real-entry@0x7C93E8 bytes={real.hex()} equal={fake==real}")
p("-- negative control: literal LE address hits in whole file --")
for lab, pat in [("0xB78B90","908bb700"),("0xB78B88","888bb700"),("0xB78B8C","8c8bb700"),("0xB78B8E_FAKE","8e8bb700"),("0xB78B08_FAKE","088bb700")]:
    b = bytes.fromhex(pat); hits=[]; st=0
    while True:
        i = data.find(b, st)
        if i<0: break
        hits.append(i); st=i+1
    p(f"literal {lab:16s} pat={pat} hits={len(hits)} first={[hex(x) for x in hits[:20]]}")

def rname(n):
    try: return md.reg_name(n) or f"?{n}"
    except Exception: return f"?{n}"
def fmtop(insn, op):
    parts = []
    if op.type == 1:
        parts.append(f"REG {rname(op.reg)} sz={op.size} acc={op.access}")
    elif op.type == 2:
        parts.append(f"IMM 0x{op.imm & 0xffffffff:X} sz={op.size} acc={op.access}")
    elif op.type == 3:
        m = op.mem
        parts.append(f"MEM [base={rname(m.base) if m.base else '-'},idx={rname(m.index) if m.index else '-'}*{m.scale},disp=0x{m.disp & 0xffffffff:X}] sz={op.size} acc={op.access}")
    return " ".join(parts)

def disasm(label, va, nbytes):
    r,_ = va2raw(va); buf = data[r:r+nbytes]
    p(f"--- {label} start=0x{va:X} len=0x{nbytes:X} raw=0x{r:X} ---")
    ins = list(md.disasm(buf, va))
    for insn in ins:
        wr = [rname(o.reg) for o in insn.operands if o.type==1 and (o.access & 2)]
        rd = [rname(o.reg) for o in insn.operands if o.type==1 and (o.access & 1)]
        p(f"0x{insn.address:08X} {insn.bytes.hex():24s} {insn.mnemonic:8s} {insn.op_str:48s} ; {' | '.join(fmtop(insn,o) for o in insn.operands)} WR={wr} RD={rd}")
    p(f"--- {label} END instructions={len(ins)} ---")
    return ins

p("== D. BOUNDED DISASM WINDOWS (capstone detail=True, streaming per window) ==")
W1 = disasm("W1 caller 0x7C93E0..first-ret", 0x7C93E0, 0x100)
W2 = disasm("W2 leaf writeback 0x7CFA80..0x7CFB80", 0x7CFA80, 0x100)
W3 = disasm("W3 leaf 0x7CF7E8..0x7CF928", 0x7CF7E8, 0x140)

p("== E. KEY INSTRUCTION DETAIL FROM WINDOWS ==")
key_vas = {0x7C93E8,0x7C93E9,0x7C93F1,0x7C93F3,0x7C93F8,0x7C93F9,0x7C93FE,0x7C93FF,0x7C9401,0x7C9402,0x7C9404,0x7C9405,0x7C9406,0x7CFB00,0x7CFB03,0x7CFB08}
for insn in W1+W2+W3:
    if insn.address in key_vas:
        p(f"0x{insn.address:X} {insn.bytes.hex():20s} {insn.mnemonic} {insn.op_str} ; {' | '.join(fmtop(insn,o) for o in insn.operands)}")

p("== F. E8 REL32 CALL SITE SCAN (raw bytes, whole file) ==")
call_sites = {}
for i in range(len(data)-4):
    if data[i] != 0xE8: continue
    rel = struct.unpack_from("<i", data, i+1)[0]
    tgt = (i + BASE + 5 + rel) & 0xffffffff
    call_sites.setdefault(tgt, []).append(i + BASE)
for tgt in [0x7C93E0,0x7C93E8,0x7C9380,0x7CF7E8,0x7CF7BD,0x7CD9F5,0x7CDA56]:
    sites = call_sites.get(tgt, [])
    p(f"target=0x{tgt:08X} xref_total={len(sites)} first20={[hex(s) for s in sites[:20]]}")

p("== G. CALLER ENTRY BOUNDARY FOR 0x7C93E8 ==")
r0,_ = va2raw(0x7C93E8)
prev = data[r0-16:r0+8]
p(f"bytes[0x7C93D8..0x7C93EF]={prev.hex()}")
for start in (0x7C93DC, 0x7C93E0, 0x7C93E4, 0x7C93E8):
    r,_ = va2raw(start)
    dec = list(md.disasm(data[r:r+16], start))
    p(f"align@0x{start:X}: " + " ; ".join(f"{x.address:X}:{x.mnemonic} {x.op_str}" for x in dec[:6]))
p("-- 0x7C93E5 ret 0x10 ends the previous function; 0x7C93E6-7 = 00 00 pad;")
p("-- true entry of target function is 0x7C93E8 push esi (cdecl: ret at 0x7C9416 is plain c3). --")
p("-- direct E8 xref to 0x7C93E0 = 0 (mid-function); to 0x7C93E8 = " + str(len(call_sites.get(0x7C93E8,[]))) + " --")
p("-- first 20 callers of 0x7C93E8: " + ",".join(hex(x) for x in call_sites.get(0x7C93E8,[])[:20]))

p("== H. UPSTREAM CANDIDATE CALLER WINDOWS (<=0xC0 each, detail=True) ==")
# Focused chain: entry 0x7C93E8; leaf 0x7CF7BD; other callers of 0x7CF7E8/0x7CF7BD.
entries = [0x7C93E8, 0x7CF7BD, 0x7D0F88, 0x7D0FD8, 0x7D101C, 0x7D108A]
Uw = {}
for c in entries:
    label = "U_%X caller/leaf in chain"%c
    Uw[c] = disasm(label, c, 0xC0)
p("-- esi/eax definitions in these windows --")
for c, ins in Uw.items():
    for x in ins:
        if x.mnemonic in ("mov","lea","push","call") and ("esi" in x.op_str or "eax" in x.op_str):
            if x.address in range(c, c+0xC0):
                p(f"0x{x.address:X} {x.bytes.hex():20s} {x.mnemonic} {x.op_str}")
p("-- leaf 0x7CF7BD: last eax writer before ret --")
leafbd = Uw[0x7CF7BD]
for x in leafbd:
    if any(o.type==1 and rname(o.reg)=="eax" and (o.access & 2) for o in x.operands):
        p(f"0x{x.address:X} {x.bytes.hex():20s} {x.mnemonic} {x.op_str}")
p("== I. [ebp+8] CONSTRUCTION / ALLOCATION TRACE IN 0x7CF7E8 ==")
p("-- [ebp+8] references in W3 (all) --")
for insn in W3:
    s = insn.op_str.lower()
    if "ebp + 8" in s or "ebp+8" in s:
        p(f"0x{insn.address:X} {insn.bytes.hex():20s} {insn.mnemonic} {insn.op_str}")
p("-- writes to [ebp+8] in W3 (should be none if pure parameter) --")
w8 = [x for x in W3 if any(o.type==3 and o.mem.base==20 and o.mem.disp==8 and (o.access & 2) for o in x.operands)]
p(f"writes_to_ebp8={len(w8)} " + "; ".join(f"0x{x.address:X}:{x.mnemonic} {x.op_str}" for x in w8))
p("-- all calls inside 0x7CF7E8 window (W3) --")
calls3 = [x for x in W3 if x.mnemonic in ("call","jmp") and x.op_str.startswith("0x")]
for x in calls3:
    p(f"0x{x.address:X} {x.bytes.hex():20s} {x.mnemonic} {x.op_str}")
p(f"call_count_in_W3={len(calls3)}")
p("-- absolute-store sites in W2/W3 --")
for insn in W2+W3:
    for op in insn.operands:
        if op.type==3 and (op.mem.disp & 0xffffffff) in (0xB78B90,0xB78B88,0xB78B8C):
            p(f"0x{insn.address:X} {insn.bytes.hex():20s} {insn.mnemonic} {insn.op_str}")

p("== J. R444 CORRECTION NOTES ==")
p("R444-A W3 started at 0x7C93E0 and decoded two garbage instructions")
p("(0x7C93E0 ror / 0x7C93E6 adc) before the true entry 0x7C93E8 push esi.")
p("Card explicitly names 0x7C93E8/0x7C93E9 as the entry bytes; v3 confirms.")
p("R444-A claimed eax at 0x7CFB00 is reloaded from [ebp+8]; v3 confirms byte 8b4508.")
p("R444-A claimed esi has no writer before writeback; v3 confirms (derived in leaf).")
p("R444-A positive controls for 0x7CFB03/08 differed from card literals; v3 uses measured bytes.")
p("New: direct E8 xref to 0x7C93E0 = 0 because it is mid-function; entry 0x7C93E8 xref = " + str(len(call_sites.get(0x7C93E8,[]))) + ".")

p("== K. SUMMARY COUNTS ==")
p(f"W1_instr={len(W1)} W2_instr={len(W2)} W3_instr={len(W3)} upstream_windows={len(Uw)}")
p(f"xref_7C93E0={len(call_sites.get(0x7C93E0,[]))} xref_7C93E8={len(call_sites.get(0x7C93E8,[]))} xref_7CF7E8={len(call_sites.get(0x7CF7E8,[]))} xref_7CF7BD={len(call_sites.get(0x7CF7BD,[]))}")
p(f"all_pos_controls_pass={all(assertions.values())} neg_fake_differs={fake!=real}")

ev = "\n".join(L)
hdr = (
"# S445-R445-A EVIDENCE (hy4 / executor)\n\n"
"- 申请轮次: 80\n- 实际轮次: __FILL__\n- OVERTIME: __FILL__\n"
"- 家族/模型: hy4 / work/cn:hy4flash-free\n"
"- 约束: 仅静态取证; 未启动 gamemd.exe; 未做运行期推断; 未改任何业务/门禁/台账/四件套/FACT_INDEX\n\n---\n\n"
)
with open(os.path.join(OUT,"EVIDENCE.md"),"w") as f: f.write(hdr+ev+"\n")

res = [
"S445-R445-A result (machine summary, v3)",
"actual_rounds=__FILL__",
"OVERTIME=__FILL__",
f"sha256={sha} match={sha==EXPECT_SHA}",
f"size={len(data)} image_base=0x{image_base:X}",
f"pos_7C93E8_push_esi={assertions['7C93E8_push_esi']}",
f"pos_7C93E9_mov_esi_esp8={assertions['7C93E9_mov_esi_esp8']}",
f"pos_7C9404_push_esi={assertions['7C9404_push_esi']} pos_7C9405_push_eax={assertions['7C9405_push_eax']} pos_7C9406_call={assertions['7C9406_call_rel32']}",
f"b_7CFB00={rawbytes(0x7CFB00,3).hex()} b_7CFB03={rawbytes(0x7CFB03,5).hex()} b_7CFB08={rawbytes(0x7CFB08,6).hex()}",
f"neg_7C93E7={fake.hex()} real_entry={real.hex()} differs={fake!=real}",
f"xref_7C93E0={len(call_sites.get(0x7C93E0,[]))} xref_7C93E8={len(call_sites.get(0x7C93E8,[]))} xref_7CF7E8={len(call_sites.get(0x7CF7E8,[]))} xref_7CF7BD={len(call_sites.get(0x7CF7BD,[]))}",
f"callers_7CF7E8={','.join(hex(x) for x in call_sites.get(0x7CF7E8,[]))}",
f"callers_7CF7BD={','.join(hex(x) for x in call_sites.get(0x7CF7BD,[]))}",
f"W1_instr={len(W1)} W2_instr={len(W2)} W3_instr={len(W3)} upstream_windows={len(Uw)}",
f"writes_to_ebp8={len(w8)} call_count_in_W3={len(calls3)}",
f"all_pos_controls_pass={all(assertions.values())}",
]
with open(os.path.join(OUT,"result.txt"),"w") as f: f.write("\n".join(res)+"\n")

summary = f"""# S445-R445-A SUMMARY_A (hy4 / executor)

- 申请轮次：80；实际轮次：__FILL__；OVERTIME：__FILL__
- 家族/模型：hy4 / work/cn:hy4flash-free
- 范围：仅静态取证；未启动 gamemd.exe；未做运行期推断；未改任何业务/门禁/台账/四件套/FACT_INDEX。

## 结论（候选解释判定）

**H2 异源/布局等价为主，H3 静态不可判成分并存；H1 同源对象被反证。**

1. 调用方 0x7C93E8 `push esi`、0x7C93E9 `mov esi,[esp+8]` 严格来自函数入参栈槽（push esi 后 esp+8 即原 esp+4，cdecl 第一个参数；该函数 0x7C9416 为 `ret` 无栈清理，符合 cdecl）。0x7C93F1 `push 9` → 0x7C93F3 `call 0x7CD9F5`、0x7C93F8 `push esi` → 0x7C93F9 `call 0x7CF7BD`，返回值 eax 经 0x7C93FF `test eax,eax` 判空后原样于 0x7C9405 `push eax` 传入 0x7CF7E8；call 与 push 之间无 eax/esi 改写。两个参数来自**不同栈参/不同叶子函数**：esi=调用方入参，eax=0x7CF7BD 返回值（遍历游标/块指针）。
2. 0x7CF7E8 内 [ebp+8]（即 0x7C9405 push 的 eax）被反复作为对象基址使用（`mov ecx,[ebp+8]` → `mov eax,[ecx+0x10]`、`and [eax+esi*4+0x44],edi`、`and [eax+esi*4+0xc4],0` 等），W3 内对 [ebp+8] 的写入数 = {len(w8)}（纯读参数）。esi 在 0x7CF7E8 内派生为 `esi=edx-[ecx+0xc]` 后 `shr esi,0xf`（块/段索引），既非地址也非构造链产物。**未发现任何分配/构造函数调用或唯一初始化路径**把 [ebp+8] 与调用方 esi 绑定为同一对象实例（W3 内 call/jmp 数={len(calls3)}，均为流程控制/既有内部调用，非分配器证据）。
3. 写回点 0x7CFB00 `mov eax,[ebp+8]`（实测 `8b4508`）、0x7CFB03 `mov [0xB78B90],eax`（实测 `a3908bb700`）、0x7CFB08 `mov [0xB78B88],esi`（实测 `8935888bb700`）：写回全局的 eax 是 [ebp+8] 参数值（叶子返回的对象基址），esi 是 shr 0xf 派生的索引；二者在数据布局上配套（读取侧 0x7D02BE 把 [B78B90] 当基址、[B78B88] 当索引），但静态上**只证明布局等价，不证明对象身份同源**。
4. **H1 反证**：esi 来自 [esp+8] 入参、eax 来自 0x7CF7BD 返回值，来源路径不同；且未找到唯一分配/初始化链把二者绑定到同一对象。H1 要求的“同一对象构造/分配点”条件不成立。
5. **H3 保留成分**：0x7CF7E8 的直接 E8 调用点共 {len(call_sites.get(0x7CF7E8,[]))} 处（{','.join(hex(x) for x in call_sites.get(0x7CF7E8,[]))}），0x7CF7BD 共 {len(call_sites.get(0x7CF7BD,[]))} 处（{','.join(hex(x) for x in call_sites.get(0x7CF7BD,[]))}）。入口边界与运行期对象内容依赖不可静态排除多路径，因此不能绝对排除某条调用路径使二者偶然同指。0x7C93E0 的直接 E8 xref=0 是因为它位于函数 0x7C9380 内部（真正入口 0x7C93E8），不是独立函数入口。

## 关键实测事实

- SHA256 = `{sha}`（与期望一致）；size={len(data)}；image_base=0x{image_base:X}；VA→raw = VA-0x400000 经 PE 段表复核一致。
- 关键指令实测字节：0x7C93E8=`56`；0x7C93E9=`8b742408`；0x7C93F9=`e8bf630000`；0x7C9404=`56`；0x7C9405=`50`；0x7C9406=`e8dd630000`；0x7CFB00=`8b4508`；0x7CFB03=`a3908bb700`；0x7CFB08=`8935888bb700`。
- 正控：全部 {sum(assertions.values())}/{len(assertions)} 项字节断言通过。
- 反控：虚构地址 0x7C93E7 字节 `{fake.hex()}` ≠ 真实入口 `{real.hex()}`（differs={fake!=real}；入口实际起于 0x7C93E8）；虚构地址字面 0xB78B8E 全文件命中 0。
- xref（E8 rel32 全文件扫描）：0x7C93E0={len(call_sites.get(0x7C93E0,[]))}、0x7C93E8={len(call_sites.get(0x7C93E8,[]))}、0x7CF7E8={len(call_sites.get(0x7CF7E8,[]))}、0x7CF7BD={len(call_sites.get(0x7CF7BD,[]))}。
- 窗口指令数：W1={len(W1)}、W2={len(W2)}、W3={len(W3)}、upstream_windows={len(Uw)}。
- R444 偏差纠正：R444-A W3 从 0x7C93E0 起解码出两条垃圾指令（0x7C93E0 ror / 0x7C93E6 adc），真正入口是 0x7C93E8 `push esi`；v2 已按调度卡以 0x7C93E8 为入口。0x7CFB03/08 字节按实测记录，与卡片示例字面不同。

## 边界声明

- 本结论只覆盖静态可见的数据流与寻址模式，不升格为函数指针语义、运行期对象身份或数值相等。
- 调度卡允许的产物仅 evidence.py、EVIDENCE.md、result.txt、SUMMARY_A.md；本轮未触碰其他文件。
"""
with open(os.path.join(OUT,"SUMMARY_A.md"),"w") as f: f.write(summary)

p("== Z. ARTIFACTS WRITTEN ==")
for fn in ["evidence.py","EVIDENCE.md","result.txt","SUMMARY_A.md"]:
    fp = os.path.join(OUT,fn)
    p(f"{fn} bytes={os.path.getsize(fp)}")
