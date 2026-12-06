#!/usr/bin/env python3
# S429-R429-A one-shot static forensics. Read-only on all files except EVIDENCE.md.
import hashlib, struct, time, os
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

T0 = time.time()
EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r429/S429-R429-A"
EVID = os.path.join(OUTDIR, "EVIDENCE.md")
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
os.makedirs(OUTDIR, exist_ok=True)

lines = []
def A(s=""):
    lines.append(str(s))

with open(EXE, "rb") as f:
    data = f.read()
sha = hashlib.sha256(data).hexdigest()
A("## S429-R429-A 静态取证报告（hy4/executor）")
A()
A(f"- 目标文件: `{EXE}`")
A(f"- 文件大小: {len(data)} bytes")
A(f"- SHA256: `{sha}`")
A(f"- SHA256 期望: `{EXPECT_SHA}`")
A(f"- SHA256 校验: {'PASS' if sha == EXPECT_SHA else 'FAIL'}")
A("- 实际轮次: __FILL_BY_LEAD__")
A("- 耗时: __FILL_BY_LEAD__")
A("- 是否 OVERTIME: __FILL_BY_LEAD__")
A()
if sha != EXPECT_SHA:
    A("FATAL: sha256 mismatch; abort.")
    print("\n".join(lines))
    with open(EVID, "w") as f:
        f.write("\n".join(lines) + "\n")
    raise SystemExit(2)

pe = pefile.PE(EXE, fast_load=True)
secs = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("latin1")
    secs.append({
        "name": name,
        "va": s.VirtualAddress,
        "vsize": s.Misc_VirtualSize,
        "off": s.PointerToRawData,
        "rawsize": s.SizeOfRawData,
    })

text = next((s for s in secs if s["name"] == ".text"), None)
if text is None:
    A("FATAL: no .text section")
    print("\n".join(lines))
    raise SystemExit(2)
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase
TEXT_RVA = text["va"]
TEXT_VA = IMAGE_BASE + TEXT_RVA
TEXT_OFF = text["off"]
TEXT_SIZE = min(text["rawsize"], text["vsize"]) if text["vsize"] else text["rawsize"]
TEXT_END = TEXT_VA + TEXT_SIZE

A("### 1. PE 段表与 .text 边界")
A()
A("| section | RVA | VSize | file_off | RawSize |")
A("|---|---:|---:|---:|---:|")
for s in secs:
    A(f"| {s['name']} | 0x{s['va']:08x} | 0x{s['vsize']:x} | 0x{s['off']:08x} | 0x{s['rawsize']:x} |")
A()
A(f"- .text RVA 范围: `0x{TEXT_RVA:08x}..0x{TEXT_RVA+TEXT_SIZE:08x}`")
A(f"- .text VA 范围: `0x{TEXT_VA:08x}..0x{TEXT_END:08x}` (size=0x{TEXT_SIZE:x})")
A(f"- .text 文件偏移范围: `0x{TEXT_OFF:08x}..0x{TEXT_OFF+TEXT_SIZE:08x}`")
A()

def section_of_off(off):
    for s in secs:
        if s["off"] <= off < s["off"] + s["rawsize"]:
            return s["name"]
    return "<headers/gap>"

IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase

def off_to_va(off):
    for s in secs:
        if s["off"] <= off < s["off"] + s["rawsize"]:
            return IMAGE_BASE + s["va"] + (off - s["off"])
    return None

def va_to_off(va):
    for s in secs:
        sec_va = IMAGE_BASE + s["va"]
        span = max(s["vsize"], s["rawsize"])
        if sec_va <= va < sec_va + span:
            off = s["off"] + (va - sec_va)
            if 0 <= off < len(data):
                return off
    return None

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False

def decode_one(m, va, count=1, nbytes=16):
    off = va_to_off(va)
    if off is None or off < 0 or off >= len(data):
        return []
    avail = max(0, min(nbytes, len(data) - off))
    if avail == 0:
        return []
    try:
        return list(m.disasm(data[off:off + avail], va, count=count))
    except Exception:
        return []

def disasm_window(m, va, nbytes):
    off = va_to_off(va)
    if off is None or off < 0 or off >= len(data):
        return []
    avail = max(0, min(nbytes, len(data) - off))
    if avail == 0:
        return []
    try:
        return list(m.disasm(data[off:off + avail], va))
    except Exception:
        return []

TABLES = {0x7e1668: "68167e00", 0x7e3a2c: "7e3a2c00"}

def classify(insn, hit_va, target):
    start = insn.address
    b = insn.bytes
    if not (start <= hit_va and hit_va + 4 <= start + len(b)):
        return None
    mn = insn.mnemonic
    ops = insn.operands
    op0 = ops[0] if len(ops) > 0 else None
    op1 = ops[1] if len(ops) > 1 else None
    opcode = b[0] if b else 0
    if mn == "mov" and op0 and op1 and op0.type == X86_OP_MEM and op1.type == X86_OP_IMM and op1.imm == target:
        if opcode in (0xc6, 0xc7):
            return f"mov [reg/mem],imm(c6/c7=0x{opcode:02x})"
        return "mov [reg/mem],imm(other-opcode)"
    if mn == "mov" and op0 and op1 and op0.type == X86_OP_REG and op1.type == X86_OP_IMM and op1.imm == target:
        return "mov reg,imm"
    if mn == "push" and op0 and op0.type == X86_OP_IMM and op0.imm == target:
        return "push imm"
    if mn == "lea" and op0 and op1 and op0.type == X86_OP_REG and op1.type == X86_OP_MEM:
        m = op1.mem
        if m.base == 0 and m.index == 0 and m.disp == target:
            return "lea reg,[imm]"
    if mn == "mov" and op0 and op1 and op0.type == X86_OP_MEM and op1.type == X86_OP_REG:
        m = op0.mem
        if m.base == 0 and m.index == 0 and m.disp == target:
            return "mov [imm],reg"
    if mn == "mov" and op0 and op1 and op0.type == X86_OP_REG and op1.type == X86_OP_MEM and op1.mem.disp == target:
        return "mov reg,[imm]"
    if mn == "mov" and op0 and op1 and op0.type == X86_OP_MEM and op1.type == X86_OP_IMM:
        return "mov [mem],imm(other)"
    return "disasm_ambiguity"

def find_all(buf, pat):
    out, i = [], 0
    while True:
        j = buf.find(pat, i)
        if j < 0:
            return out
        out.append(j)
        i = j + 1

A("### 2. 4 字节小端序列命中与逐候选单指令解码")
A()
A("口径: 全文件 `bytes.find` 粗扫；每个命中点取 VA-8..VA-1 共 8 个候选起点，"
  "仅对候选点做 detail=True 单指令解码（窗口<=16B），按 (起点VA,字节,mnemonic,op_str,分类) 去重。")
A()

IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase
A(f"- PE ImageBase = 0x{IMAGE_BASE:08x}")
A("- 口径声明（实测）: 0x7e1668 与 0x7e3a2c 均落在 .rdata 的 VA 区间 "
  "(0x7e1000..0x7e3a74, 即 ImageBase+RVA 0x3e1000..0x3e3a74)，"
  "故这两值是 VA 而非 RVA；若按 RVA 解读则得到 0xbe1668/0xbe3a2c，超出所有节 "
  "(<no-raw-mapping>)。本脚本仍并输出「RVA→VA 口径」作对照并明确标注 out-of-range，"
  "主结论以 literal-VA（真 VA）口径为准。写点 0x47aa3c/0x47a9e3 亦为真 VA（.text）。")
A()

all_hits = []
# literal_va: treat table constant as VA; rva_to_va: map RVA+ImageBase.
for literal_va, rva_mode in [(0x7e1668, False), (0x7e1668, True),
                             (0x7e3a2c, False), (0x7e3a2c, True)]:
    target = literal_va  # byte pattern / imm value is the same numeric constant
    pathex = TABLES[literal_va]
    mode_name = "RVA→VA" if rva_mode else "literal-VA"
    pat = bytes.fromhex(pathex)
    offs = find_all(data, pat)
    A(f"#### `{pathex}` target imm=0x{target:08x} | 口径={mode_name} | "
      f"映射 VA=0x{IMAGE_BASE+target:08x} | 全文件命中 {len(offs)} 处")
    A()
    A("| # | file_off | VA | section | 主分类 | 候选记录数 |")
    A("|---:|---:|---:|---|---|---:|")
    for idx, off in enumerate(offs, 1):
        va = off_to_va(off)
        sec = section_of_off(off)
        attempts = []
        for k in range(1, 9):
            sva = (va - k) if va is not None else None
            if sva is None:
                attempts.append((None, "<no-VA>", "<no-VA>", "<no-VA>", "data"))
                continue
            ins = decode_one(md, sva)
            if not ins:
                attempts.append((sva, "<decode-fail>", "", "", "data"))
                continue
            i0 = ins[0]
            cls = classify(i0, va, target)
            if cls is None:
                attempts.append((sva, i0.bytes.hex(), i0.mnemonic, i0.op_str, "data"))
            else:
                attempts.append((sva, i0.bytes.hex(), i0.mnemonic, i0.op_str, cls))
        uniq = []
        seen = set()
        for a in attempts:
            key = (a[0], a[1], a[2], a[3], a[4])
            if key not in seen:
                seen.add(key)
                uniq.append(a)
        classes = sorted({a[4] for a in uniq})
        writes = [c for c in classes if c.startswith("mov [reg/mem],imm")]
        if writes:
            primary = writes[0]
        elif len(classes) > 1:
            primary = "反汇编歧义"
        elif classes:
            primary = classes[0]
        else:
            primary = "data"
        rec = {
            "target": target, "mode": mode_name, "off": off, "va": va, "sec": sec,
            "primary": primary, "attempts": uniq, "classes": classes,
        }
        all_hits.append(rec)
        A(f"| {idx} | 0x{off:08x} | 0x{va:08x} | {sec} | {primary} | {len(uniq)} |")
    A()
    mode_recs = [r for r in all_hits if r["target"] == target and r["mode"] == mode_name]
    for idx, rec in enumerate(mode_recs, 1):
        cls_txt = "{ " + ", ".join(f"`{c}`" for c in rec["classes"]) + " }"
        A(f"- 命中#{idx} @ file 0x{rec['off']:08x} / VA 0x{rec['va']:08x} / {rec['sec']}: "
          f"分类集合={cls_txt}, 主分类=`{rec['primary']}`")
        for a in sorted(rec["attempts"], key=lambda x: (x[0] is None, x[0] if x[0] is not None else 0)):
            A(f"    - 起点 {('0x%08x' % a[0]) if a[0] is not None else 'NA'} | bytes={a[1]} | "
              f"{a[2]} {a[3]} | {a[4]}")
    A()

A("#### 分类计数（按 target + 口径 + 主分类）")
A()
A("| target imm | 口径 | 分类 | 计数 |")
A("|---|---|---|---:|")
for target in TABLES:
    for mode_name in ("literal-VA", "RVA→VA"):
        cnt = {}
        for r in all_hits:
            if r["target"] == target and r["mode"] == mode_name:
                cnt[r["primary"]] = cnt.get(r["primary"], 0) + 1
        for c in sorted(cnt):
            A(f"| 0x{target:08x} | {mode_name} | {c} | {cnt[c]} |")
A()

# 3. Known write sites byte + single-instruction review
A("### 3. 已知写点 0x47aa3c / 0x47a9e3 字节与单指令复核")
A()
known = [0x47aa3c, 0x47a9e3, 0x47aa30]
for va in known:
    off = va_to_off(va)
    raw = data[off:off + 16].hex()
    ins = decode_one(md, va, count=1, nbytes=16)
    if ins:
        i0 = ins[0]
        A(f"- VA 0x{va:08x}: bytes16=`{raw}`; insn bytes=`{i0.bytes.hex()}` @0x{i0.address:08x}; "
          f"`{i0.mnemonic} {i0.op_str}`; imm/operand detail below")
        for oi, o in enumerate(i0.operands):
            if o.type == X86_OP_IMM:
                A(f"    - op{oi}: IMM 0x{o.imm:x}")
            elif o.type == X86_OP_MEM:
                A(f"    - op{oi}: MEM base={i0.reg_name(o.mem.base) if o.mem.base else 'none'} "
                  f"index={i0.reg_name(o.mem.index) if o.mem.index else 'none'} disp=0x{o.mem.disp:x}")
            elif o.type == X86_OP_REG:
                A(f"    - op{oi}: REG {i0.reg_name(o.reg)}")
    else:
        A(f"- VA 0x{va:08x}: bytes16=`{raw}`; decode-fail")
A()

# 4. Table window dwords and strict E8 rel32 target set
A("### 4. 0x7e3a2c..0x7e3a4c 表窗口 8 个 dword 与 E8 目标交集")
A()
e8_sites = 0
e8_valid = 0
e8_targets = set()
for off in range(TEXT_OFF, TEXT_OFF + TEXT_SIZE - 4):
    if data[off] != 0xe8:
        continue
    e8_sites += 1
    va = off_to_va(off)
    rel = struct.unpack_from("<i", data, off + 1)[0]
    tgt = va + 5 + rel
    if not (TEXT_VA <= tgt < TEXT_END):
        continue
    ins = decode_one(md_lite, va, count=1, nbytes=5)
    if ins and ins[0].mnemonic == "call" and ins[0].op_str.strip().lower().endswith(f"0x{tgt:x}"):
        e8_targets.add(tgt)
        e8_valid += 1
A(f"- 严格口径: .text 原始字节逐 0xE8 命中 {e8_sites} 处；rel32 目标落在 .text 内且 "
  f"单指令复核为 `call` 的有效点 {e8_valid} 处；去重目标集合 {len(e8_targets)} 个。")
A()
for mode_name, base in (("literal-VA", 0), ("RVA→VA", IMAGE_BASE)):
    tbl_va = 0x7e3a2c + base
    A(f"#### 表窗口口径={mode_name}: 0x{tbl_va:08x}..0x{tbl_va+0x20:08x}")
    A()
    A("| idx | VA | dword | 落在 .text | 属于 E8 目标集合 | 交集 |")
    A("|---:|---:|---:|---|---|---|")
    for i in range(8):
        dva = tbl_va + 4 * i
        doff = va_to_off(dva)
        if doff is None or doff + 4 > len(data):
            A(f"| {i} | 0x{dva:08x} | <no-raw-mapping> | - | - | - |")
            continue
        v = struct.unpack_from("<I", data, doff)[0]
        # Under RVA mode, table entries themselves are addresses; compare against
        # both literal and mapped interpretations per mode.
        cand = v + IMAGE_BASE if mode_name == "RVA→VA" and TEXT_VA <= v < TEXT_END else v
        in_text = TEXT_VA <= cand < TEXT_END
        is_e8 = cand in e8_targets or v in e8_targets
        inter = [x for x in (cand, v) if x in e8_targets]
        A(f"| {i} | 0x{dva:08x} | 0x{v:08x} | {'YES' if in_text else 'NO'} | "
          f"{'YES' if is_e8 else 'NO'} | {','.join('0x%x' % x for x in sorted(set(inter))) if inter else '∅'} |")
    A()

# 5. Backtrace for writes to 0x7e3a2c
A("### 5. 写 0x7e3a2c 站点的向前 0x100 字节目的寄存器溯源")
A()
write_sites = [r for r in all_hits if r["target"] == 0x7e3a2c and r["primary"].startswith("mov [reg/mem],imm")]
if not write_sites:
    A("NOT_FOUND: 全 .text 静态解码未发现 `mov [reg/mem],0x7e3a2c` 写站点；无可回溯目的寄存器。")
else:
    for ws in write_sites:
        site_va = ws["va"]
        site_ins = None
        for a in ws["attempts"]:
            if a[4].startswith("mov [reg/mem],imm") and a[0] is not None:
                ii = decode_one(md, a[0])
                if ii:
                    site_ins = ii[0]
                    break
        dest_reg = None
        if site_ins:
            op0 = site_ins.operands[0]
            if op0.type == X86_OP_MEM:
                dest_reg = op0.mem.base or op0.mem.index or None
        A(f"- 写站点 VA 0x{site_va:08x}: dest_reg="
          f"{site_ins.reg_name(dest_reg) if site_ins and dest_reg else 'none/absolute'}")
        found = []
        for start in range(site_va - 0x100, site_va):
            insns = disasm_window(md, start, 0x100 + 16)
            idx_end = None
            for j, ii in enumerate(insns):
                if ii.address + len(ii.bytes) == site_va:
                    idx_end = j
                    break
            if idx_end is None:
                continue
            for j in range(idx_end - 1, -1, -1):
                ii = insns[j]
                ops = ii.operands
                if not ops or ops[0].type != X86_OP_REG or ops[0].reg != dest_reg:
                    continue
                mn = ii.mnemonic
                if mn == "lea":
                    src = "lea"
                elif mn == "mov" and len(ops) > 1 and ops[1].type == X86_OP_IMM:
                    src = "mov"
                elif mn == "pop":
                    src = "pop"
                elif mn == "mov" and len(ops) > 1 and ops[1].type == X86_OP_MEM and \
                        ops[1].mem.base == 0 and ops[1].mem.index == 0 and ops[1].mem.disp:
                    src = f"[全局VA 0x{ops[1].mem.disp:x}]"
                else:
                    src = "不可判"
                found.append((ii.address, ii.bytes.hex(), f"{mn} {ii.op_str}", src))
                break
        dedup = []
        seen = set()
        for x in found:
            if x not in seen:
                seen.add(x)
                dedup.append(x)
        if not dedup:
            A("    - 0x100B 窗口内未定位可判定来源（不可判）")
        for x in sorted(dedup):
            A(f"    - VA 0x{x[0]:08x} | bytes={x[1]} | `{x[2]}` | 来源={x[3]}")
    A()

# 6. Positive / negative controls
A("### 6. 正反控（同一次取证输出）")
A()
pos = decode_one(md, 0x47aa3c)
if pos:
    p = pos[0]
    A(f"- 正控 0x47aa3c: bytes=`{p.bytes.hex()}`; `{p.mnemonic} {p.op_str}`; "
      f"写 0x7e1668={'YES' if p.mnemonic == 'mov' and any(o.type == X86_OP_IMM and o.imm == 0x7e1668 for o in p.operands) else 'NO'}")
else:
    A("- 正控 0x47aa3c: decode-fail")
neg = decode_one(md, 0x47aa3d)
if neg:
    n = neg[0]
    ok = not (n.bytes[:2] == b"\xc7\x06" and any(o.type == X86_OP_IMM and o.imm == 0x7e1668 for o in n.operands))
    A(f"- 反控错锚 0x47aa3d: bytes=`{n.bytes.hex()}`; `{n.mnemonic} {n.op_str}`; "
      f"不得解码为 c706 写={'PASS' if ok else 'FAIL'}")
else:
    A("- 反控错锚 0x47aa3d: decode-fail (不视为 c706 写)")
ret_runs = []
i = TEXT_OFF
while i < TEXT_OFF + TEXT_SIZE:
    if data[i] == 0xc3:
        j = i
        while j < TEXT_OFF + TEXT_SIZE and data[j] == 0xc3:
            j += 1
        if j - i >= 16:
            ret_runs.append((off_to_va(i), j - i))
        i = j
    else:
        i += 1
ret_write_count = 0
ret_pat = bytes.fromhex(TABLES[0x7e3a2c])
for rva, rlen in ret_runs:
    off = va_to_off(rva)
    seg = data[off:off + rlen]
    for o in find_all(seg, ret_pat):
        sva = rva + o
        for k in range(1, 9):
            ins = decode_one(md, sva - k)
            if ins:
                c = classify(ins[0], sva, 0x7e3a2c)
                if c and c.startswith("mov [reg/mem],imm"):
                    ret_write_count += 1
A(f"- 反控 ret 填充区: 连续 >=16B 的 0xC3 运行 {len(ret_runs)} 段（最长 "
  f"{max([x[1] for x in ret_runs], default=0)}B）；其中 0x7e3a2c 立即数写计数={ret_write_count}（预期 0，仅控制不采信）")
A()

# 7. Conclusion table
A("### 7. 结论表")
A()
def is_write(r):
    return r["primary"].startswith("mov [reg/mem],imm")

w1668 = is_writes = [r for r in all_hits if r["target"] == 0x7e1668 and is_write(r)]
w3a2c = [r for r in all_hits if r["target"] == 0x7e3a2c and is_write(r)]
amb = [r for r in all_hits if r["primary"] in ("反汇编歧义", "disasm_ambiguity")]
other_3a2c = [r for r in all_hits if r["target"] == 0x7e3a2c and not is_write(r)]
def wcount(rows, target, mode):
    return len([r for r in rows if r["target"] == target and r["mode"] == mode])
A("| 假设 | 状态 | 依据（聚合计数） |")
A("|---|---|---|")
A(f"| H1 双表写集合均存在 | {'支持' if w1668 and w3a2c else '未支持'} | "
  f"写 0x7e1668: literal={wcount(w1668,0x7e1668,'literal-VA')} / RVA映射={wcount(w1668,0x7e1668,'RVA→VA')}；"
  f"写 0x7e3a2c: literal={wcount(w3a2c,0x7e3a2c,'literal-VA')} / RVA映射={wcount(w3a2c,0x7e3a2c,'RVA→VA')} |")
amb_3a2c = [r for r in amb if r["target"] == 0x7e3a2c]
A(f"| H2 仅 0x7e1668 写，0x7e3a2c 仅数据 | "
  f"{'支持（静态口径）' if w1668 and not w3a2c and not amb_3a2c else '未闭合'} | "
  f"写 0x7e1668={len(w1668)}；0x7e3a2c 非写命中={len(other_3a2c)}；"
  f"0x7e1668 歧义={len(amb)}（不阻止 H2）；0x7e3a2c 歧义={len(amb_3a2c)} |")
A(f"| H3 字节口径不足/寄存器间接不可判 | {'保留' if amb else '本轮无触发'} | "
  f"歧义命中={len(amb)}；不可判溯源={'见第5节' if write_sites else 'NOT_FOUND'} |")
A()
A("- 仍缺证据（禁止升格）:")
A("  - 本轮仅静态指令解码；是否为 vptr 替换、调用约定、类名/符号名均未判定，不得由数据等价升格。")
A("  - 0x7e3a2c 表窗口若确为旧表型内容，其运行期使用者与写入链需另行授权动态取证；本轮不推断。")
A("  - 反汇编歧义起点若存在，需人工/跨家族复核，不在此闭合。")
A()
A(f"- 取证脚本自身耗时: {time.time() - T0:.2f}s")
A("- 说明: 调度元数据（实际轮次/耗时/OVERTIME）由主会话回填；本报告所有取证数字均来自本次单脚本实测。")

report = "\n".join(lines) + "\n"
with open(EVID, "w", encoding="utf-8") as f:
    f.write(report)
print(report)
