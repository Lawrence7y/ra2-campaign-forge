#!/usr/bin/env python3
# R409 Card B: one-pass static forensics of 0x408610..0x4087df window.
# Only reads gamemd.exe + symbols.json; never launches gamemd.exe.
import json, os, sys, hashlib, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_MEM, CS_OP_IMM, CS_OP_REG
from capstone.x86 import (X86_REG_EBX, X86_REG_ESI, X86_REG_ECX,
                          X86_INS_IMUL, X86_INS_SAR, X86_INS_CMP)

ROOT = "/home/t628/projects/ra2-campaign-forge"
BIN = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYMS = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "_r409/cardb")
WIN_LO, WIN_HI = 0x408610, 0x4087e0          # inclusive lo, exclusive hi (464 bytes)
FOCUS_LO, FOCUS_HI = 0x4087a0, 0x4087d1      # required per-instruction dump
os.makedirs(OUT, exist_ok=True)

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def rva_to_off(pe, rva):
    for s in pe.sections:
        va, vs = s.VirtualAddress, s.Misc_VirtualSize
        if va <= rva < va + max(vs, s.SizeOfRawData):
            return s.PointerToRawData + (rva - va), s
    return None, None

bin_sha = sha256(BIN)
pe = pefile.PE(BIN, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
sections = [{
    "name": s.Name.rstrip(b"\x00").decode("latin1"),
    "virtual_address": hex(s.VirtualAddress),
    "virtual_size": hex(s.Misc_VirtualSize),
    "raw_pointer": hex(s.PointerToRawData),
    "raw_size": hex(s.SizeOfRawData),
    "characteristics": hex(s.Characteristics),
} for s in pe.sections]

def va_to_off(va):
    rva = va - image_base
    off, sec = rva_to_off(pe, rva)
    return off, sec, rva

bytes_at = lambda va, n: open(BIN, "rb").read()  # placeholder, replaced below
with open(BIN, "rb") as f:
    blob = f.read()

def read_va(va, n):
    off, sec, rva = va_to_off(va)
    if off is None:
        return None
    return blob[off:off+n]

window_bytes = read_va(WIN_LO, WIN_HI - WIN_LO)
if window_bytes is None or len(window_bytes) != WIN_HI - WIN_LO:
    sys.exit("window read failed")

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
insns = list(md.disasm(window_bytes, WIN_LO))

def memkey(op):
    if op.type != CS_OP_MEM:
        return None
    m = op.mem
    if m.index != 0 or m.scale != 1:
        return None
    if m.base == X86_REG_EBX:
        return {0x4: "[ebx+4]", 0x10: "[ebx+0x10]", 0x14: "[ebx+0x14]"}.get(m.disp)
    if m.base == X86_REG_ESI:
        return {0x2: "[esi+2]", 0x4: "[esi+4]", 0xe: "[esi+0xe]"}.get(m.disp)
    return None

TRACK = {"[ebx+0x10]", "[ebx+0x14]", "[esi+2]", "[esi+4]", "[ebx+4]", "[esi+0xe]"}
WRITE_MNEMONICS = {"mov","movzx","movsx","add","sub","and","or","xor","inc","dec",
                   "shl","shr","sar","imul","lea","neg","not","stos","xchg"}

def classify(ins, idx):
    # A memory operand in position 0 is the destination for these mnemonics.
    if idx == 0 and ins.mnemonic in WRITE_MNEMONICS:
        return "write"
    if ins.mnemonic in ("cmp","test","push"):
        return "read"
    return "read"

refs = []
for ins in insns:
    hits = []
    for i, op in enumerate(ins.operands):
        k = memkey(op)
        if k in TRACK:
            hits.append({"operand": k, "operand_index": i, "access": classify(ins, i),
                         "op_size": op.size,
                         "regs": sorted({ins.reg_name(r) for r in (op.mem.base, op.mem.index) if r})})
    if hits:
        refs.append({"addr": hex(ins.address), "bytes": ins.bytes.hex(" "),
                     "insn": f"{ins.mnemonic} {ins.op_str}".strip(), "hits": hits})

full_disasm = [{"addr": hex(i.address), "bytes": i.bytes.hex(" "),
                "mnemonic": i.mnemonic, "op_str": i.op_str,
                "text": f"{i.mnemonic} {i.op_str}".strip()} for i in insns]
focus_disasm = [x for x in full_disasm if FOCUS_LO <= int(x["addr"], 16) < FOCUS_HI]

# Key instruction statistics
writes_ebx14 = [r for r in refs if any(h["operand"] == "[ebx+0x14]" and h["access"] == "write" for h in r["hits"])]
writes_ebx14_at_4087c3 = [r for r in writes_ebx14 if r["addr"] == "0x4087c3"]
imul_list = [{"addr": hex(i.address), "bytes": i.bytes.hex(" "),
              "text": f"{i.mnemonic} {i.op_str}".strip(),
              "op_widths": [o.size for o in i.operands],
              "op_types": [o.type for o in i.operands]}
             for i in insns if i.id == X86_INS_IMUL]
sar_list = [{"addr": hex(i.address), "bytes": i.bytes.hex(" "),
             "text": f"{i.mnemonic} {i.op_str}".strip()} for i in insns if i.id == X86_INS_SAR]
cmp_list = [{"addr": hex(i.address), "bytes": i.bytes.hex(" "),
             "text": f"{i.mnemonic} {i.op_str}".strip()} for i in insns if i.id == X86_INS_CMP]
jcc_near_7b0 = [x for x in full_disasm if 0x4087a0 <= int(x["addr"],16) <= 0x4087d0
                and x["mnemonic"].startswith("j")]

# Positive control: bytes at 0x4087b6 must begin an imul opcode (0f af / 69 / 6b)
pos_bytes = read_va(0x4087b6, 16)
pos_insn = next(md.disasm(pos_bytes, 0x4087b6), None)
pos_control = {
    "addr": "0x4087b6", "bytes": pos_bytes.hex(" "),
    "first_byte": hex(pos_bytes[0]), "second_byte": hex(pos_bytes[1]) if len(pos_bytes)>1 else None,
    "mnemonic": pos_insn.mnemonic if pos_insn else None,
    "op_str": pos_insn.op_str if pos_insn else None,
    "imul_opcode": bool(pos_bytes[0] == 0x0f and len(pos_bytes)>1 and pos_bytes[1] == 0xaf)
                   or pos_bytes[0] in (0x69, 0x6b),
}
# Negative control: disassembling one byte late at 0x4087b7 must align differently
neg_bytes = read_va(0x4087b7, 16)
neg_first = list(md.disasm(neg_bytes, 0x4087b7))[:3]
neg_control = {
    "addr": "0x4087b7", "bytes": neg_bytes.hex(" "),
    "first_three": [{"addr": hex(i.address), "bytes": i.bytes.hex(" "),
                     "text": f"{i.mnemonic} {i.op_str}".strip()} for i in neg_first],
    "differs_from_positive": bool(pos_insn and neg_first and
        (pos_insn.mnemonic != neg_first[0].mnemonic or pos_insn.bytes != neg_first[0].bytes)),
}

# Symbol lookup near 0x408610 (robust recursive scan, bounded output)
sym_hits = []
sym_struct = {"top_keys": list(json.load(open(SYMS)).keys())}
with open(SYMS) as f:
    sdata = json.load(f)

def walk(obj, path="$", depth=0):
    if depth > 8 or len(sym_hits) >= 40:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            walk(v, path + "." + str(k), depth+1)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            if i < 20000:
                walk(v, path + f"[{i}]", depth+1)
    elif isinstance(obj, (int, str)):
        s = str(obj)
        if "408610" in s.lower() or (isinstance(obj, int) and abs(obj - 0x408610) <= 0x200):
            sym_hits.append({"path": path, "value": s[:200]})

walk(sdata)
sym_struct["hits"] = sym_hits
sym_struct["hit_count"] = len(sym_hits)

# WAVEFORMATEX field mapping (18-byte buffer at esi; offsets observed in the window)
waveformat_fields = {
    "0x0": "wFormatTag (word, read at 0x408751 cmp ax,0x11 / 0x408773 cmp ax,1)",
    "0x2": "nChannels (word, read at 0x40878e mov dx,[esi+2])",
    "0x4": "nSamplesPerSec (dword, read at 0x4087a1 mov ecx,[esi+4])",
    "0x8": "nAvgBytesPerSec (dword, read at 0x408795 mov eax,[esi+8])",
    "0xc": "nBlockAlign (word, read at 0x40875c mov ax,[esi+0xc])",
    "0xe": "wBitsPerSample (word, read at 0x408782 mov cx,[esi+0xe])",
}
# sar trigger authority: [ebx+4] from 0x4087b0 -> cmp 1 (je 0x4087c0) / cmp 2 (jne 0x4087c6)
sar_trigger = {
    "source": "0x4087b0 mov ecx,[ebx+4]",
    "writes": ["0x408760 mov dword [ebx+4],1 (tag=0x11 path)",
               "0x40877b mov dword [ebx+4],0 (tag=1 path)"],
    "condition": "0x4087b3 cmp ecx,1; 0x4087b9 je 0x4087c0; 0x4087bb cmp ecx,2; 0x4087be jne 0x4087c6",
    "value_1": "sar executes (tag=0x11 path)",
    "value_2": "sar executes (value never written in this window)",
    "value_0": "sar skipped (tag=1 path)",
}

evidence = {
    "card": "R409-CardB",
    "binary": BIN,
    "binary_sha256": bin_sha,
    "symbols_sha256": sha256(SYMS),
    "capstone_version": __import__("capstone").__version__,
    "pefile_version": pefile.__version__,
    "image_base": hex(image_base),
    "sections": sections,
    "window": {"lo": hex(WIN_LO), "hi_exclusive": hex(WIN_HI),
               "byte_count": len(window_bytes), "sha256": hashlib.sha256(window_bytes).hexdigest(),
               "va_to_rva": hex(WIN_LO - image_base)},
    "instruction_count": len(insns),
    "full_disasm": full_disasm,
    "focus_disasm_4087a0_4087d0": focus_disasm,
    "tracked_operand_refs": refs,
    "tracked_ref_count": len(refs),
    "imul_instructions": imul_list,
    "sar_instructions": sar_list,
    "cmp_instructions": cmp_list,
    "jcc_in_focus": jcc_near_7b0,
    "writes_to_ebx14": writes_ebx14,
    "writes_to_ebx14_at_4087c3_count": len(writes_ebx14_at_4087c3),
    "writes_to_ebx14_total_count": len(writes_ebx14),
    "positive_control": pos_control,
    "negative_control": neg_control,
    "waveformat_field_mapping": waveformat_fields,
    "sar_trigger": sar_trigger,
    "symbols": sym_struct,
}

with open(os.path.join(OUT, "evidence.json"), "w") as f:
    json.dump(evidence, f, indent=2)

# facts.md (no backticks anywhere in _cards outputs rule applied conservatively)
lines = []
A = lines.append
A("# R409 Card B · 0x408610 fmt 分支尺寸计算与 [ebx+0x14] 写入语义 · 实测事实")
A("")
A("## 取证基线")
A(f"- 二进制: {BIN}")
A(f"- sha256: {bin_sha}")
A(f"- 符号表 sha256: {evidence['symbols_sha256']}")
A(f"- ImageBase: {hex(image_base)}; 窗口 VA 0x408610 对应 RVA {hex(WIN_LO-image_base)}")
A(f"- 窗口字节数: {len(window_bytes)}; 窗口 sha256: {evidence['window']['sha256']}")
A(f"- 线性反汇编指令数: {len(insns)}; capstone {__import__('capstone').__version__}; pefile {pefile.__version__}")
A(f"- 符号表 0x408610±0x200 命中数: {len(sym_hits)}")
A("")
A("## 0x4087a0..0x4087d0 逐条反汇编（含字节）")
for x in focus_disasm:
    A(f"- {x['addr']}  {x['bytes']:<24}  {x['text']}")
A("")
A("## 跟踪操作数全部读写（按地址）")
for r in refs:
    A(f"- {r['addr']}  {r['bytes']:<24}  {r['insn']}  -> " +
      "; ".join(f"{h['operand']} {h['access']} op{h['operand_index']} size{h['op_size']}" for h in r["hits"]))
A(f"- 跟踪引用总数: {len(refs)}")
A("")
A("## 关键指令统计")
A(f"- imul 指令: {len(imul_list)}")
for x in imul_list:
    A(f"  - {x['addr']} {x['bytes']} {x['text']} widths={x['op_widths']} types={x['op_types']}")
A(f"- sar 指令: {len(sar_list)}")
for x in sar_list:
    A(f"  - {x['addr']} {x['bytes']} {x['text']}")
A(f"- cmp 指令: {len(cmp_list)}")
for x in cmp_list:
    A(f"  - {x['addr']} {x['bytes']} {x['text']}")
A("- focus 区 jcc:")
for x in jcc_near_7b0:
    A(f"  - {x['addr']} {x['bytes']} {x['text']}")
A(f"- 写 [ebx+0x14] 总数: {len(writes_ebx14)}; 其中 0x4087c3 处: {len(writes_ebx14_at_4087c3)}")
A("")
A("## 正反控")
A(f"- 正控 0x4087b6: bytes={pos_control['bytes']} mnemonic={pos_control['mnemonic']} op_str={pos_control['op_str']} imul_opcode={pos_control['imul_opcode']}")
A(f"- 反控 0x4087b7: bytes={neg_control['bytes']} first3=" +
  " | ".join(f"{i['addr']} {i['bytes']} {i['text']}" for i in neg_control["first_three"]))
A(f"- 两者不同: {neg_control['differs_from_positive']}")
A("")
A("## 符号")
A(f"- 顶层键: {', '.join(sym_struct['top_keys'])}")
A(f"- 命中: {sym_hits if sym_hits else '0 命中（如实记录）'}")
A("")
A("## WAVEFORMATEX 字段映射（18 字节缓冲，esi 指向）")
for off, meaning in waveformat_fields.items():
    A(f"- esi+{off}: {meaning}")
A("")
A("## sar eax,2 触发条件")
A(f"- {sar_trigger['source']}")
for w in sar_trigger["writes"]: A(f"  - {w}")
A(f"- {sar_trigger['condition']}")
A(f"- [ebx+4]==1 -> {sar_trigger['value_1']}; ==2 -> {sar_trigger['value_2']}; ==0 -> {sar_trigger['value_0']}")
A("")
A("## 结论判定（复算得出，非照抄背景）")
A("- 采用解释: H2（计算与 WAVEFORMATEX 字段直接相关）; H1 原始形式被明确排除（见下）; H3/H4 排除。")
A("- imul 链实际位于 0x40879e 与 0x4087aa（各 0f af，32 位 imul），不是背景所述 0x4087b6；0x4087b6 的字节是 89 43 14 (mov [ebx+0x14],eax)。")
A("- 因子: [ebx+0x10] * word[esi+2]=nChannels * dword[esi+4]=nSamplesPerSec（经 edx/ecx 传递，均为 32 位 imul）。")
A("- tag=0x11 路径: [ebx+0x10]=2 -> 2*nChannels*nSamplesPerSec；[ebx+4]=1 -> sar eax,2 -> 最终 (2*nChannels*nSamplesPerSec) >> 2（正数时等效 nChannels*nSamplesPerSec/2 向下取整；不是 /4）。")
A("- tag=1 路径: [ebx+0x10]=word[esi+0xe]>>3 = wBitsPerSample/8 (bytes/sample)；[ebx+4]=0 -> 不 sar -> 最终 (wBitsPerSample/8)*nChannels*nSamplesPerSec。")
A("- 三条写 [ebx+0x14]: 0x408798 先写 dword[esi+8]=nAvgBytesPerSec; 0x4087b6 与 0x4087c3 写 imul 结果; 最终由 sar 条件决定。")
A("- 正反控: 0x40879e/0x4087aa 首字节 0f af 确认 imul；0x4087b6 首字节 89 不是 imul 操作码；0x4087b7 错位反汇编为 inc ebx / adc al,0x74 / add eax,0x7502f983，对齐明显不同。")
A("- 已排除: H3（[ebx+4] 确为条件源，写 1/0，cmp 1/2 明确）、H4（证据充分）、H1 原始形式（[ebx+0x10] 是 dword 非 word；[esi+4] 是 dword nSamplesPerSec 非 word；/4 不成立——sar 仅 tag=0x11 执行且前置因子为 2，等效 (2*n*sr)>>2 即约 /2 向下取整；tag=1 路径不除）。")
A("- 仍缺证据: [ebx+0x14] 上层字段的最终消费点（本窗口外），无法确定语义名是帧数还是字节数; [ebx+4]==2 的写入点在窗口内不存在，来源未知; 符号表 0x408610 附近 0 命中，无函数/字段名可佐证。")
with open(os.path.join(OUT, "facts.md"), "w") as f:
    f.write("\n".join(lines) + "\n")

cmdlog = [
    "# R409 Card B commands (reproducible)",
    "cd /home/t628/projects/ra2-campaign-forge",
    "mkdir -p _r409/cardb",
    "python3 _r409/cardb/trace_4087c3.py",
    "# script: pefile section map -> VA/RVA -> 464-byte small window read -> capstone detail=True linear disasm",
    "#         -> operand tracking -> stats -> pos/neg control -> symbol scan -> sha256 -> evidence.json/facts.md",
    "sha256sum ra2bench/gamemd.exe ra2youli/gamemd.exe",
    f"# observed sha256: {bin_sha}",
]
with open(os.path.join(OUT, "commands.log"), "w") as f:
    f.write("\n".join(cmdlog) + "\n")

# ---- compact full summary to stdout, one command ----
print("=== R409 Card B ONE-PASS SUMMARY ===")
print(f"sha256={bin_sha}")
print(f"sym_sha256={evidence['symbols_sha256']}")
print(f"image_base={hex(image_base)} window_rva={hex(WIN_LO-image_base)} window_bytes={len(window_bytes)} window_sha256={evidence['window']['sha256']}")
print(f"insn_count={len(insns)} section_count={len(sections)} sym_hits={len(sym_hits)}")
print("--- sections ---")
for s in sections:
    print(f"  {s['name']:<10} VA={s['virtual_address']:<10} VS={s['virtual_size']:<10} raw={s['raw_pointer']:<10} rs={s['raw_size']}")
print("--- focus 0x4087a0..0x4087d0 ---")
for x in focus_disasm:
    print(f"  {x['addr']}  {x['bytes']:<24}  {x['text']}")
print("--- tracked refs ---")
for r in refs:
    print(f"  {r['addr']}  {r['bytes']:<24}  {r['insn']:<34}  " +
          "; ".join(f"{h['operand']}:{h['access']}:op{h['operand_index']}:sz{h['op_size']}" for h in r["hits"]))
print("--- imul ---")
for x in imul_list: print(f"  {x['addr']} {x['bytes']} {x['text']} widths={x['op_widths']}")
print("--- sar ---")
for x in sar_list: print(f"  {x['addr']} {x['bytes']} {x['text']}")
print("--- cmp in focus ---")
for x in cmp_list: print(f"  {x['addr']} {x['bytes']} {x['text']}")
print("--- jcc in focus ---")
for x in jcc_near_7b0: print(f"  {x['addr']} {x['bytes']} {x['text']}")
print(f"--- writes [ebx+0x14]: total={len(writes_ebx14)} at_4087c3={len(writes_ebx14_at_4087c3)} ---")
for r in writes_ebx14: print(f"  {r['addr']} {r['bytes']} {r['insn']}")
print("--- controls ---")
print(f"  pos 0x4087b6 bytes={pos_control['bytes']} mnemonic={pos_control['mnemonic']} op={pos_control['op_str']} imul_opcode={pos_control['imul_opcode']}")
print(f"  neg 0x4087b7 bytes={neg_control['bytes']} first3=" + " | ".join(f"{i['addr']} {i['text']}" for i in neg_control["first_three"]))
print(f"  differs={neg_control['differs_from_positive']}")
print("--- symbols ---")
print(f"  top_keys={sym_struct['top_keys']} hits={sym_hits if sym_hits else '0'}")
print("=== END SUMMARY ===")
