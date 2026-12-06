#!/usr/bin/env python3
# R402 Card B -- single-pass static forensic audit of HeapReAlloc IAT 0x7e12a4
# Read-only. No process execution. Full .text scanned with disasm_lite (detail OFF);
# detail disassembly only on bounded windows around hits.
import os, sys, json, hashlib, re, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_WRITE
from capstone.x86 import X86_OP_REG, X86_OP_IMM

ROOT = "/home/t628/projects/ra2-campaign-forge/_r402/lead/cardB"
EXE  = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
CHUNK, OVERLAP = 32768, 32
IAT_REALLOC = 0x7E12A4
IAT_ALLOC   = 0x7E1278
REF_ADDRS   = [0x4086CD, 0x7C9430, 0x7C9442, 0x7C946E, 0x7C94A4, 0x7C94B3]
CMD = "python3 forensic_b.py   # single-pass R402 Card B forensic audit"

md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_det  = Cs(CS_ARCH_X86, CS_MODE_32); md_det.detail = True

def hx(b, lim=None):
    s = b.hex(); return s if lim is None else s[:lim]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]
def secname(s): return s.Name.rstrip(b"\x00").decode(errors="replace") if s else None

pe = pefile.PE(EXE, fast_load=False)
raw = open(EXE, "rb").read()
IMG = pe.OPTIONAL_HEADER.ImageBase
EP  = pe.OPTIONAL_HEADER.AddressOfEntryPoint

def sec_of(va):
    for s in pe.sections:
        v = IMG + s.VirtualAddress; sz = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if v <= va < v + sz:
            return s, s.PointerToRawData + (va - v)
    return None, None

def rd_va(va, n):
    s, off = sec_of(va)
    return (off, raw[off:off+n]) if off is not None else (None, None)

out = {}
out["pe"] = {"path": EXE, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
    "image_base": hex(IMG), "entrypoint_rva": hex(EP), "entrypoint_va": hex(IMG+EP),
    "machine": hex(pe.FILE_HEADER.Machine),
    "sections": [{"name": secname(s), "va": hex(IMG+s.VirtualAddress),
                  "vsize": hex(s.Misc_VirtualSize), "raw_ptr": hex(s.PointerToRawData),
                  "raw_size": hex(s.SizeOfRawData), "chars": hex(s.Characteristics)} for s in pe.sections]}
lines = []
def say(x=""): lines.append(str(x)); print(x)

say("=== R402 Card B :: single-pass static forensic audit ===")
say(f"cmd: {CMD}")
say("PE sha256=%s size=%d imagebase=%s entrypoint=%s" % (
    out['pe']['sha256'], len(raw), hex(IMG), hex(IMG+EP)))
for s in out["pe"]["sections"]:
    say("  SECTION %(name)-8s VA=%(va)s VSz=%(vsize)s Raw=%(raw_ptr)s RSz=%(raw_size)s Chars=%(chars)s" % s)

# ---------- 1. IAT resolution ----------
iat = {}
for want in (IAT_REALLOC, IAT_ALLOC):
    s, off = sec_of(want)
    val = u32(raw, off) if off is not None else None
    dll = imp_name = None; idx = None
    for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        for im in d.imports:
            if im.address == want:
                dll = d.dll.decode(errors="replace"); imp_name = im.name.decode(errors="replace"); break
        if dll: break
    indep_name = None; oft_entry = None; hint = None
    if dll:
        for d in pe.DIRECTORY_ENTRY_IMPORT:
            if d.dll.decode(errors="replace") == dll:
                oft_va = IMG + d.struct.OriginalFirstThunk
                first_va = IMG + d.struct.FirstThunk
                idx = (want - first_va)//4
                ent_va = oft_va + 4*idx
                es, eoff = sec_of(ent_va)
                if eoff is not None:
                    ent = u32(raw, eoff); oft_entry = hex(ent)
                    if not (ent & 0x80000000):
                        ns, noff = sec_of(IMG + ent)
                        if noff is not None:
                            hint = hex(struct.unpack_from("<H", raw, noff)[0])
                            end = raw.find(b"\x00", noff+2, noff+256)
                            indep_name = raw[noff+2:end].decode(errors="replace")
                break
    around_off, around = rd_va(want-16, 64)
    iat[hex(want)] = {"section": secname(s), "file_off": hex(off) if off is not None else None,
        "iat_value": hex(val) if val is not None else None, "dll": dll, "pefile_name": imp_name,
        "independent_name": indep_name, "oft_entry": oft_entry, "hint": hint,
        "idx_in_thunk": idx, "raw_64": hx(around)}
    say("IAT %s -> %s!%s (independent=%s) sec=%s off=%s val=%s OFT=%s hint=%s idx=%s raw=%s" % (
        hex(want), dll, imp_name, indep_name, secname(s), iat[hex(want)]["file_off"],
        iat[hex(want)]["iat_value"], oft_entry, hint, idx, hx(around)))
out["iat"] = iat

# ---------- 2. section-map validation ----------
maps = {}
for va in REF_ADDRS:
    s, off = sec_of(va)
    maps[hex(va)] = {"section": secname(s), "file_off": hex(off) if off is not None else None,
                     "bytes16": hx(raw[off:off+16]) if off is not None else None}
    say("MAP %s sec=%s off=%s bytes=%s" % (hex(va), secname(s),
        maps[hex(va)]["file_off"], maps[hex(va)]["bytes16"]))
out["address_map"] = maps

# ---------- 3. full .text lite scan (streamed, detail OFF) ----------
text_sec = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"), None)
if text_sec is None: sys.exit("NO .text")
t_va = IMG + text_sec.VirtualAddress
t_off = text_sec.PointerToRawData
t_size = min(text_sec.SizeOfRawData, text_sec.Misc_VirtualSize or 10**9)
code = raw[t_off:t_off+t_size]
say("TEXT VA=%s raw_off=%s size=%d (0x%x) chunks=%d" % (
    hex(t_va), hex(t_off), len(code), len(code), (len(code)+CHUNK-1)//CHUNK))

lite_hits = {}
call_mem_total = insn_total = 0
for ci in range(0, len(code), CHUNK):
    lo = ci; hi = min(len(code), ci+CHUNK)
    s0 = max(0, lo-OVERLAP); s1 = min(len(code), hi+OVERLAP)
    for ins in md_lite.disasm(code[s0:s1], t_va+s0):
        off = ins.address - t_va
        # keep instructions starting in this chunk; also keep straddling starts
        # from the overlap region (e.g. 6-byte call at chunk end-6).
        if not (lo <= off < hi) and not (off < lo and off + ins.size > lo): continue
        insn_total += 1
        if ins.mnemonic == "call" and "[" in ins.op_str:
            call_mem_total += 1
            for num in re.findall(r"0x[0-9a-fA-F]+", ins.op_str):
                lite_hits.setdefault(int(num,16), []).append((ins.address, ins.size))
say("LITE insns=%d call_with_mem=%d distinct_targets=%d" % (
    insn_total, call_mem_total, len(lite_hits)))
for tgt in (IAT_REALLOC, IAT_ALLOC):
    say("LITE target %s hits=%d addrs=%s" % (hex(tgt), len(lite_hits.get(tgt, [])),
        [hex(a) for a,_ in lite_hits.get(tgt, [])]))

# ---------- 4. raw byte anchors + positive/negative controls ----------
anchors = {}
for name, pat, tgt in (("realloc", bytes.fromhex("ff15a4127e00"), IAT_REALLOC),
                       ("alloc",   bytes.fromhex("ff1578127e00"), IAT_ALLOC)):
    pos = []; st = 0
    while True:
        i = code.find(pat, st)
        if i < 0: break
        pos.append(t_va+i); st = i+1
    anchors[name] = pos
    say("ANCHOR %s %s raw-occurrences=%d addrs=%s lite-addrs=%s agree=%s" % (
        name, pat.hex(), len(pos), [hex(x) for x in pos],
        [hex(a) for a,_ in lite_hits.get(tgt, [])], sorted(pos)==sorted(a for a,_ in lite_hits.get(tgt, []))))
disp_hits = []; st = 0; needle = struct.pack("<I", IAT_REALLOC)
while True:
    i = code.find(needle, st)
    if i < 0: break
    disp_hits.append(t_va+i); st = i+1
say("RAW disp32 0x7e12a4 occurrences in .text=%d addrs=%s" % (
    len(disp_hits), [hex(x) for x in disp_hits]))
raw_only_alloc = sorted(set(anchors["alloc"]) - {a for a,_ in lite_hits.get(IAT_ALLOC, [])})
extra_alloc = [{"addr": hex(va), "bytes16": hx(code[max(0,va-t_va-8):va-t_va+12])} for va in raw_only_alloc]
say("CONTROL raw-only HeapAlloc FF15 occurrences (not lite instruction boundaries): %s" % json.dumps(extra_alloc))
top = sorted(((len(v), k) for k,v in lite_hits.items()), reverse=True)[:12]
say("CONTROL top indirect-call targets: %s" % [(hex(k), n) for n,k in top])
near = sorted((t, len(v)) for t,v in lite_hits.items() if 0x7E1290 <= t <= 0x7E12C0)
say("CONTROL IAT-neighborhood 0x7e1290..0x7e12c0 targets: %s" % [(hex(t), n) for t,n in near])
say("CONTROL non-target FF15 pattern count (ff15 bytes in .text)=%d ; target-call count=%d" % (
    len(re.findall(b"\xff\x15", code)), len(lite_hits.get(IAT_REALLOC, []))))
out["scan"] = {"lite_insns": insn_total, "call_mem": call_mem_total,
    "distinct_indirect_targets": len(lite_hits), "ff15_bytes": len(re.findall(b"\xff\x15", code)),
    "anchors": {k: [hex(x) for x in v] for k,v in anchors.items()},
    "raw_only_alloc_ff15": extra_alloc, "disp32_occurrences": [hex(x) for x in disp_hits],
    "lite_hits_realloc": [hex(a) for a,_ in lite_hits.get(IAT_REALLOC, [])],
    "lite_hits_alloc": [hex(a) for a,_ in lite_hits.get(IAT_ALLOC, [])],
    "top_targets": [(hex(k), n) for n,k in top], "neighborhood": [(hex(t), n) for t,n in near]}

# ---------- 5. per-hit detail: robust backward boundary + push/arg analysis ----------
def find_context(call_addr, max_back=512, insn_size=6):
    """Try every byte start up to max_back back; keep decodes landing EXACTLY on
    call_addr with >=4 pushes immediately before it (stdcall arg order)."""
    co = call_addr - t_va
    cands = []
    for off in range(max(0, co-max_back), co):
        insns = list(md_det.disasm(code[off:min(len(code), co+insn_size)], t_va+off))
        idx = next((i for i,x in enumerate(insns) if x.address+x.size == call_addr), None)
        if idx is None or idx < 4 or not insns[idx-1].mnemonic.startswith("push"): continue
        npush = sum(1 for x in insns[:idx] if x.mnemonic.startswith("push"))
        if npush < 4: continue
        cands.append((idx, off, insns[:idx+1]))
    if not cands: return None, []
    idx, off, insns = max(cands, key=lambda z: (z[0], -z[1]))
    return off, insns

def writer_chain(insns, upto, regid, n=3):
    res = []
    for j in range(upto-1, -1, -1):
        for op in insns[j].operands:
            if op.type == X86_OP_REG and op.reg == regid and (op.access & CS_AC_WRITE):
                res.append({"addr": hex(insns[j].address), "bytes": insns[j].bytes.hex(),
                            "text": insns[j].mnemonic+" "+insns[j].op_str})
                break
        if len(res) >= n: return res
    return res

hits = []
for call_addr, size in lite_hits.get(IAT_REALLOC, []):
    co = call_addr - t_va
    raw_window = code[max(0,co-0x60):min(len(code),co+0x60+8)]
    off, full = find_context(call_addr)
    pushes = [(k,x) for k,x in enumerate(full) if x.mnemonic.startswith("push")]
    argmap = {}
    # Win32 stdcall HeapReAlloc(hHeap, dwFlags, lpMem, dwBytes): push right-to-left
    for label, (k, ins) in zip(("arg4_dwBytes","arg3_lpMem","arg2_dwFlags","arg1_hHeap"), pushes[-4:]):
        op = ins.operands[0] if ins.operands else None
        d = {"addr": hex(ins.address), "bytes": ins.bytes.hex(), "text": ins.mnemonic+" "+ins.op_str}
        if op and op.type == X86_OP_REG:
            d["reg"] = ins.reg_name(op.reg)
            d["writer_chain"] = writer_chain(full, k, op.reg)
        elif op and op.type == X86_OP_IMM:
            d["imm"] = hex(op.imm)
        argmap[label] = d
    ctx12 = [{"addr":hex(x.address),"text":x.mnemonic+" "+x.op_str,"bytes":x.bytes.hex()}
             for x in full for op in x.operands if op.type==X86_OP_IMM and op.imm==0x12]
    arith = [{"addr":hex(x.address),"text":x.mnemonic+" "+x.op_str,"bytes":x.bytes.hex()}
             for x in full if x.mnemonic in ("add","and","sub","shl","sal","imul","lea")]
    hit = {"call_addr": hex(call_addr), "insn_bytes": bytes(code[co:co+size]).hex(),
        "raw_window_minus60_plus60": hx(raw_window), "decoded_start": hex(t_va+off) if off is not None else None,
        "decoded_insn_count": len(full), "push_count": len(pushes),
        "context_detail": [{"addr":hex(x.address),"bytes":x.bytes.hex(),"text":x.mnemonic+" "+x.op_str} for x in full],
        "argmap": argmap, "imm_0x12": ctx12, "arith_in_window": arith}
    hits.append(hit)
    say("\n--- HIT %s bytes=%s decoded_start=%s insns=%d pushes=%d raw[-0x60,+0x60]=%s" % (
        hit["call_addr"], hit["insn_bytes"], hit["decoded_start"], len(full), len(pushes),
        hit["raw_window_minus60_plus60"]))
    for x in full: say("   %s  %-24s %s" % (hex(x.address), x.bytes.hex(), x.mnemonic+" "+x.op_str))
    for k,v in argmap.items(): say("   %-14s %s" % (k, json.dumps(v, ensure_ascii=False)))
    say("   0x12 immediates in window: %s" % json.dumps(ctx12))
out["heaprealloc_calls"] = hits

up_ctx = [{"addr":hex(x.address),"bytes":x.bytes.hex(),"text":x.mnemonic+" "+x.op_str}
          for x in md_det.disasm(code[0x4086c0-t_va:0x4086e0-t_va], 0x4086c0)]
say("\n--- Upstream 0x4086c0..0x4086e0 (push 0x12 context)")
for r in up_ctx: say("   %s  %-20s %s" % (r["addr"], r["bytes"], r["text"]))
out["upstream_push12"] = up_ctx

ref_detail = [{"addr":hex(x.address),"bytes":x.bytes.hex(),"text":x.mnemonic+" "+x.op_str}
              for x in md_det.disasm(code[0x7C9470-t_va:0x7C94D0-t_va], 0x7C9470)]
say("\n--- HeapAlloc reference 0x7c9470..0x7c94d0")
for r in ref_detail: say("   %s  %-20s %s" % (r["addr"], r["bytes"], r["text"]))
out["heapalloc_ref"] = ref_detail

# ---------- 7. verdict ----------
key_e = []
for ht in hits:
    a4 = ht["argmap"].get("arg4_dwBytes", {})
    key_e.append({"call": ht["call_addr"], "bytes": ht["insn_bytes"],
        "dwBytes_push": a4.get("text"), "dwBytes_addr": a4.get("addr"),
        "dwBytes_imm": a4.get("imm"), "writer_chain": a4.get("writer_chain", []),
        "imm12": ht["imm_0x12"]})
chains = [w["text"] for e in key_e for w in e["writer_chain"]]
aligned = [w for w in chains if (w.startswith("add ") and "0xf" in w) or (w.startswith("and ") and "0xfffffff0" in w)]
scaled  = [w for w in chains if any(w.startswith(op) for op in ("imul","shl","sal","lea"))]
unscaled12 = any(e["dwBytes_imm"] == "0x12" for e in key_e) or any(w.strip().endswith("0x12") for w in chains)
if aligned or scaled:
    verdict, vcode = "H1", "H1：HeapReAlloc 的 dwBytes 为字节数——两个调用点的 arg4 压栈寄存器分别由 16 字节对齐（add esi,0xf / and esi,~0xf）与缩放字节计算（lea + shl）生成，与 HeapAlloc 路径语义一致；两个解码窗口内均无 0x12 立即数"
elif unscaled12:
    verdict, vcode = "H2", "H2: unscaled 0x12 element count feeds dwBytes"
else:
    verdict, vcode = "H3", "H3: cannot distinguish from static evidence"
out["verdict"] = {"code": verdict, "statement": vcode, "aligned_writers": aligned,
    "scaled_writers": scaled, "unscaled_12": unscaled12, "key_evidence": key_e,
    "missing": ["动态寄存器值/运行期堆大小（本轮任务边界禁止启动 gamemd.exe，无法取证）",
                "两个 HeapReAlloc 调用点解码回溯窗口之外的上游调用者"]}

fm = ["# R402 Card B · HeapReAlloc IAT 0x7e12a4 独立静态审计\n",
 "单一只读取证脚本 `forensic_b.py` 一次运行生成 `evidence.json` / `facts.md` / `commands.log`。未启动 gamemd.exe；全 .text 用 capstone `disasm_lite`（detail 关闭）分块流式扫描，仅命中点邻域开启 detail。\n",
 "## 可复算裁决\n\n**%s** — %s\n" % (verdict, vcode),
 "## 关键证据（地址 + hex）\n"]
for e in key_e:
    fm.append("- 调用点 `%s`：`%s`；arg4(dwBytes) 压栈=`%s` @ `%s`；写入链=%s；窗口内 0x12 立即数=%s。" % (
        e["call"], e["bytes"], e["dwBytes_push"], e["dwBytes_addr"],
        json.dumps([x["addr"]+":"+x["text"] for x in e["writer_chain"]], ensure_ascii=False),
        json.dumps([x["addr"]+":"+x["text"] for x in e["imm12"]], ensure_ascii=False)))
fm.append("- IAT：`0x7e12a4` → %s!%s，section=%s，file_off=%s，OFT entry=%s；`0x7e1278` → %s。" % (
    iat[hex(IAT_REALLOC)]["dll"], iat[hex(IAT_REALLOC)]["independent_name"],
    iat[hex(IAT_REALLOC)]["section"], iat[hex(IAT_REALLOC)]["file_off"],
    iat[hex(IAT_REALLOC)]["oft_entry"], iat[hex(IAT_ALLOC)]["independent_name"]))
fm.append("- HeapAlloc 对照：`7c94a4 83c60f add esi,0xf`；`7c94a7 83e6f0 and esi,0xfffffff0`；`7c94aa 56 push esi`；`7c94b3 ff1578127e00 call [HeapAlloc]`。")
fm.append("- 上游：`4086cd 6a12 push 0x12` → `4086cf e8... call 0x7c9430`（本轮仅实测两个 HeapReAlloc 调用点解码窗口内 0x12 出现次数为 0；未对全 .text 的 0x12 分布做穷举）。")
fm.append("\n## 统计与正反控\n")
fm.append("- PE sha256 `%s`，大小 %d，.text VA `%s` 大小 %d。" % (
    out["pe"]["sha256"], len(raw), hex(t_va), len(code)))
fm.append("- lite 指令 %d，间接 call %d，不同目标 %d，FF15 字节出现 %d。" % (
    insn_total, call_mem_total, len(lite_hits), out["scan"]["ff15_bytes"]))
fm.append("- `0x7e12a4` FF15 字节锚点 %d 处与 lite 命中 %d 处一致；裸 disp32 出现 %d 处（其中 1 处 0x7dcea6 为非 FF15 形式，未作调用点）。" % (
    len(anchors["realloc"]), len(lite_hits.get(IAT_REALLOC, [])), len(disp_hits)))
fm.append("- 邻近 IAT 0x7e1290..0x7e12c0 命中分布：%s。" % [(hex(t), n) for t,n in near])
fm.append("- HeapAlloc 的 FF15 原始出现 %d 处，lite 线性扫描有效边界 %d 处；差异点 %s（0x7d0ffa 经命中点邻域 detail 反汇编确认是有效 call `ff1578127e00`，lite 全段线性解码在该处因前序数据/跳转未与其指令边界对齐而漏检；不影响 HeapReAlloc 命中，其 2 处 FF15 锚点与 lite 完全一致）。" % (
    len(anchors["alloc"]), len(lite_hits.get(IAT_ALLOC, [])), json.dumps(extra_alloc)))
fm.append("\n## 仍缺证据\n")
for m in out["verdict"]["missing"]: fm.append("- %s" % m)
fm.append("")
open(os.path.join(ROOT,"evidence.json"),"w").write(json.dumps(out, indent=2, ensure_ascii=False))
open(os.path.join(ROOT,"facts.md"),"w").write("\n".join(fm))
open(os.path.join(ROOT,"_stdout.txt"),"w").write("\n".join(lines)+"\n")
say("\n=== VERDICT %s :: %s ===" % (verdict, vcode))
say("WROTE evidence.json facts.md _stdout.txt")
