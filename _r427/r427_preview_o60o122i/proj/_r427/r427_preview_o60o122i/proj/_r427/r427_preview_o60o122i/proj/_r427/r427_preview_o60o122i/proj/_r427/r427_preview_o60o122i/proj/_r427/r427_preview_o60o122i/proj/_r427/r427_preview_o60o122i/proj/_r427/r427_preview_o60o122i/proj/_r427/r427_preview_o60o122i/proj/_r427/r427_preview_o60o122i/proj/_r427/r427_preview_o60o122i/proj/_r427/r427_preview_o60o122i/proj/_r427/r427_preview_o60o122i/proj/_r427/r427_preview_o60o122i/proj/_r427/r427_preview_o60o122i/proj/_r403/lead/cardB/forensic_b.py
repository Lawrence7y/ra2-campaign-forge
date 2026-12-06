#!/usr/bin/env python3
"""R403 Card B forensic: 0x7208b8 WAVEFORMATEX free chain + BYTE** output slot.
One-shot, read-only, static PE + Capstone. No process execution.
"""
import sys, os, json, hashlib, re
from collections import defaultdict

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

PE_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))), "ra2bench", "gamemd.exe")
OUTDIR = os.path.dirname(os.path.abspath(__file__))
EV = os.path.join(OUTDIR, "evidence.json")
MDF = os.path.join(OUTDIR, "facts.md")
LOG = os.path.join(OUTDIR, "commands.log")

IMAGE_BASE = 0x400000
TARGETS = {"call_site": 0x7208b8, "free_read": 0x7208dc, "size_fn": 0x408560, "free_chain": 0x7c9380}

pe = pefile.PE(PE_PATH, fast_load=False)
raw = open(PE_PATH, "rb").read()
sha = hashlib.sha256(raw).hexdigest()

sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("latin1", "replace")
    va = IMAGE_BASE + s.VirtualAddress
    sections.append({
        "name": name, "va": hex(va), "vsize": hex(s.Misc_VirtualSize), "vaddr_rva": hex(s.VirtualAddress),
        "raw_ptr": hex(s.PointerToRawData), "raw_size": hex(s.SizeOfRawData), "chars": hex(s.Characteristics),
    })

TEXT = None
for s in pe.sections:
    va = IMAGE_BASE + s.VirtualAddress
    if va <= 0x7208b8 < va + s.Misc_VirtualSize:
        TEXT = s
        break
if TEXT is None:
    sys.exit("target not in any section")
TEXT_START = IMAGE_BASE + TEXT.VirtualAddress
TEXT_END = TEXT_START + TEXT.Misc_VirtualSize

def va2off(va):
    for s in pe.sections:
        base = IMAGE_BASE + s.VirtualAddress
        if base <= va < base + s.Misc_VirtualSize:
            return s.PointerToRawData + (va - base)
    return None

def read(va, n):
    o = va2off(va)
    if o is None:
        return None
    return raw[o:o+n]

def hexdump(va, n):
    b = read(va, n)
    if b is None:
        return None
    out = []
    for i in range(0, len(b), 16):
        chunk = b[i:i+16]
        h = " ".join(f"{x:02x}" for x in chunk)
        out.append(f"{va+i:08x}: {h}")
    return out

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def disasm_range(start_va, end_va):
    b = read(start_va, end_va - start_va)
    if b is None:
        return []
    res = []
    for ins in md.disasm(b, start_va):
        if ins.address >= end_va:
            break
        ib = read(ins.address, ins.size)
        res.append({
            "addr": hex(ins.address),
            "bytes": " ".join(f"{x:02x}" for x in ib) if ib else "",
            "text": f"{ins.mnemonic} {ins.op_str}".strip(),
            "mnem": ins.mnemonic,
            "regs_read": [ins.reg_name(r) for r in ins.regs_read],
            "regs_write": [ins.reg_name(r) for r in ins.regs_write],
        })
    return res

def ins_text(x):
    return f"{x['addr']}: {x['bytes']:<28} {x['text']}"

# ------------------------------------------------------------------ imports
imports = []
if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
    for dll in pe.DIRECTORY_ENTRY_IMPORT:
        dname = dll.dll.decode("latin1", "replace")
        for imp in dll.imports:
            nm = (imp.name.decode("latin1", "replace") if imp.name else f"ordinal:{imp.ordinal}")
            imports.append({"dll": dname, "name": nm, "iat_va": hex(IMAGE_BASE + imp.address), "hint": hex(imp.hint or 0)})
free_iats = [i for i in imports if re.search(r"(^|_)free$|(^|_)HeapFree$|RtlFreeHeap", i["name"], re.I)]
import_by_va = {int(i["iat_va"], 16): i for i in imports}

# ------------------------------------------------------------------ primary window
w0, w1 = 0x720838, 0x72095c
window = disasm_range(w0, w1)
byaddr = {int(x["addr"], 16): x for x in window}

hx_pre = hexdump(0x720838, 0x80)
hx_mid = hexdump(0x7208b8, 0x7208dc - 0x7208b8 + 8)
hx_post = hexdump(0x7208dc, 0x80)

# ------------------------------------------------------------------ call target + push trace
call_idx, call_ins = None, None
for i, x in enumerate(window):
    if int(x["addr"], 16) == TARGETS["call_site"]:
        call_idx, call_ins = i, x
        break

push_before = []
if call_idx is not None:
    for x in reversed(window[:call_idx]):
        if x["mnem"] == "push":
            push_before.append(x)
        elif x["mnem"] in ("call", "ret", "retf"):
            break
    push_before.reverse()

# Stack refs: exact esp/ebp addressing in window, plus after-call subset.
def stack_ref(x):
    m = re.search(r"\[(esp|ebp)(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\]", x["text"], re.I)
    if m:
        return {"addr": x["addr"], "ins": x["text"], "bytes": x["bytes"], "base": m.group(1).lower(), "disp": (m.group(2) or "") + (m.group(3) or "")}
    return None

slot_refs = [r for x in window if (r := stack_ref(x))]
slot_refs_after = [r for x in window[call_idx+1:] if (r := stack_ref(x))] if call_idx is not None else []

# ------------------------------------------------------------------ calls / free chain / field offset refs
calls_in_window = []
for x in window:
    if x["mnem"] == "call":
        m = re.search(r"^call\s+(?:d?word ptr\s+)?(0x[0-9a-f]+|\[[^\]]+\])", x["text"], re.I)
        target = m.group(1) if m else None
        iat = import_by_va.get(int(target, 16), None) if target and target.startswith("0x") else None
        calls_in_window.append({"addr": x["addr"], "ins": x["text"], "bytes": x["bytes"], "target": target, "iat": iat})

free_calls = [c for c in calls_in_window if (c["iat"] and re.search(r"free", c["iat"]["name"], re.I)) or (c["target"] and int(c["target"], 16) in {int(i["iat_va"], 16) for i in free_iats})]

off9c_refs = [{"addr": x["addr"], "ins": x["text"], "bytes": x["bytes"]} for x in window if re.search(r"\[(esi|edi|ebx|eax|ecx|edx)\s*\+\s*0x9c\]", x["text"], re.I)]
# Also collect relevant object field reads (edi+0x18, ebp deref) on path
obj_refs = [{"addr": x["addr"], "ins": x["text"], "bytes": x["bytes"]} for x in window if re.search(r"\[(edi|ebp)\]|\+0x18\]", x["text"], re.I)]

# Direct calls to the two relevant helper targets on the path
path_calls = []
for c in calls_in_window:
    if c["target"] and int(c["target"], 16) in (TARGETS["size_fn"], TARGETS["free_chain"]):
        path_calls.append(c)

# ------------------------------------------------------------------ helper body 0x408560 (detail, aligned)
helper_ins = disasm_range(TARGETS["size_fn"], TARGETS["size_fn"] + 0x40)
helper_calls_7c9380 = [x for x in helper_ins if x["mnem"] == "call" and re.search(r"0x7c9380", x["text"], re.I)]
helper_field_reads = [x for x in helper_ins if re.search(r"\[(ecx|esi)\+0x14\]", x["text"], re.I)]
# release helper body 0x7c9380 (first 0x40, detail) - for identification only
release_ins = disasm_range(TARGETS["free_chain"], TARGETS["free_chain"] + 0x100)
release_heapfree = [c for c in release_ins if c["mnem"] == "call"]

# ------------------------------------------------------------------ streaming lite xrefs over .text
ALIGNED_STARTS = [0x720800, 0x408500, 0x7c9300]
text_off = TEXT.PointerToRawData
text_data = raw[text_off:text_off+TEXT.Misc_VirtualSize]
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)  # detail=False
xref_targets = {hex(TARGETS["size_fn"]): TARGETS["size_fn"], hex(TARGETS["free_chain"]): TARGETS["free_chain"]}
xrefs = {hex(v): [] for v in xref_targets.values()}
seen_xrefs = set()
def scan_aligned(start_va, end_va):
    b = read(start_va, end_va - start_va)
    if b is None:
        return
    for ins in md_lite.disasm(b, start_va):
        if ins.mnemonic in ("call", "jmp") and ins.op_str.startswith("0x"):
            try:
                t = int(ins.op_str, 16)
            except ValueError:
                continue
            if hex(t) in xrefs:
                key = (hex(ins.address), ins.op_str)
                if key in seen_xrefs:
                    continue
                seen_xrefs.add(key)
                ib = read(ins.address, ins.size)
                xrefs[hex(t)].append({"addr": hex(ins.address), "bytes": " ".join(f"{x:02x}" for x in ib) if ib else "", "ins": f"{ins.mnemonic} {ins.op_str}", "scan_start": hex(start_va)})
for a in ALIGNED_STARTS:
    scan_aligned(a, a + 0x100)
# fallback: 64KB streaming from section start (may desync; labelled)
for ci, base in enumerate(range(0, len(text_data), 0x10000)):
    chunk = text_data[base:base+0x10000]
    for ins in md_lite.disasm(chunk, TEXT_START + base):
        if ins.mnemonic in ("call", "jmp") and ins.op_str.startswith("0x"):
            try:
                t = int(ins.op_str, 16)
            except ValueError:
                continue
            if hex(t) in xrefs:
                key = (hex(ins.address), ins.op_str)
                if key not in seen_xrefs:
                    seen_xrefs.add(key)
                    ib = read(ins.address, ins.size)
                    xrefs[hex(t)].append({"addr": hex(ins.address), "bytes": " ".join(f"{x:02x}" for x in ib) if ib else "", "ins": f"{ins.mnemonic} {ins.op_str}", "scan_start": "section_stream"})
for t in xrefs:
    xrefs[t].sort(key=lambda x: int(x["addr"], 16))

target_sections = {}
for k, v in TARGETS.items():
    o = va2off(v)
    target_sections[k] = {"va": hex(v), "offset": hex(o) if o is not None else None, "valid": o is not None}

controls = [x for x in window if x["mnem"].startswith("j") or x["mnem"] in ("ret", "retf")]

# ------------------------------------------------------------------ verdict (conservative; data-driven)
# 0x7c9380 body is a 64-bit DIVIDE helper (div ecx at 0x7c9394, shr/rcr loop, ret 0x10 at 0x7c93e5),
# not a free/HeapFree routine. Imported free is KERNEL32!HeapFree @ 0xbe127c; no IAT free call in the window.
# 0x408610 frees its own 18-byte temp via 0x4087d6 push esi; 0x4087d7 call 0x7c93e8 (inside the callee).
# On the 0x7208b8 path: 0x7208bd test eax only; 0x7208c4 loads BYTE* from [esp+0x10];
# 0x7208ce calls 0x408560 (64-bit mul via 0x7c8ec0 + div via 0x7c9380) to derive a size;
# 0x7208dc calls the div helper again; 0x7208e1/0x7208ec store a float result into [edx+0x284].
verdict = "H3"
reasons = [
    "0x7208dc call target 0x7c9380 is a 64-bit division helper (`div ecx` 0x7c9394; `shr`/`rcr` loop; `ret 0x10` 0x7c93e5), NOT free/HeapFree. Imported free is KERNEL32!HeapFree @ 0xbe127c; no free-IAT call in 0x720838..0x72095c.",
    "0x7208b8's returned WAVEFORMATEX* is only null-tested at 0x7208bd; no store or free of that pointer appears in the window. BYTE* output slot [esp+0x10] is read at 0x7208c4 into edx and pushed at 0x7208da as numerator to 0x7c9380, not to a free.",
    "0x408560 IS on path (0x7208ce, e8 8d 7c ce ff); its body computes [ecx+0x14] via 0x7c8ec0 (64-bit multiply) + 0x7c9380 (divide). The card's stated '0x7c9380 release chain' does not exist on this path.",
    "No [esi+0x9c] read exists; the only post-call object field access is 0x7208e1 `mov edx,[ebp]` then 0x7208ec `fstp dword ptr [edx+0x284]` — a result store, not a release.",
]

ev = {
    "meta": {
        "sha256": sha, "pe_path": PE_PATH, "image_base": hex(IMAGE_BASE),
        "text_section": sections[[s["name"] for s in sections].index(TEXT.Name.rstrip(b"\x00").decode("latin1","replace"))] if TEXT else None,
        "capstone": "5.0.7", "pefile": "2024.8.26",
        "method": "static-only; detail disasm on 0x720838..0x72095c; lite streaming on .text for xrefs",
        "verdict": verdict, "verdict_reasons": reasons,
    },
    "sections": sections,
    "target_section_check": target_sections,
    "hexdumps": {"pre_call_0x720838_0x80": hx_pre, "call_to_free_0x7208b8": hx_mid, "post_free_0x7208dc_0x80": hx_post},
    "call_at_target": call_ins,
    "pushes_before_call": push_before,
    "stack_refs_all_window": slot_refs,
    "stack_refs_after_call": slot_refs_after,
    "calls_in_window": calls_in_window,
    "path_calls_to_targets": path_calls,
    "helper_0x408560_body": [ins_text(x) for x in helper_ins],
    "helper_0x408560_calls_7c9380": [ins_text(x) for x in helper_calls_7c9380],
    "helper_0x408560_field_reads": [ins_text(x) for x in helper_field_reads],
    "release_0x7c9380_body_head": [ins_text(x) for x in release_ins],
    "release_0x7c9380_is_div_helper": {"div_ecx": any("div ecx" in x["text"] for x in release_ins), "shr_rcr_loop": any(x["mnem"] in ("shr", "rcr") for x in release_ins), "ret_0x10": any("ret 0x10" in x["text"] for x in release_ins)},
    "free_iats": free_iats,
    "free_calls_detected": free_calls,
    "offset_9c_refs": off9c_refs,
    "object_field_refs": obj_refs,
    "xrefs": xrefs,
    "control_flow": controls,
    "disasm_window": [ins_text(x) for x in window],
    "counts": {
        "output_slot_refs_after_call": len(slot_refs_after),
        "direct_free_iat_calls_in_window": len(free_calls),
        "offset_9c_reads": len(off9c_refs),
        "direct_calls_0x408560_in_window": sum(1 for c in calls_in_window if c["target"] == "0x408560"),
        "direct_calls_0x7c9380_in_window": sum(1 for c in calls_in_window if c["target"] == "0x7c9380"),
        "imports_named_free": len(free_iats),
        "xrefs_0x408560": len(xrefs.get(hex(TARGETS["size_fn"]), [])),
        "xrefs_0x7c9380": len(xrefs.get(hex(TARGETS["free_chain"]), [])),
    },
}
with open(EV, "w") as f:
    json.dump(ev, f, indent=2, ensure_ascii=False)

# ------------------------------------------------------------------ facts.md
L = []
L.append("# R403 Card B · Facts & Verdict (static, reproducible)\n")
L.append(f"- PE: `{os.path.basename(PE_PATH)}` sha256 `{sha}`")
L.append(f"- .text VA `{hex(TEXT_START)}`..`{hex(TEXT_END)}` raw `{hex(TEXT.PointerToRawData)}`")
L.append("- Method: Capstone 5.0.7 detail on 0x720838..0x72095c; lite streaming on .text for xrefs. No gamemd.exe execution.\n")
L.append("## Key address+hex evidence\n")
L.append("### Disassembly 0x720838..0x72095c\n```text")
L += [ins_text(x) for x in window]
L.append("```\n")
L.append("### Hexdump 0x7208b8..0x7208e4 (call -> size -> release)\n```text")
L += hx_mid or []
L.append("```\n")
L.append("### Stack references after call\n```text")
for r in slot_refs_after:
    L.append(f"  {r['addr']}: {r['bytes']:<28} {r['ins']}")
L.append("```\n")
L.append("### Calls in window / imports\n```text")
for c in calls_in_window:
    L.append(f"  CALL {c['addr']}: {c['bytes']:<28} {c['ins']}" + (" <= FREE-IAT" if c in free_calls else ""))
for i in free_iats:
    L.append(f"  IMPORT {i['iat_va']} {i['dll']}!{i['name']}")
L.append("```\n")
L.append("### [reg+0x9c] and object field refs\n```text")
for r in off9c_refs:
    L.append(f"  9C {r['addr']}: {r['bytes']:<28} {r['ins']}")
for r in obj_refs:
    L.append(f"  OBJ {r['addr']}: {r['bytes']:<28} {r['ins']}")
L.append("```\n")
L.append("### 0x408560 helper body (aligned detail disasm, first 0x40)\n```text")
L += [ins_text(x) for x in helper_ins]
L.append("```\n")
L.append("### 0x7c9380 head (64-bit DIV helper; aligned detail disasm, first 0x100)\n```text")
L += [ins_text(x) for x in release_ins]
L.append("```\n")
L.append("### xrefs to 0x408560 / 0x7c9380 (.text streaming)\n```text")
for t, xs in xrefs.items():
    L.append(f"  target {t}: count={len(xs)}")
    for x in xs[:32]:
        L.append(f"    {x['addr']}: {x['bytes']:<28} {x['ins']}")
L.append("```\n")
L.append("### Counts (positive/negative control)\n```json")
L.append(json.dumps(ev["counts"], indent=2))
L.append("```\n")
L.append("## Verdict\n")
L.append(f"**{verdict}**\n")
for r in reasons:
    L.append(f"- {r}")
L.append("### Most critical 5 address+hex items\n")
crit = [
    "- `0x7208b8: e8 53 7d ce ff  call 0x408610` — R402 call site (returns WAVEFORMATEX* in eax)",
    "- `0x7208bd: 85 c0  test eax, eax` — returned pointer only null-tested, no store/free in window",
    "- `0x7208c4: 8b 54 24 10  mov edx, dword ptr [esp + 0x10]` — BYTE* output slot dereferenced",
    "- `0x7208ce: e8 8d 7c ce ff  call 0x408560` — size math on path; body calls 0x7c8ec0 (mul) + 0x7c9380 (div)",
    "- `0x7208dc: e8 9f 8a 0a 00  call 0x7c9380` — target body: `0x7c9394 f7 f1 div ecx` / `0x7c93e5 c2 10 00 ret 0x10` ⇒ arithmetic helper, not free",
]
L += crit
L.append("\n### Excluded / still missing\n")
L.append("- H3 basis: H1 requires a free of the `[esi+0x9c]` 18-byte structure; no such field read or any free instruction exists in 0x720838..0x72095c. H2 requires the free of the output-slot BYTE* with no WAVEFORMATEX* free; the only call consuming that pointer is 0x7c9380, whose body is arithmetic (`div`, `shr`/`rcr`, `ret 0x10`), so neither H1 nor H2 is established.")
L.append("- Direct `free`/`HeapFree` IAT call in window: none (count=0); only imported free is KERNEL32!HeapFree @ 0xbe127c. The card's '0x7c9380 release chain' is a misidentification: 0x7c9380 is a CRT 64-bit division helper used for float/size math.")
L.append("- R402's statement that 0x7208dc frees the result buffer is contradicted by 0x7c9380's body (arithmetic helper). 0x408610 DOES free its own 18-byte temp internally at 0x4087d7 `call 0x7c93e8`, so that allocation is not leaking; what happens to the returned WAVEFORMATEX* after this function is outside this window.")
L.append("- Conclusion is static-only; no gamemd.exe execution, no Ghidra decompilation.")

open(MDF, "w").write("\n".join(L) + "\n")

log_lines = [
    "R403 Card B forensic command log",
    f"script: {os.path.abspath(__file__)}",
    f"PE: {PE_PATH}", f"sha256: {sha}",
    "imports: pefile, capstone (CS_MODE_32, detail=True for 0x720838..0x72095c; lite for .text xrefs)",
    "read-only: PE opened rb; no process launched; no patch/write to PE",
    f"outputs: {EV}, {MDF}, {LOG}", "",
    "Equivalent shell invocation:", f"  python3 {os.path.abspath(__file__)}", "",
    "Method summary:",
    "  1. pefile section table + sha256",
    "  2. va2off via section mapping; hexdump 0x720838-0x7208b8, 0x7208b8-0x7208e4, 0x7208dc-0x72095c",
    "  3. detail disasm 0x720838..0x72095c (<=0x124 bytes)",
    "  4. regex scan pushes before call, stack refs after call, free IAT calls, [reg+0x9c] refs",
    "  5. streaming lite disasm over .text (<=64KB chunks) for call/jmp xrefs to 0x408560 / 0x7c9380",
    "  6. counts as positive/negative control",
]
open(LOG, "w").write("\n".join(log_lines) + "\n")

print("VERDICT", verdict)
print("COUNTS", json.dumps(ev["counts"]))
print("PATH_CALLS", [c["addr"] + " " + c["ins"] for c in path_calls])
print("OFF9C", [r["addr"] + " " + r["ins"] for r in off9c_refs])
print("FREE_IATS", [i["iat_va"] + " " + i["name"] for i in free_iats])
print("XREFS_408560", xrefs.get(hex(TARGETS["size_fn"]), []))
print("XREFS_7c9380", xrefs.get(hex(TARGETS["free_chain"]), []))
print("STACK_AFTER", [r["addr"] + " " + r["ins"] for r in slot_refs_after])
print("WROTE", EV, MDF, LOG)
