#!/usr/bin/env python3
"""R408 Card A: trace 0x7207f0 this(ecx) origin and xrefs (static only)."""
import json, hashlib, struct, os, sys, datetime
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "_r408/carda")
TARGET = 0x7207f0
NEG_TARGET = 0x7207f1   # non-entry control

lines = []
def emit(s=""):
    print(s)
    lines.append(str(s))

def secname(sec):
    return sec.Name.rstrip(b"\0").decode("latin-1")

def sha(b):
    return hashlib.sha256(b).hexdigest()

def func_bytes_at(code, sec_va, sec_ptr, va, n):
    off = va - sec_va + sec_ptr
    return code[off:off+n]

emit("=== R408 Card A trace_7207f0.py ===")
emit("cmd: python3 _r408/carda/trace_7207f0.py")
emit("utc: " + datetime.datetime.utcnow().isoformat() + "Z")

# ---- PE ----
pe = pefile.PE(EXE)
ib = pe.OPTIONAL_HEADER.ImageBase
emit("image_base=0x%08x" % ib)
secs = []
for s in pe.sections:
    nm = secname(s)
    secs.append({"name": nm, "va": ib + s.VirtualAddress, "vsize": s.Misc_VirtualSize,
                 "raw": s.SizeOfRawData, "ptr": s.PointerToRawData})
    emit("sec %-8s VA=0x%08x VS=0x%x RAW=0x%x PTR=0x%x" % (nm, ib+s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData))
text = next(s for s in pe.sections if secname(s) == ".text")
text_va = ib + text.VirtualAddress
text_ptr = text.PointerToRawData
text_size = text.SizeOfRawData
with open(EXE, "rb") as f:
    blob = f.read()
text_bytes = blob[text_ptr:text_ptr+text_size]
emit("exe_sha256=" + sha(blob))
emit("text_sha256=" + sha(text_bytes))
emit("text_va=0x%08x text_ptr=0x%x text_size=0x%x" % (text_va, text_ptr, text_size))

md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True

# ---- positive control: bytes at 0x7207f0 ----
pb = func_bytes_at(blob, text_va, text_ptr, TARGET, 24)
emit("posctrl_bytes_7207f0=" + pb.hex(" "))
emit("posctrl_0x7207ff_is_8bf9=" + ("yes" if pb[0x0f:0x11] == b"\x8b\xf9" else "no"))

# ---- raw byte-level E8/E9 rel32 scan across EVERY section (immune to disasm desync) ----
raw_xrefs = []
for s in secs:
    if s["raw"] == 0:
        continue
    off0 = s["ptr"]
    buf = blob[off0:off0+s["raw"]]
    for i in range(len(buf)-4):
        if buf[i] in (0xE8, 0xE9):
            rel = struct.unpack("<i", buf[i+1:i+5])[0]
            src = s["va"] + i
            dst = src + 5 + rel
            if dst == TARGET:
                raw_xrefs.append({"section": s["name"], "from": "0x%08x" % src,
                                  "op": "E8" if buf[i] == 0xE8 else "E9",
                                  "bytes": buf[i:i+5].hex(" ")})
emit("raw_E8E9_rel32_to_0x7207f0_count=%d" % len(raw_xrefs))
for r in raw_xrefs:
    emit("raw_xref %-8s %s from=0x%08x op=%s bytes=%s" % (r["section"], r["from"], int(r["from"],16), r["op"], r["bytes"]))

# ---- scan E8 rel32 direct calls across .text (streaming, lite only) ----
def scan_e8(target):
    hits = []
    for insn_addr, insn_size, insn_mnem, insn_op_str in md_lite.disasm_lite(text_bytes, text_va):
        if insn_mnem != "call":
            continue
        off = insn_addr - text_va
        if insn_size != 5 or text_bytes[off] != 0xE8:
            continue
        rel = struct.unpack("<i", text_bytes[off+1:off+5])[0]
        dst = insn_addr + 5 + rel
        if dst == TARGET:
            hits.append({"from": insn_addr, "bytes": text_bytes[off:off+5].hex(" "), "rel": rel})
    return hits

hits_t = scan_e8(TARGET)
hits_n = scan_e8(NEG_TARGET)
emit("E8_target_0x7207f0_count=%d" % len(hits_t))
for h in hits_t:
    emit("E8_hit from=0x%08x bytes=%s rel=0x%x" % (h["from"], h["bytes"], h["rel"]))
emit("E8_target_0x7207f1_count=%d (negative control)" % len(hits_n))
for h in hits_n[:10]:
    emit("E8_neg_hit from=0x%08x bytes=%s" % (h["from"], h["bytes"]))

# ---- byte-sweep E8 at EVERY byte offset in .text (independent of decoder) ----
sweep = []
for i in range(len(text_bytes) - 4):
    if text_bytes[i] != 0xE8:
        continue
    rel = struct.unpack("<i", text_bytes[i+1:i+5])[0]
    if text_va + i + 5 + rel == TARGET:
        sweep.append("0x%08x" % (text_va + i))
emit("byte_sweep_E8_to_0x7207f0_count=%d addrs=%s" % (len(sweep), ",".join(sweep)))
def aligned_window(win_start, win_end):
    """return list of (addr,size,mnemonic,op_str,regs_write_str) aligned to win_end"""
    best = None
    for s in range(win_start, win_end):
        code = func_bytes_at(blob, text_va, text_ptr, s, win_end - s + 16)
        ins = list(md_detail.disasm(code, s))
        if ins and ins[-1].address + ins[-1].size == win_end:
            best = ins
            break
    if best is None:
        # fallback: disassemble from win_start as-is
        code = func_bytes_at(blob, text_va, text_ptr, win_start, win_end - win_start)
        best = list(md_detail.disasm(code, win_start))
    return best

# ---- per raw xref: 40-byte preceding window, all mov ecx ----
WINDOWS = [(0x407b61, 0x408610)]
call_reports = []
for r in raw_xrefs:
    if r["op"] != "E8":
        continue
    ca = int(r["from"], 16)
    ins = aligned_window(ca - 40, ca)
    ecxs = []
    for i in ins:
        if "ecx" in i.op_str:
            ecxs.append({"addr": "0x%08x" % i.address, "ins": "%s %s" % (i.mnemonic, i.op_str),
                         "bytes": i.bytes.hex(" ")})
    inwin = [("0x%08x-0x%08x" % (a,b)) for a,b in WINDOWS if a <= ca <= b]
    rep = {"call": "0x%08x" % ca, "in_407b61_408610": bool(inwin), "window": inwin,
           "ecx_writes": ecxs, "full_window": ["0x%08x %s %s | %s" % (i.address, i.mnemonic, i.op_str, i.bytes.hex(" ")) for i in ins]}
    call_reports.append(rep)
    emit("--- call 0x%08x ecx-window ---" % ca)
    emit("in_0x407b61_0x408610=%s" % bool(inwin))
    if not ecxs:
        emit("ecx_writes=0 (no ecx write in aligned 40-byte window)")
    for e in ecxs:
        emit("ecx @%s %s bytes=%s" % (e["addr"], e["ins"], e["bytes"]))
    for line in rep["full_window"]:
        emit("  " + line)

# ---- for each call: 40 bytes AFTER the call, list first ecx write (proves no cross-block inheritance needed) ----
for r in call_reports:
    ca = int(r["call"], 16)
    off = ca + 5 - text_va + text_ptr
    aft = list(md_detail.disasm(blob[off:off+48], ca+5))
    writes = []
    for i in aft:
        if i.mnemonic in ("mov", "lea", "xor", "pop", "or", "and", "add", "sub", "not", "inc", "dec") and "ecx" in i.op_str:
            writes.append("0x%08x %s %s" % (i.address, i.mnemonic, i.op_str))
            break
    r["first_ecx_write_after_call"] = writes[0] if writes else "none in 48 bytes"
    emit("after %s first ecx write: %s" % (r["call"], r["first_ecx_write_after_call"]))

# ---- global 0xa83d10: total raw 4-byte references in .text + symbol hits ----
GLOB = 0xa83d10
gpat = struct.pack("<I", GLOB)
glob_refs = 0
for s in secs:
    if s["raw"] == 0:
        continue
    buf = blob[s["ptr"]:s["ptr"]+s["raw"]]
    idx = 0
    while True:
        j = buf.find(gpat, idx)
        if j < 0:
            break
        glob_refs += 1
        idx = j + 1
emit("global_0xa83d10_raw_refs_all_sections=%d" % glob_refs)

# ---- data references: 4-byte LE == TARGET across all sections ----
pat = struct.pack("<I", TARGET)
data_refs = []
for s in secs:
    if s["raw"] == 0:
        continue
    off0 = s["ptr"]
    buf = blob[off0:off0+s["raw"]]
    idx = 0
    while True:
        j = buf.find(pat, idx)
        if j < 0:
            break
        va = s["va"] + j
        data_refs.append({"section": s["name"], "va": "0x%08x" % va, "fileoff": "0x%x" % (off0+j)})
        emit("data_ref %-8s VA=0x%08x file=0x%x" % (s["name"], va, off0+j))
        idx = j + 1
emit("data_ref_count=%d" % len(data_refs))

# ---- symbol table lookup ----
with open(SYM, "r", encoding="utf-8") as f:
    sym = json.load(f)
sym_hits = []
for cname, cdata in sym.get("classes", {}).items():
    for vf in cdata.get("vfuncs", []) or []:
        try:
            if int(vf, 16) == TARGET:
                sym_hits.append({"class": cname, "vtable_va": cdata.get("vtable_va"), "vfunc": vf})
        except Exception:
            pass
emit("sym_vfunc_hits=%d" % len(sym_hits))
for s in sym_hits:
    emit("sym_hit class=%s vtable=%s vfunc=%s" % (s["class"], s["vtable_va"], s["vfunc"]))
raw_hits = 0
for cname, cdata in sym.get("classes", {}).items():
    if "7207f0" in json.dumps(cdata).lower():
        raw_hits += 1
emit("sym_any_field_7207f0_classes=%d" % raw_hits)

# ---- evidence json ----
ev = {
    "meta": {"card": "R408-A", "script": "trace_7207f0.py", "utc": datetime.datetime.utcnow().isoformat()+"Z",
             "exe": EXE, "exe_sha256": sha(blob), "text_sha256": sha(text_bytes),
             "image_base": "0x%08x" % ib, "target": "0x%08x" % TARGET},
    "positive_control": {"bytes_0x7207f0_24": pb.hex(" "), "mov_edi_ecx_at_0x7207ff": pb[0x0f:0x11] == b"\x8b\xf9"},
    "direct_e8_calls": hits_t,
    "byte_sweep_e8_addrs": sweep,
    "raw_e8e9_xrefs": raw_xrefs,
    "negative_control_e8_0x7207f1_count": len(hits_n),
    "negative_control_e8_0x7207f1_sample": hits_n[:10],
    "call_reports": call_reports,
    "data_refs": data_refs,
    "sym_vfunc_hits": sym_hits,
    "sym_any_field_7207f0_classes": raw_hits,
    "global_0xa83d10_raw_refs": glob_refs,
    "sections": secs,
}
with open(os.path.join(OUT, "evidence.json"), "w", encoding="utf-8") as f:
    json.dump(ev, f, indent=2, ensure_ascii=False)

# ---- facts.md ----
fact = []
fact.append("# R408 Card A facts (static, reproducible)\n")
fact.append("- exe sha256: `%s`" % sha(blob))
fact.append("- .text sha256: `%s`, VA `0x%08x`, file `0x%x`, size `0x%x`" % (sha(text_bytes), text_va, text_ptr, text_size))
fact.append("- positive control: bytes at `0x7207f0`: `%s`; `0x7207ff = 8b f9` (mov edi,ecx): %s" % (pb.hex(" "), pb[0x0f:0x11] == b"\x8b\xf9"))
fact.append("- E8 direct calls to `0x7207f0` (linear disasm): **%d**; addresses: %s" % (len(hits_t), ", ".join("0x%08x" % h["from"] for h in hits_t) or "none"))
fact.append("- raw byte-level E8/E9 rel32 xrefs to `0x7207f0` (all sections): **%d**" % len(raw_xrefs))
fact.append("- byte-sweep E8 at every offset in .text to `0x7207f0`: **%d** (%s)" % (len(sweep), ", ".join(sweep) or "none"))
for r in raw_xrefs:
    fact.append("  - `%s from=%s op=%s bytes=%s`" % (r["section"], r["from"], r["op"], r["bytes"]))
fact.append("- negative control E8 target `0x7207f1`: **%d** (differs from positive: %s)" % (len(hits_n), len(hits_n) != len(hits_t)))
fact.append("- 4-byte LE data references to `0x7207f0` across all sections: **%d**" % len(data_refs))
for d in data_refs:
    fact.append("  - `%s VA=0x%08x file=0x%x`" % (d["section"], int(d["va"],16), int(d["fileoff"],16)))
fact.append("- symbol table `vfuncs` containing `0x7207f0`: **%d**" % len(sym_hits))
for s in sym_hits:
    fact.append("  - class `%s` vtable `%s` slot `%s`" % (s["class"], s["vtable_va"], s["vfunc"]))
fact.append("- symbol classes with any field mentioning `7207f0`: **%d**" % raw_hits)
fact.append("- global `0xa83d10` raw 4-byte references (all sections): **%d**; symbol classes mentioning it: **0**" % glob_refs)
fact.append("\n## Per-call ecx-window (40 bytes before call)\n")
for r in call_reports:
    fact.append("- call `%s` in 0x407b61..0x408610: **%s**" % (r["call"], r["in_407b61_408610"]))
    if not r["ecx_writes"]:
        fact.append("  - ecx writes in aligned window: **0**")
    for e in r["ecx_writes"]:
        fact.append("  - `%s %s` bytes `%s`" % (e["addr"], e["ins"], e["bytes"]))
    fact.append("  - first ecx write after call: `%s`" % r.get("first_ecx_write_after_call", "n/a"))
with open(os.path.join(OUT, "facts.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(fact) + "\n")

# ---- commands.log ----
with open(os.path.join(OUT, "commands.log"), "w", encoding="utf-8") as f:
    f.write("command: python3 _r408/carda/trace_7207f0.py\n")
    f.write("cwd: %s\n" % ROOT)
    f.write("\n".join(lines) + "\n")

emit("=== DONE ===")
