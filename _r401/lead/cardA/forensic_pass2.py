#!/usr/bin/env python3
# R401 Card A forensic PASS2: precise caller function entries + 0x12 semantic adjudication. READ-ONLY.
import os, json, struct, time, hashlib
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = "/home/t628/projects/ra2-campaign-forge"
BIN  = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUT  = os.path.join(ROOT, "_r401/lead/cardA")
data = open(BIN, "rb").read()
pe = pefile.PE(BIN, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
secs = [{"name": s.Name.rstrip(b"\0").decode("latin1"), "rva": s.VirtualAddress,
         "vs": s.Misc_VirtualSize, "rs": s.SizeOfRawData, "rp": s.PointerToRawData,
         "exec": bool(s.Characteristics & 0x20000000)} for s in pe.sections]
def va2off(va):
    rva = va - ib
    for s in secs:
        if s["rva"] <= rva < s["rva"] + s["rs"]:
            return s["rp"] + rva - s["rva"], s["name"]
    return None, None
def off2va(off):
    for s in secs:
        if s["rp"] <= off < s["rp"] + s["rs"]:
            return ib + s["rva"] + off - s["rp"], s["name"], s["exec"]
    return None, None, None
mdl = Cs(CS_ARCH_X86, CS_MODE_32); mdl.detail = True
md  = Cs(CS_ARCH_X86, CS_MODE_32)
def dis(va, n, detail=True):
    off, sec = va2off(va)
    b = data[off:off+n] if off is not None else b""
    engine = mdl if detail else md
    return [i for i in engine.disasm(b, va)], sec
def fmt(ins): return "0x%x  %-8s %s" % (ins.address, ins.mnemonic, ins.op_str)
def fmtj(i): return {"addr": "0x%x" % i.address, "bytes": i.bytes.hex(),
                     "mnem": i.mnemonic, "op": i.op_str}
def fmtj_short(i): return "%s  %-8s %s" % (i["addr"], i["mnem"], i["op"])

t0 = time.time()
SITES = [0x401837, 0x407c51, 0x7208b8]

# ---------- PASS 2a: exact function entry via linear-sweep alignment ----------
# A candidate P is verified if a single linear disassembly from P lands EXACTLY on the
# call site (no byte misalignment) AND P looks like a prologue AND no ret/int3 in between.
def find_entries(site, back=0x1800):
    off_site, _ = va2off(site)
    lo = max(0, off_site - back)
    base_va = site - (off_site - lo)   # VA corresponding to `lo` (contiguous section)
    blob = data[lo:off_site+8]
    cand_bytes = {0x55, 0x53, 0x56, 0x57, 0x6a, 0x68, 0x83, 0x81, 0x8b, 0x31, 0x3b, 0x8d}
    hits = []
    for j in range(len(blob) - 5):
        if blob[j] not in cand_bytes:
            continue
        cand = base_va + j
        n = site - cand
        if n <= 0 or n > back:
            continue
        ok = False; stream = None
        for i in md.disasm(blob[j:j+n+8], cand):
            if i.address == site:
                ok = True; break
            if i.address > site:
                break
        if not ok:
            continue
        # verify: no ret/int3 before site, and prologue-ish first 6 instructions
        stream = list(md.disasm(blob[j:j+n], cand))
        if any(i.mnemonic in ("ret", "retf", "int3", "ud2") for i in stream[:-1]):
            continue
        head = [fmt(i) for i in stream[:8]]
        # score prologue
        seq = " ".join(i["bytes"] if isinstance(i, dict) else i.bytes.hex() for i in stream[:6])
        score = 0
        if blob[j] == 0x55: score += 3
        if b"\x8b\xec" in blob[j:j+10]: score += 3
        if blob[j:j+2] in (b"\x53", b"\x56", b"\x57"): score += 1
        if any(i.mnemonic == "sub" and i.op_str.startswith("esp,") for i in stream[:6]): score += 4
        if blob[j:j+2] == b"\x8b\xff": score += 2
        hits.append({"entry": "0x%x" % cand, "dist": n, "score": score,
                     "prologue_hex": blob[j:j+min(24,n)].hex(), "head": head})
    hits.sort(key=lambda h: (-h["score"], h["dist"]))
    return hits

# ---------- PASS 2b: epilogue `add esp,imm` -> expected prologue `sub esp,imm` ----------
def epilogue_imm(site, fwd=0x300):
    ins, _ = dis(site, fwd, detail=False)
    out = []
    for i in ins:
        if i.mnemonic == "add" and i.op_str.startswith("esp,") and i.address > site:
            out.append({"addr": "0x%x" % i.address, "op": i.op_str,
                        "dist": i.address - site})
        if i.mnemonic == "ret":
            out.append({"addr": "0x%x" % i.address, "op": "ret", "dist": i.address - site})
    return out[:12]

# ---------- PASS 2c: full function-body scan for 0x12 as stride/count ----------
STRIDE_PATS = {
    "imul_reg_imm8_0x12": None, "imul_reg_imm32_0x12": None,
    "cmp_imm8_0x12_any": None, "push_0x12": None,
}
def scan_fn(entry, site):
    ins, sec = dis(entry, (site + 0x100) - entry, detail=True)
    found = {"imul_0x12": [], "cmp_0x12": [], "push_0x12": [], "lea_scale": [], "ret": []}
    for i in ins:
        h = i.bytes.hex()
        s = i.op_str
        if i.mnemonic == "imul" and s.endswith(",0x12"):
            found["imul_0x12"].append(fmtj(i))
        if i.mnemonic == "cmp" and "0x12" in s:
            found["cmp_0x12"].append(fmtj(i))
        if i.mnemonic == "push" and s == "0x12":
            found["push_0x12"].append(fmtj(i))
        if "0x12" in s and ("*" in s or "lea" == i.mnemonic):
            found["lea_scale"].append(fmtj(i))
        if i.mnemonic == "ret":
            found["ret"].append(fmtj(i))
    return found, [fmtj(i) for i in ins], sec

# ---------- PASS 2d: 0x408610 full body incl tail + WAVEFORMATEX field map ----------
fn_ins, fn_sec = dis(0x408610, 0x220, detail=True)
fld = []
for i in fn_ins:
    if i.mnemonic in ("mov", "cmp", "movzx") and "[esi" in i.op_str:
        fld.append(fmtj(i))
    if i.mnemonic == "cmp" and ("0x11" in i.op_str or "0x1" == i.op_str.strip()):
        fld.append(fmtj(i))

# ---------- PASS 2e: 0x7c9430 call-site context (allocator identification) ----------
alloc_ctx = []
for a in (0x4086cf, 0x4086ef):
    b, sec = read = va2off(a)
    raw = data[b:b+16].hex() if b is not None else None
    rel = struct.unpack("<i", data[b+1:b+5])[0] if b else 0
    alloc_ctx.append({"call_site": "0x%x" % a, "raw16": raw,
                      "target": "0x%x" % (a + 5 + rel), "section": sec,
                      "bytes_after": data[b+5:b+16].hex() if b else None})

# ---------- PASS 2f: negative controls ----------
# control 1: same byte pattern at a non-code/other function region
ctrl = {}
for label, va in [("0x401837+0x1000", 0x402837), ("0x407c51+0x1000", 0x408c51),
                  ("0x7208b8+0x1000", 0x7218b8)]:
    ins, _ = dis(va, 0x80, detail=False)
    ctrl[label] = {"has_call_408610": any(i.mnemonic == "call" and i.op_str == "0x408610" for i in ins),
                   "n_ins": len(ins)}
# control 2: count of 0x12-as-immediate in caller bodies vs elsewhere
# control 3: confirm 83f812 encoding decodes to cmp eax,0x12
off_c, _ = va2off(0x4086c8)
raw_c = data[off_c:off_c+6].hex()
dec_c = [fmtj(i) for i in mdl.disasm(data[off_c:off_c+6], 0x4086c8)]

result = {"meta": {"pass": 2, "elapsed": round(time.time()-t0, 2),
                   "sha256": hashlib.sha256(data).hexdigest()},
          "caller_entries": {}, "waveformatex_fields": fld,
          "allocator_context": alloc_ctx, "negative_controls": ctrl,
          "anchor_4086c8": {"raw": raw_c, "decoded": dec_c}}

json.dump(result, open(os.path.join(OUT,"evidence_pass2.json"),"w"), indent=2, ensure_ascii=False)

# ---------------- STDOUT: full summary ----------------
print("===== PASS2 META =====")
print("sha256=%s elapsed=%.2fs" % (result["meta"]["sha256"], result["meta"]["elapsed"]))
print("\n===== ANCHOR 0x4086c8 ENCODING =====")
print("raw=%s decoded=%s" % (raw_c, json.dumps(dec_c)))
print("\n===== ALLOCATOR 0x7c9430 CONTEXT =====")
for a in alloc_ctx: print("  %s raw=%s target=%s after=%s" % (a["call_site"], a["raw16"], a["target"], a["bytes_after"]))
print("\n===== WAVEFORMATEX FIELD ACCESSES in 0x408610 =====")
for f in fld: print("  %s  %-8s %s" % (f["addr"], f["mnem"], f["op"]))
print("\n===== CALLER ENTRY RESOLUTION =====")
for site in SITES:
    ents = find_entries(site)
    epi = epilogue_imm(site)
    print("\n--- site 0x%x ---" % site)
    print("  epilogue candidates after call: %s" % json.dumps(epi))
    for e in ents[:6]:
        print("  ENTRY %s dist=%d score=%d headhex=%s" % (e["entry"], e["dist"], e["score"], e["prologue_hex"]))
        for h in e["head"]: print("      " + h)
    if ents:
        best = ents[0]
        ent = int(best["entry"],16)
        found, ins, sec = scan_fn(ent, site)
        print("  === full function 0x%x..0x%x (%d ins) ===" % (ent, site+0x100, len(ins)))
        for i in ins[:40]: print("    " + fmtj_short(i))
        print("    ... (%d total ins; all in evidence_pass2.json)" % len(ins))
        print("  PATTERN HITS: %s" % json.dumps({k: len(v) for k,v in found.items()}))
        for k,v in found.items():
            if v: print("    %s: %s" % (k, json.dumps(v[:20])))
    result["caller_entries"]["0x%x" % site] = {"entries": ents[:6], "epilogue": epi}
print("\n===== NEGATIVE CONTROLS =====")
for k,v in ctrl.items(): print("  %s -> %s" % (k, json.dumps(v)))
print("\nDONE")
