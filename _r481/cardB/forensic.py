#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S481-R481-B: gamemd.exe RTTI vftable legality static forensics.

One-shot script: PE metadata, section table, .rdata RTTI-layout scan,
vftable[-1]/vftable[0] verification, R91 vt==[esi] object-model cross-check,
positive/negative controls. Writes evidence.json and prints full digest.
"""
import hashlib, struct, json, os, re, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BASE = "/home/t628/projects/ra2-campaign-forge"
PE_PATH = os.path.join(BASE, "ra2bench/gamemd.exe")
OUT_DIR = os.path.join(BASE, "_r481/cardB")
os.makedirs(OUT_DIR, exist_ok=True)

data = open(PE_PATH, "rb").read()
sha = hashlib.sha256(data).hexdigest()
size = len(data)
pe = pefile.PE(data=data, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase

sections = []
for s in pe.sections:
    nm = s.Name.rstrip(b"\0").decode("ascii", "replace")
    sections.append(dict(
        name=nm, va=ib + s.VirtualAddress, rva=s.VirtualAddress,
        raw=s.PointerToRawData, vsize=s.Misc_VirtualSize,
        rsize=s.SizeOfRawData, flags=s.Characteristics,
        readable=bool(s.Characteristics & 0x40000040),
        writable=bool(s.Characteristics & 0x80000040),
        executable=bool(s.Characteristics & 0x20000020),
    ))

def va2off(va):
    for s in sections:
        if s["va"] <= va < s["va"] + s["vsize"]:
            off = s["raw"] + (va - s["va"])
            if 0 <= off < size:
                return off
    return None

def va_in(va, secnames=None, readable_only=False):
    for s in sections:
        if secnames and s["name"] not in secnames:
            continue
        if readable_only and not s["readable"]:
            continue
        if s["va"] <= va < s["va"] + s["vsize"]:
            return s
    return None

def parse_c_name(nfo):
    """Return (name, nul_ok) if nfo points to printable ASCII 1..128 + NUL."""
    if nfo is None or nfo >= size:
        return None, False
    j = 0
    while j < 128 and nfo + j < size and 0x20 <= data[nfo + j] <= 0x7e:
        j += 1
    if j == 0 or j > 128:
        return None, False
    if nfo + j >= size or data[nfo + j] != 0:
        return None, False
    return data[nfo:nfo + j].decode("ascii"), True

rd = next(s for s in sections if s["name"].startswith(".rdata"))
tx = next(s for s in sections if s["name"].startswith(".text"))

# ---- 2. scan .rdata for MSVC-RTTI-like typeinfo layout -----------------
cands = []
cand_addrs = set()
for off in range(0, rd["vsize"] - 8, 8):
    va = rd["va"] + off
    fo = va2off(va)
    if fo is None or fo + 8 > size:
        continue
    d0, d4 = struct.unpack_from("<II", data, fo)
    if va_in(d0, readable_only=True) is None:
        continue
    name, nul_ok = parse_c_name(va2off(d4))
    if name is None or not nul_ok:
        continue
    cands.append(dict(typeinfo_va=va, rtti_vftable_ptr=d0,
                      name_va=d4, name=name))
    cand_addrs.add(va)

# ---- 3. vftable[-1] back-reference + vftable[0] in .text ---------------
search_secs = [s["name"] for s in sections
               if s["name"].startswith(".rdata") or s["name"].startswith(".data")]
full_evidence = []
for c in cands:
    pat = struct.pack("<I", c["typeinfo_va"])
    for sn in search_secs:
        s = next(x for x in sections if x["name"] == sn)
        blob = data[s["raw"]:s["raw"] + s["rsize"]]
        st = 0
        while True:
            i = blob.find(pat, st)
            if i < 0:
                break
            xref_va = s["va"] + i          # address holding typeinfo ptr = vftable[-1]
            vftable_va = xref_va + 4       # vftable array starts here
            foff = va2off(vftable_va)
            first = None
            if foff is not None and foff + 4 <= size:
                first = struct.unpack_from("<I", data, foff)[0]
            sec = va_in(first) if first is not None else None
            in_text = bool(sec and sec["name"].startswith(".text"))
            full_evidence.append(dict(
                name=c["name"], typeinfo_va=c["typeinfo_va"],
                xref_va=xref_va, vftable_va=vftable_va,
                first_slot=first,
                first_slot_section=sec["name"] if sec else None,
                first_slot_in_text=in_text,
                xref_section=s["name"],
                legal=in_text,
            ))
            st = i + 1

legal = [e for e in full_evidence if e["legal"]]

# ---- 4. R91 vt==[esi] object-model cross-check -------------------------
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False

def op_mov(t):
    return "%s, [%s]" % (t[1], t[2])

chunk = 0x10000
model_patterns = []          # only hits retained (not full insn list)
call_op_samples = []
mov_op_samples = []
last_mov = None
insn_count = 0
mov_reg_brk_re = re.compile(r"^(\w+), (?:dword|byte|word) ptr \[(\w+)\]$")
call_brk_re = re.compile(r"^dword ptr \[(\w+)(?:\s*([+\-])\s*(0x[0-9a-f]+|\d+))?\]$")
for st in range(0, tx["vsize"], chunk):
    blob = data[tx["raw"] + st: tx["raw"] + min(st + chunk, tx["vsize"])]
    for (a, sz, mn, op) in md.disasm_lite(blob, tx["va"] + st):
        insn_count += 1
        if mn == "mov":
            if len(mov_op_samples) < 12 and "[" in op:
                mov_op_samples.append((hex(a), mn, op))
            m = mov_reg_brk_re.match(op)
            if m:
                last_mov = (a, m.group(1), m.group(2))
        elif mn == "call":
            m = call_brk_re.match(op)
            if m and last_mov and last_mov[2] == m.group(1) and (a - last_mov[0]) <= 12:
                model_patterns.append(dict(mov_va=last_mov[0], mov_op=op_mov(last_mov),
                                           call_va=a, call_op=op))
            if len(call_op_samples) < 12 and "[" in op:
                call_op_samples.append((hex(a), mn, op))
imm_refs = {}
for e in legal:
    pat = struct.pack("<I", e["vftable_va"])
    blob = data[tx["raw"]:tx["raw"] + tx["vsize"]]
    locs = []
    st = 0
    while True:
        i = blob.find(pat, st)
        if i < 0:
            break
        locs.append(tx["va"] + i)
        st = i + 1
    imm_refs[hex(e["vftable_va"])] = dict(count=len(locs), sites=[hex(x) for x in locs[:10]])

# ---- 4b. STRICT MSVC RTTI reconstruction (TypeDescriptor / COL / vftable) ----
# TypeDescriptor: +0 pVFTable, +4 spare(0), +8 NUL-terminated mangled name.
typedescs = {}
for off in range(0, rd["vsize"] - 16, 4):
    a = rd["va"] + off
    fo = va2off(a)
    if fo is None or fo + 16 > size:
        continue
    pvf, spare = struct.unpack_from("<II", data, fo)
    if va_in(pvf, readable_only=True) is None:
        continue
    if spare != 0 and va_in(spare, readable_only=True) is None:
        continue
    nm, ok = parse_c_name(fo + 8)
    if not ok or len(nm) < 2:
        continue
    typedescs[a] = dict(va=a, pvf=pvf, spare=spare, name=nm, length=len(nm))

mangled = {a: t for a, t in typedescs.items() if t["name"].startswith(".?A")}

# MSVC TypeDescriptor::Name MUST start with ".*" or ".?A" (mangled name).
# If no TypeDescriptor carries a mangled name, no legit RTTI exists at all.
msvc_name_ok = {a: t for a, t in typedescs.items()
                if t["name"].startswith(".*") or t["name"].startswith(".?A")}

# strict COLs only (computed after col_by_ti is populated below)

# CompleteObjectLocator: +0 signature(0), +4 offset, +8 cdOffset,
#                        +12 pTypeDescriptor, +16 pClassHierarchyDescriptor.
col_by_ti = {}
for tva in typedescs:
    pat = struct.pack("<I", tva)
    hits = []
    for sn in ("rdata", "data"):
        s = next(x for x in sections if x["name"].startswith("." + sn))
        blob = data[s["raw"]:s["raw"] + s["rsize"]]
        st = 0
        while True:
            i = blob.find(pat, st)
            if i < 0:
                break
            ref = s["va"] + i
            col = ref - 12
            fco = va2off(col)
            if fco is not None and fco + 20 <= size:
                sig, fofs, cdofs = struct.unpack_from("<III", data, fco)
                phd = struct.unpack_from("<I", data, fco + 16)[0]
                if sig == 0 and va_in(phd, readable_only=True) is not None:
                    # strict MSVC COL: offset and cdOffset must be sane
                    # (offset==0 for most single-inheritance classes; cdOffset small/0)
                    strict_col = (fofs == 0 or fofs < 0x10000) and (cdofs == 0 or cdofs < 0x10000)
                    hits.append(dict(col_va=col, offset=fofs, cdoffset=cdofs,
                                     phd=phd, section=s["name"],
                                     strict_col=strict_col))
            st = i + 1
    if hits:
        col_by_ti[tva] = hits

strict_col_by_ti = {tva: [c for c in ch if c["strict_col"]]
                    for tva, ch in col_by_ti.items()}

# vftable[-1] == COL
legal_deep = []
for tva, colhits in col_by_ti.items():
    t = typedescs[tva]
    for ch in colhits:
        cva = ch["col_va"]
        pat = struct.pack("<I", cva)
        for sn in ("rdata", "data"):
            s = next(x for x in sections if x["name"].startswith("." + sn))
            blob = data[s["raw"]:s["raw"] + s["rsize"]]
            st = 0
            while True:
                i = blob.find(pat, st)
                if i < 0:
                    break
                vfl = s["va"] + i             # holds COL pointer = vftable[-1]
                vtbl = vfl + 4
                fo2 = va2off(vtbl)
                first = struct.unpack_from("<I", data, fo2)[0] if (fo2 is not None and fo2 + 4 <= size) else None
                sec = va_in(first) if first is not None else None
                legal_deep.append(dict(
                    name=t["name"], typeinfo=tva, col=cva,
                    vftable=vtbl, first_slot=first,
                    first_slot_section=sec["name"] if sec else None,
                    first_slot_in_text=bool(sec and sec["name"].startswith(".text")),
                    xref_section=s["name"], col_section=ch["section"]))
                st = i + 1

legal_deep_ok = [d for d in legal_deep if d["first_slot_in_text"]]

# ---- 5. positive / negative controls -----------------------------------
# wrong-anchor +1/+2: re-parse at off+1/off+2, must yield 0 extra RTTI candidates
def scan_at_delta(delta):
    n = 0
    for off in range(0, rd["vsize"] - 8, 8):
        va = rd["va"] + off + delta
        fo = va2off(va)
        if fo is None or fo + 8 > size:
            continue
        d0, d4 = struct.unpack_from("<II", data, fo)
        if va_in(d0, readable_only=True) is None:
            continue
        name, nul_ok = parse_c_name(va2off(d4))
        if name and nul_ok:
            n += 1
    return n

ctrl = {}
ctrl["anchor_plus1"] = scan_at_delta(1)
ctrl["anchor_plus2"] = scan_at_delta(2)
# last-byte-01: count candidates whose name terminator is 0x01 instead of 0x00
lb01 = 0
for c in cands:
    fo = va2off(c["name_va"])
    if fo is None:
        continue
    j = 0
    while j < 128 and fo + j < size and 0x20 <= data[fo + j] <= 0x7e:
        j += 1
    if fo + j < size and data[fo + j] == 0x01:
        lb01 += 1
ctrl["last_byte_01"] = lb01
ctrl["deadbeef"] = data.count(b"\xde\xad\xbe\xef")
# positive control: known MSVC vftable signature region must be parsed
ctrl["known_rtti_structs"] = len(cands)

verdict = ("H2" if (legal or legal_deep_ok)
           else ("H4" if (not cands and not msvc_name_ok)
                 else ("H3" if (cands or typedescs or mangled) else "H4")))

ev = dict(
    file=dict(path="ra2bench/gamemd.exe", sha256=sha, size=size),
    image_base=hex(ib),
    sections=[dict(name=s["name"], va=hex(s["va"]), rva=hex(s["rva"]),
                   raw=hex(s["raw"]), vsize=hex(s["vsize"]), rsize=hex(s["rsize"]),
                   readable=s["readable"], writable=s["writable"], executable=s["executable"])
              for s in sections],
    scan=dict(rdata_va=hex(rd["va"]), rdata_vsize=hex(rd["vsize"]),
              rtti_candidates=len(cands),
              top20=[dict(name=c["name"], typeinfo_va=hex(c["typeinfo_va"]),
                          name_va=hex(c["name_va"]), rtti_vftable_ptr=hex(c["rtti_vftable_ptr"]))
                     for c in cands[:20]]),
    vftable_evidence=dict(total_hits=len(full_evidence), legal_hits=len(legal),
                          rows=[dict(name=e["name"], typeinfo_va=hex(e["typeinfo_va"]),
                                     xref_va=hex(e["xref_va"]), vftable_va=hex(e["vftable_va"]),
                                     first_slot=hex(e["first_slot"]) if e["first_slot"] is not None else None,
                                     first_slot_section=e["first_slot_section"],
                                     first_slot_in_text=e["first_slot_in_text"],
                                     xref_section=e["xref_section"], legal=e["legal"])
                                for e in full_evidence[:60]]),
    r91_model=dict(text_insns_scanned=insn_count,
                   mov_reg_brk_then_call_brk_count=len(model_patterns),
                   sample=model_patterns[:10],
                   call_op_samples=call_op_samples,
                   mov_op_samples=mov_op_samples,
                   vftable_imm_refs=imm_refs,
                   text_va=hex(tx["va"]), text_vsize=hex(tx["vsize"])),
    strict_msvc_rtti=dict(
        typedesc_count=len(typedescs), mangled_dotQA_count=len(mangled),
        msvc_name_ok_count=len(msvc_name_ok),
        col_count=sum(len(v) for v in col_by_ti.values()),
        strict_col_count=sum(len(v) for v in strict_col_by_ti.values()),
        vftable_backref_hits=len(legal_deep),
        legal_vftable_count=len(legal_deep_ok),
        msvc_name_ok_samples=[t["name"] for t in msvc_name_ok.values()][:30],
        col_rows=[dict(ti=hex(tva), name=typedescs[tva]["name"],
                       cols=[dict(col=hex(c["col_va"]), offset=c["offset"],
                                  cdoffset=c["cdoffset"], phd=hex(c["phd"]),
                                  section=c["section"], strict=c["strict_col"])
                             for c in ch])
                  for tva, ch in col_by_ti.items()][:30],
        rows=[dict(name=d["name"], typeinfo=hex(d["typeinfo"]), col=hex(d["col"]),
                   vftable=hex(d["vftable"]),
                   first_slot=hex(d["first_slot"]) if d["first_slot"] is not None else None,
                   first_slot_section=d["first_slot_section"],
                   first_slot_in_text=d["first_slot_in_text"],
                   xref_section=d["xref_section"], col_section=d["col_section"])
              for d in legal_deep[:60]]),
    controls=ctrl,
    verdict_guess=verdict,
)

with open(os.path.join(OUT_DIR, "evidence.json"), "w") as f:
    json.dump(ev, f, indent=2)

# ---- full digest to stdout ---------------------------------------------
print("=== S481-R481-B FORENSIC DIGEST ===")
print("sha256=%s size=%d imagebase=%s" % (sha, size, hex(ib)))
print("--- sections ---")
for s in sections:
    print("  %-10s VA=%s raw=%s vsize=%s rsize=%s R/W/X=%d%d%d" %
          (s["name"], hex(s["va"]), hex(s["raw"]), hex(s["vsize"]), hex(s["rsize"]),
           s["readable"], s["writable"], s["executable"]))
print("--- rdata RTTI scan ---")
print("  .rdata VA=%s vsize=%s candidates=%d" % (hex(rd["va"]), hex(rd["vsize"]), len(cands)))
for c in cands[:20]:
    print("    '%s' typeinfo=%s nameva=%s rtti_vtbl=%s" %
          (c["name"], hex(c["typeinfo_va"]), hex(c["name_va"]), hex(c["rtti_vftable_ptr"])))
print("--- vftable evidence ---")
print("  total_hits=%d legal_hits=%d" % (len(full_evidence), len(legal)))
for e in full_evidence[:60]:
    print("    '%s' ti=%s xref=%s vtbl=%s slot0=%s sec=%s legal=%d" %
          (e["name"], hex(e["typeinfo_va"]), hex(e["xref_va"]), hex(e["vftable_va"]),
           hex(e["first_slot"]) if e["first_slot"] is not None else "None",
           e["first_slot_section"], e["legal"]))
print("--- R91 object model ---")
print("  .text insns=%d mov[r]->call[r+off] patterns=%d" %
      (insn_count, len(model_patterns)))
print("  call-op samples (first 12 with '['): %s" % call_op_samples)
print("  mov-op samples (first 12 with '['): %s" % mov_op_samples)
for p in model_patterns[:10]:
    print("    mov@%s (%s) call@%s (%s)" %
          (hex(p["mov_va"]), p["mov_op"], hex(p["call_va"]), p["call_op"]))
for k, v in imm_refs.items():
    print("    vftable %s imm refs in .text: %d %s" % (k, v["count"], v["sites"]))
print("--- strict MSVC RTTI ---")
print("  typedesc=%d mangled(.?A)=%d msvc_name_ok(.*/.?A)=%d" %
      (len(typedescs), len(mangled), len(msvc_name_ok)))
print("  COL=%d strict_COL=%d vftable_backref_hits=%d legal=%d" %
      (sum(len(v) for v in col_by_ti.values()),
       sum(len(v) for v in strict_col_by_ti.values()),
       len(legal_deep), len(legal_deep_ok)))
for tva, ch in col_by_ti.items():
    for c in ch:
        print("    COL@%s TI@%s name='%s' offs=%d cd=%d phd=%s strict=%d" %
              (hex(c["col_va"]), hex(tva), typedescs[tva]["name"],
               c["offset"], c["cdoffset"], hex(c["phd"]), c["strict_col"]))
for nm in [t["name"] for t in mangled.values()][:30]:
    print("    mangled: %s" % nm)
for d in legal_deep[:60]:
    print("    '%s' ti=%s col=%s vtbl=%s slot0=%s(%s) legal=%d" %
          (d["name"], hex(d["typeinfo"]), hex(d["col"]), hex(d["vftable"]),
           hex(d["first_slot"]) if d["first_slot"] is not None else "None",
           d["first_slot_section"], d["first_slot_in_text"]))
print("--- controls ---")
for k, v in ctrl.items():
    print("  %s=%d" % (k, v))
print("--- verdict_guess=%s ---" % verdict)
print("evidence.json written to %s" % os.path.join(OUT_DIR, "evidence.json"))
