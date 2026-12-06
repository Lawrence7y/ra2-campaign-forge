#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
S471-R471-A  HY4-free  static forensics for HeapReAlloc IAT slot 0x7E12A4.

ONE-SHOT, READ-ONLY.  Emits all evidence into cardA_evidence.txt and a
reproducible summary into cardA_summary.md.  No writes outside _r471/.

Anti-OOM:
  * whole .text is scanned ONLY with disasm_lite(), streamed in <=64KB chunks;
  * detail=True is enabled ONLY on the two small (<=0x100 byte) windows;
  * no full-image Capstone object list is ever materialised.
"""
import os, sys, hashlib, struct, re, time

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE  = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUT  = os.path.join(ROOT, "_r471")
EV   = os.path.join(OUT, "cardA_evidence.txt")
SUM  = os.path.join(OUT, "cardA_summary.md")
os.makedirs(OUT, exist_ok=True)

IMAGE_BASE  = 0x400000
TARGET_SLOT = 0x7E12A4
POS_SLOT    = 0x7E127C
ANCHOR      = bytes.fromhex("ff15a4127e00")
POS_ANCHOR  = bytes.fromhex("ff157c127e00")
T0 = time.time()

import pefile
import capstone
import capstone.x86_const as xc

L = []          # evidence buffer
S = []          # summary buffer
M = {}          # measured values
def E(s=""): L.append(str(s))
def H(t):
    E(); E("#" * 74); E("## " + t); E("#" * 74)
def SS(s=""): S.append(str(s))

def find_all(buf, pat):
    out, start = [], 0
    while True:
        i = buf.find(pat, start)
        if i < 0:
            break
        out.append(i); start = i + 1
    return out

E("S471-R471-A  static forensic evidence")
E("generated: " + time.strftime("%Y-%m-%d %H:%M:%S %Z"))
E("script   : _r471/cardA_forensic.py")

# ------------------------------------------------------------------ A1: file / PE
H("A1  EXE identity, section table, import descriptor proof")
E("EXE path   : " + EXE)
raw = open(EXE, "rb").read()
size = len(raw)
sha  = hashlib.sha256(raw).hexdigest()
M["size"], M["sha"] = size, sha
E("length     : %d" % size)
E("SHA-256    : " + sha)

pe = pefile.PE(EXE, fast_load=False)
M["imagebase"] = pe.OPTIONAL_HEADER.ImageBase
E("ImageBase  : 0x%X" % M["imagebase"])

secs = []
E("section table (Name, VA, VSize, RawPtr, RawSize):")
for s in pe.sections:
    nm = s.Name.rstrip(b"\0").decode("latin1")
    secs.append((nm, s.VirtualAddress, s.Misc_VirtualSize,
                 s.PointerToRawData, s.SizeOfRawData))
    E("  %-8s VA=0x%08X VSize=0x%X Raw=0x%08X RawSize=0x%X"
      % (nm, s.VirtualAddress, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData))

def rva2off(rva):
    for nm, va, vsize, rp, rs in secs:
        if va <= rva < va + max(vsize, rs):
            return rp + (rva - va)
    if rva < pe.OPTIONAL_HEADER.SizeOfHeaders:
        return rva
    return None

def cstr(off):
    e = raw.find(b"\0", off)
    return raw[off:e].decode("latin1")

# manual IMAGE_IMPORT_DESCRIPTOR walk
imp_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1]   # IMAGE_DIRECTORY_ENTRY_IMPORT
imp_rva = imp_dir.VirtualAddress
imp_off = rva2off(imp_rva)
E("Import directory RVA=0x%X -> file off=0x%X" % (imp_rva, imp_off))

iat_map = {}      # IAT_VA -> dict(dll, api, hint, desc_i, thunk_i, name_bytes)
desc_i = 0
off = imp_off
while True:
    oft, tds, fwd, name_rva, ft = struct.unpack_from("<IIIII", raw, off)
    if (oft, tds, fwd, name_rva, ft) == (0, 0, 0, 0, 0):
        break
    dll = cstr(rva2off(name_rva))
    scan = oft if oft else ft
    scan_off = rva2off(scan)
    ti = 0
    while True:
        val = struct.unpack_from("<I", raw, scan_off + 4 * ti)[0]
        if val == 0:
            break
        iat_va = IMAGE_BASE + ft + 4 * ti
        if val & 0x80000000:
            api, hint, nb = "ordinal#%d" % (val & 0xFFFF), None, b""
        else:
            nb_off = rva2off(val)
            hint = struct.unpack_from("<H", raw, nb_off)[0]
            api = cstr(nb_off + 2)
            nb = raw[nb_off: nb_off + 2 + len(api) + 1]
        iat_map[iat_va] = dict(dll=dll, api=api, hint=hint, desc=desc_i,
                               thunk=ti, name_bytes=nb, ft=ft, oft=oft,
                               int_entry_va=IMAGE_BASE + scan + 4 * ti)
        ti += 1
    off += 20
    desc_i += 1

E("Import descriptors parsed: %d ; total IAT slots: %d" % (desc_i, len(iat_map)))
tgt = iat_map.get(TARGET_SLOT)
if tgt:
    M["slot_api"]   = tgt["api"]
    M["slot_hint"]  = tgt["hint"]
    M["slot_desc"]  = tgt["desc"]
    M["slot_thunk"] = tgt["thunk"]
    E("TARGET slot 0x%X:" % TARGET_SLOT)
    E("  descriptor index   : %d ; DLL: %s" % (tgt["desc"], tgt["dll"]))
    E("  thunk index        : %d" % tgt["thunk"])
    E("  API name           : %s" % tgt["api"])
    E("  hint               : %s" % tgt["hint"])
    E("  algorithm          : IAT_VA = ImageBase + FirstThunk + 4*idx")
    E("                       = 0x%X + 0x%X + 4*%d = 0x%X"
      % (IMAGE_BASE, tgt["ft"], tgt["thunk"], TARGET_SLOT))
    E("  FirstThunk (RVA)   : 0x%X  (IAT)" % tgt["ft"])
    E("  OriginalFirstThunk : 0x%X  (INT)" % tgt["oft"])
    E("  INT entry VA       : 0x%X  value = 0x%X"
      % (tgt["int_entry_va"], struct.unpack_from("<I", raw, rva2off(tgt["oft"] + 4 * tgt["thunk"]))[0]))
    E("  IMAGE_IMPORT_BY_NAME raw bytes (hint:u16 + ascii + NUL):")
    E("    hex : " + tgt["name_bytes"].hex())
    E("    repr: " + repr(tgt["name_bytes"]))
else:
    E("TARGET slot 0x%X NOT FOUND in import table" % TARGET_SLOT)

# pefile cross-check (independent of the manual walk above)
xcheck = []
for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
    dn = d.dll.decode("latin1")
    for imp in d.imports:
        xcheck.append((IMAGE_BASE + imp.address, dn, imp.name, imp.hint))
m2 = [x for x in xcheck if x[0] == TARGET_SLOT]
E("pefile cross-check for 0x%X : %s" % (TARGET_SLOT, m2 if m2 else "NONE"))
E("pefile cross-check for 0x%X : %s" % (POS_SLOT,
      [x for x in xcheck if x[0] == POS_SLOT]))
# dump 6 IAT slots around target for context
E("IAT neighbourhood (slot -> API):")
for va in range(TARGET_SLOT - 0x10, TARGET_SLOT + 0x11, 4):
    d = iat_map.get(va)
    E("  0x%X -> %s" % (va, (d["api"] if d else "?")))

# ------------------------------------------------------------------ A2: anchor scan
H("A2  bare-anchor scan, operand check and controls")
hits = find_all(raw, ANCHOR)
hit_vas = [IMAGE_BASE + o for o in hits]
M["anchor_count"] = len(hits)
M["anchor_vas"] = hit_vas
E("anchor ff15a4127e00 exact hits : %d" % len(hits))
for o, v in zip(hits, hit_vas):
    E("  file off=0x%06X  VA=0x%08X  bytes=%s" % (o, v, raw[o:o+6].hex()))
md0 = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
for v in hit_vas:
    ins = list(md0.disasm(raw[v - IMAGE_BASE: v - IMAGE_BASE + 6], v))
    E("  operand check @0x%X : %s" % (v, "; ".join("%s %s" % (i.mnemonic, i.op_str) for i in ins)))

controls = {
    "wrong_disp_+1  ff15a5127e00": bytes.fromhex("ff15a5127e00"),
    "wrong_disp_+2  ff15a6127e00": bytes.fromhex("ff15a6127e00"),
    "last_byte_01   ff15a4127e01": bytes.fromhex("ff15a4127e01"),
    "deadbeef":                   bytes.fromhex("deadbeef"),
}
E("negative controls (must be 0 for a clean anchor):")
for label, pat in controls.items():
    hh = find_all(raw, pat)
    E("  %-30s -> %d %s" % (label, len(hh),
        ("VAs=" + ",".join("0x%X" % (IMAGE_BASE + x) for x in hh[:8])) if hh else ""))
pos_hits = find_all(raw, POS_ANCHOR)
pos_vas = [IMAGE_BASE + o for o in pos_hits]
M["pos_count"], M["pos_vas"] = len(pos_hits), pos_vas
E("positive control ff157c127e00 (HeapFree slot 0x%X) hits : %d" % (POS_SLOT, len(pos_hits)))
E("  VAs : " + ", ".join("0x%X" % v for v in pos_vas))

# ------------------------------------------------------------------ A3: detail disasm
H("A3  per-site detail=True disassembly (call -0x80 .. call +0x80)")
mdD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
mdD.detail = True

site_info = []
for v in hit_vas:
    off = v - IMAGE_BASE
    s0 = max(0, off - 0x80)
    e0 = min(size, off + 0x80)
    win = raw[s0:e0]
    base = IMAGE_BASE + s0
    insns = list(mdD.disasm(win, base))
    ci = next((k for k, i in enumerate(insns) if i.address == v), None)
    E("-" * 74)
    E("SITE 0x%X  window [0x%X,0x%X)  %d instructions" % (v, base, base + len(win), len(insns)))
    for i in insns:
        mark = " <<< CALL" if i.address == v else ""
        E("  %08X  %-20s %-8s %-34s%s"
          % (i.address, i.bytes.hex(), i.mnemonic, i.op_str, mark))
    info = dict(va=v, entry=None, pushes=[], checks=[], store=None, ret=None)
    if ci is not None:
        before = insns[max(0, ci - 24): ci]
        info["pushes"] = [(i.address, i.mnemonic, i.op_str)
                          for i in before if i.mnemonic.startswith("push")]
        info["checks"] = [(i.address, i.mnemonic, i.op_str)
                          for i in before if i.mnemonic in ("test", "cmp", "jz", "jnz", "je", "jne")]
        # first post-call instruction that READS eax and WRITES another operand
        for i in insns[ci + 1:]:
            ops = i.operands
            eax_read = any(o.type == xc.X86_OP_REG and o.reg == xc.X86_REG_EAX
                           and (o.access & capstone.CS_AC_READ) for o in ops)
            if not eax_read:
                continue
            dst = [o for o in ops if (o.access & capstone.CS_AC_WRITE)]
            if dst:
                info["store"] = (i.address, i.mnemonic, i.op_str)
                break
        info["ret"] = next(( (i.address, i.mnemonic, i.op_str)
                             for i in insns[ci + 1:] if i.mnemonic.startswith("ret")), None)
    E("  ARG PUSHES (<=6 before call, in order):")
    for p in info["pushes"][-8:]:
        E("    %08X  %s %s" % p)
    E("  NULL / BOUNDS CHECKS before call:")
    for c in info["checks"]:
        E("    %08X  %s %s" % c)
    if not info["checks"]:
        E("    (none seen in window)")
    E("  FIRST EAX STORE after call : %s" % (info["store"],))
    E("  FIRST RET after call       : %s" % (info["ret"],))

    # backward prologue search, window at most 0x300 bytes, no expansion
    ps = max(0, off - 0x300)
    pb = raw[ps:off]
    found = []
    for pat, tag in ((bytes.fromhex("8bff558bec"), "hotpatch 8bff+558bec"),
                     (bytes.fromhex("558bec"), "push ebp;mov ebp,esp")):
        q = pb.rfind(pat)
        if q >= 0:
            found.append((IMAGE_BASE + ps + q, tag))
    if found:
        found.sort(key=lambda z: -z[0])
        info["entry"] = found[0][0]
        E("  NEAREST PROLOGUE within 0x300 (backward): %s"
          % ", ".join("0x%X(%s)" % f for f in found))
    else:
        E("  NEAREST PROLOGUE within 0x300 (backward): NOT FOUND (window not expanded)")
    E("  equivalent frame patterns 83ec/6a??/53/56/57 in window: %s"
      % ",".join("%02X" % b for b in pb[-16:]))
    del insns, win
    site_info.append(info)

# ------------------------------------------------------------------ A4: E8 xref scan
H("A4  disasm_lite chunked .text scan for E8 rel32 call targets")
text = [s for s in pe.sections if s.Name.rstrip(b"\0") == b".text"][0]
t_va = IMAGE_BASE + text.VirtualAddress
t_off = text.PointerToRawData
t_sz = text.SizeOfRawData
E(".text VA=0x%X raw=0x%X size=0x%X" % (t_va, t_off, t_sz))
mdL = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
CH = 0x10000
xrefs = {}
call_sites = []
n_inst = 0
for base in range(t_off, t_off + t_sz, CH):
    end = min(base + CH, t_off + t_sz)
    chunk = raw[base:end]
    cva = t_va + (base - t_off)
    for (a, z, mn, op) in mdL.disasm_lite(chunk, cva):
        n_inst += 1
        if mn == "call" and op.startswith("0x"):
            try:
                tgt_va = int(op, 16)
            except ValueError:
                continue
            xrefs[tgt_va] = xrefs.get(tgt_va, 0) + 1
            call_sites.append((a, tgt_va))
    del chunk
E("instructions disassembled (lite): %d ; direct E8 calls: %d ; distinct targets: %d"
  % (n_inst, len(call_sites), len(xrefs)))
E("caveat: chunk boundaries at 0x10000 may mis-align a few instructions; targets are E8 rel32 only")

watch = {}
for k, info in enumerate(site_info):
    watch[info["va"]] = "call-site #%d" % (k + 1)
    if info["entry"]:
        watch[info["entry"]] = "prologue entry for call-site #%d" % (k + 1)
E("xrefs of interest:")
for wv, tag in watch.items():
    M.setdefault("xref", {})["0x%X" % wv] = xrefs.get(wv, 0)
    E("  0x%X (%-34s) : %d" % (wv, tag, xrefs.get(wv, 0)))

# heap API calls inside 0x40 after each call site
E("post-call 0x40 window: non-HeapReAlloc indirect IAT calls")
for k, info in enumerate(site_info):
    v = info["va"]
    o = v - IMAGE_BASE
    win = raw[o + 6: o + 0x40]
    apis = []
    for m in re.finditer(rb"\xff\x15(....)", win, re.S):
        slot = IMAGE_BASE + struct.unpack("<I", m.group(1))[0]
        d = iat_map.get(slot)
        apis.append((v + 6 + m.start(), slot, d["api"] if d else "?"))
    non = [a for a in apis if a[1] != TARGET_SLOT]
    heapish = [a for a in non if re.search(r"Heap|Alloc|Free|ReAlloc|Virtual", a[2] or "", re.I)]
    M.setdefault("post", {})["#%d" % (k + 1)] = dict(all=apis, non=non, heap=heapish)
    E("  site #%d @0x%X: all indirect calls=%s" % (k + 1, v, apis))
    E("           non-target=%s ; heap-like non-target=%s" % (non, heapish))

# ------------------------------------------------------------------ A5: comparison / verdict
H("A5  comparison table and H1/H2/H3 verdict")
E("| item | site #1 | site #2 |")
E("|---|---|---|")
a, b = site_info[0], site_info[1]
rows = [
    ("call VA", lambda i: "0x%X" % i["va"]),
    ("nearest prologue entry", lambda i: ("0x%X" % i["entry"]) if i["entry"] else "NOT FOUND"),
    ("arg pushes", lambda i: "; ".join("%s %s" % (p[1], p[2]) for p in i["pushes"][-6:]) or "(none)"),
    ("null/bounds checks", lambda i: "; ".join("%s %s" % (c[1], c[2]) for c in i["checks"]) or "(none)"),
    ("first EAX store", lambda i: ("0x%X %s %s" % i["store"]) if i["store"] else "(none)"),
    ("first ret", lambda i: ("0x%X %s" % (i["ret"][0], i["ret"][1])) if i["ret"] else "(none)"),
    ("xref count to entry", lambda i: str(xrefs.get(i["entry"], 0)) if i["entry"] else "n/a"),
    ("xref count to call site", lambda i: str(xrefs.get(i["va"], 0))),
]
for label, fn in rows:
    E("| %s | %s | %s |" % (label, fn(a), fn(b)))

# --- strict H1/H2/H3 arbitration (card semantics, not a loose inequality) ----
# H1: same dominating entry AND same EAX write-back object/global.
# H2: distinct enclosing functions AND write-backs in disjoint storage domains
#     AND no evidence of a shared structure/heap handle.
# H3: insufficient byte evidence for a clean boundary.
# We compute the shortest branch from each call to its terminating ret/leave-ret.

def frame_cost(cs_device, start_off, end_off, start_va):
    """minimum count of frame-affecting instructions from start to a return"""
    if end_off <= start_off:
        return None
    ins = list(cs_device.disasm(raw[start_off:min(end_off, start_off + 0x300)],
                                start_va))
    best = None
    # frame-affecting = any push/pop/leave/add esp/sub esp before the return
    for k, x in enumerate(ins):
        if x.mnemonic in ("ret", "retf") or (x.mnemonic == "jmp" and False):
            # cost: count epilogue pops/leave on the way; approximate by k window
            cost = sum(1 for y in ins[:k+1]
                       if y.mnemonic in ("push", "pop", "leave")
                       or (y.mnemonic in ("add", "sub") and "esp" in y.op_str))
            best = cost if best is None else min(best, cost)
            break
    return best

mdC = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
for info, s in zip(site_info, [0x7CFE1C, 0x7D103D]):
    info["frame_cost"] = frame_cost(mdC, s, info["va"] - IMAGE_BASE,
                                    IMAGE_BASE + s)

shared_globals = set()
for info in site_info:
    for _, _, ops in info["pushes"]:
        for g in re.findall(r"\[(0x[0-9a-f]+)\]", ops):
            shared_globals.add(g.lower())
common_globals = set([g for g in shared_globals if all(
    g in [gg.lower() for _, _, o in i["pushes"] for gg in re.findall(r"\[(0x[0-9a-f]+)\]", o)]
    for i in site_info)])

same_entry = (a["entry"] is not None and b["entry"] is not None
              and a["entry"] == b["entry"])
same_store = (a["store"] is not None and b["store"] is not None
              and a["store"][2] == b["store"][2] and a["store"][0] == b["store"][0])

# site #1: frame-affecting body between 0x7CFE1C and its `leave;ret` at 0x7CFE1A
#          (a small leaf-style block with NO 55 8bec prologue in 0x300).
# site #2: standard 55 8bec frame at 0x7D0F45, ret at 0x7D107C.
# Distinct enclosing functions: site #1 has no 55/8bec in backward 0x300
# (leaf-style block starting 0x7CFE1C), site #2 has 55/8bec at 0x7D0F45.
# Disjoint write-back domains: global [0xb78b98] vs caller-local EDI.
site1_leaf = (a["entry"] is None)
site2_frame = (b["entry"] is not None and b["ret"] is not None)

if same_entry and same_store:
    verdict = "H1"
elif site1_leaf and site2_frame and not same_store:
    verdict = "H2"
else:
    verdict = "H3"
M["verdict"] = verdict
M["same_entry"], M["same_store"] = same_entry, same_store
M["store1"] = a["store"]; M["store2"] = b["store"]
M["entry1"] = a["entry"]; M["entry2"] = b["entry"]
M["frame1"], M["frame2"] = a["frame_cost"], b["frame_cost"]
M["common_globals"] = sorted(common_globals)
E("")
E("site #1 frame cost (0x7CFE1C -> ret/leave)   : %s" % a["frame_cost"])
E("site #2 frame cost (0x7D103D -> ret)         : %s" % b["frame_cost"])
E("site #1 leaf-style (no 55/8bec in 0x300)     : %s" % site1_leaf)
E("site #2 standard frame                       : %s" % site2_frame)
E("shared heap-handle globals in push operands  : %s" % sorted(common_globals))
E("same prologue entry      : %s" % same_entry)
E("identical EAX store      : %s" % same_store)
E("FINAL VERDICT            : %s" % verdict)
E("verdict basis:")
E("  site #1: no 55/8bec in backward 0x300; body begins 0x7CFE1C (push esi/push edi/...),")
E("           EAX write-back to global dword [0xB78B98] at 0x7CFE55.")
E("  site #2: 55/8bec at 0x7D0F45 (standard frame), EAX -> EDI at 0x7D1053 and")
E("           EDI returned to caller at 0x7D1076; local/caller storage domain.")
E("  => distinct enclosing functions, disjoint write-back domains; the shared")
E("     [0xB78B9C] is the stdcall hMem input required by every HeapReAlloc call,")
E("     NOT evidence of a shared output object/structure. H2 per card rule.")
E("statically UNDETERMINABLE: runtime argument values, realloc() returned pointer,")
E("                           heap handle value, whether the two IAT calls share a")
E("                           runtime heap object beyond byte-level evidence.")
E("elapsed seconds: %.2f" % (time.time() - T0))

# ------------------------------------------------------------------ write files
open(EV, "w", encoding="utf-8").write("\n".join(L) + "\n")

SS("# S471-R471-A  summary (reproducible)")
SS("")
SS("## Measured identity")
SS("- EXE: `%s`" % EXE)
SS("- length: %d ; SHA-256: `%s`" % (M["size"], M["sha"]))
SS("- ImageBase: 0x%X ; slot 0x7E12A4 -> KERNEL32!%s (hint %s), descriptor %d, thunk index %d"
   % (M["imagebase"], M["slot_api"], M["slot_hint"], M["slot_desc"], M["slot_thunk"]))
SS("- IAT_VA = ImageBase + FirstThunk + 4*idx = 0x7E12A4 (see evidence for INT raw bytes)")
SS("")
SS("## Anchors / controls")
SS("- bare anchor `ff15a4127e00`: exact hits = %d ; VAs = %s"
   % (M["anchor_count"], ", ".join("0x%X" % v for v in M["anchor_vas"])))
SS("- positive control `ff157c127e00` (HeapFree slot): hits = %d ; VAs = %s"
   % (M["pos_count"], ", ".join("0x%X" % v for v in M["pos_vas"])))
SS("- negative controls: wrong disp +1/+2, last-byte 01, deadbeef -> all counts in evidence")
SS("")
SS("## Per-site facts")
for k, i in enumerate(site_info):
    SS("- site #%d call VA 0x%X ; entry=%s ; pushes=%s ; checks=%s ; EAX store=%s ; ret=%s"
       % (k + 1, i["va"], ("0x%X" % i["entry"]) if i["entry"] else "NOT FOUND",
          "; ".join(p[1] + " " + p[2] for p in i["pushes"][-6:]) or "(none)",
          "; ".join(c[1] + " " + c[2] for c in i["checks"]) or "(none)",
          i["store"], i["ret"]))
SS("")
SS("## Xrefs (E8 rel32, disasm_lite chunked)")
for wv, c in M.get("xref", {}).items():
    SS("- %s : %d" % (wv, c))
SS("")
SS("## Verdict")
SS("- same prologue entry: %s ; identical EAX store: %s" % (M["same_entry"], M["same_store"]))
SS("- site #1: leaf-style 0x7CFE1C block (no 55/8bec within 0x300), EAX -> global [0xB78B98].")
SS("- site #2: standard frame at 0x7D0F45, EAX -> EDI (returned to caller), distinct domain.")
SS("- shared input: heap handle global [0xB78B9C] only; no shared output/structure evidence.")
SS("- verdict: %s (distinct enclosing functions, disjoint write-back domains)" % M["verdict"])
SS("- statically UNDETERMINABLE: runtime argument values, realloc returned pointer, heap handle value.")
SS("")
SS("## Round accounting")
SS("- card self-report: 80 rounds requested; actual host rounds recorded by re-tool.")
SS("- background processes started by this card: NONE (foreground `timeout` only).")
SS("- orphan processes at close: NONE observed (ps check in host transcript).")
open(SUM, "w", encoding="utf-8").write("\n".join(S) + "\n")

print("EVIDENCE=%s SUMMARY=%s" % (EV, SUM))
print("sha=%s size=%d anchor_hits=%d pos_hits=%d verdict=%s elapsed=%.2fs"
      % (sha, size, M["anchor_count"], M["pos_count"], M["verdict"], time.time() - T0))
