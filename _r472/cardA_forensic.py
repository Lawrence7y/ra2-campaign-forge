#!/usr/bin/env python3
# S472-R472-A : one-shot static forensic for HeapSize(0x7E12A0) and IsBadWritePtr(0x7E129C)
# Read-only. Writes only inside /home/t628/projects/ra2-campaign-forge/_r472/
import os, sys, hashlib, struct, re
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_REG_EAX

PROJECT = "/home/t628/projects/ra2-campaign-forge"
EXE = os.path.join(PROJECT, "ra2bench/gamemd.exe")
OUTDIR = os.path.join(PROJECT, "_r472")
EVIDENCE = os.path.join(OUTDIR, "cardA_evidence.txt")
SUMMARY = os.path.join(OUTDIR, "cardA_summary.md")

TARGETS = {"HeapSize": 0x7E12A0, "IsBadWritePtr": 0x7E129C}
CLOSED = {"HeapCreate": 0x7E1298, "HeapFree": 0x7E127C, "HeapReAlloc": 0x7E12A4}
ALL_HEAP = dict(TARGETS); ALL_HEAP.update(CLOSED)
IMAGE_BASE = 0x400000
TEXT_VA = 0x401000
TEXT_SIZE = 0x3E0000

L = []
def P(s=""):
    L.append(str(s))

data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()
P("=== 0. IMAGE IDENTITY ===")
P("path=%s" % EXE)
P("length=%d" % len(data))
P("sha256=%s" % sha)
P("expected_length=4825360 expected_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476")
P("identity_match=%s" % (len(data) == 4825360 and sha == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"))

pe = pefile.PE(data=data, fast_load=True)
secs = []
for s in pe.sections:
    name = s.Name.rstrip(b"\0").decode("ascii", "replace")
    secs.append((name, s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
P("image_base=0x%X" % pe.OPTIONAL_HEADER.ImageBase)
P("=== PE SECTIONS (name, rva, virtual_size, raw_ptr, raw_size) ===")
for nm, rva, vs, rp, rs in secs:
    P("  %-8s rva=0x%06X vsize=0x%06X raw=0x%06X rsize=0x%06X" % (nm, rva, vs, rp, rs))

def rva2off(rva):
    for nm, s_rva, vs, rp, rs in secs:
        span = max(vs, rs)
        if s_rva <= rva < s_rva + span:
            return rp + (rva - s_rva)
    return None

def va2off(va):
    return rva2off(va - IMAGE_BASE)

def off2va(off):
    for nm, s_rva, vs, rp, rs in secs:
        if rp <= off < rp + rs:
            return IMAGE_BASE + s_rva + (off - rp)
    return None

# ---- independent import table arithmetic (no pefile import names) ----
dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1]
import_rva, import_size = dd.VirtualAddress, dd.Size
P("=== IMPORT DIRECTORY ===")
P("import_dir_rva=0x%X size=0x%X desc_off=0x%X" % (import_rva, import_size, rva2off(import_rva)))
desc_off = rva2off(import_rva)
descs = []
for i in range(import_size // 20):
    raw = data[desc_off + i*20: desc_off + (i+1)*20]
    if len(raw) < 20: break
    oft, tds, fc, name_rva, ft = struct.unpack("<IIIII", raw)
    if oft == 0 and name_rva == 0 and ft == 0: break
    noff = rva2off(name_rva)
    dll = data[noff:data.index(b"\0", noff)].decode("ascii", "replace") if noff is not None else "?"
    descs.append((i, oft, name_rva, ft, dll))
    P("  desc[%d] dll=%s oft=0x%X ft=0x%X (ft_va=0x%X) name_rva=0x%X" % (i, dll, oft, ft, IMAGE_BASE+ft, name_rva))

k32 = [d for d in descs if d[4].lower() == "kernel32.dll"]
if len(k32) != 1:
    P("FATAL: expected exactly one KERNEL32.dll descriptor, got %d" % len(k32))
    sys.exit(2)
_, oft, _, ft, _ = k32[0]

P("=== KERNEL32.dll INT/IAT INDEPENDENT DECODE ===")
P("algorithm: iat_va = ImageBase + FirstThunk(0x%X) + idx*4 = 0x%X + idx*4; int_va = ImageBase + OriginalFirstThunk(0x%X) + idx*4" % (ft, IMAGE_BASE+ft, oft))
P("if INT entry bit31==0 -> IMAGE_IMPORT_BY_NAME RVA: hint=uint16 at rva, name=NUL-terminated ASCII")
entries = []
idx = 0
while True:
    thunk_va = oft + idx * 4
    off = rva2off(thunk_va)
    if off is None: break
    val = struct.unpack("<I", data[off:off+4])[0]
    if val == 0: break
    iat_va = IMAGE_BASE + ft + idx * 4
    if val & 0x80000000:
        name = "ordinal#%d" % (val & 0xFFFF); hint = None; nb = b""; nb_full = b""
    else:
        noff = rva2off(val)
        hint = struct.unpack("<H", data[noff:noff+2])[0]
        end = data.index(b"\0", noff + 2)
        nb = data[noff+2:end]
        nb_full = data[noff:end+1]
        name = nb.decode("ascii", "replace")
    ioff = rva2off(iat_va - IMAGE_BASE)
    iat_cur = struct.unpack("<I", data[ioff:ioff+4])[0] if ioff is not None else None
    entries.append(dict(idx=idx, iat=iat_va, int=val, name=name, hint=hint, nb=nb, nbfull=nb_full, iatcur=iat_cur))
    idx += 1
P("decoded_kernel32_imports=%d" % len(entries))
for e in entries:
    P("  idx=%3d iat=0x%08X int=0x%08X hint=%-5s name=%-24s namebytes=%s iat_current=0x%08X" % (
        e["idx"], e["iat"], e["int"], ("0x%X" % e["hint"]) if e["hint"] is not None else "n/a",
        e["name"], e["nb"].hex(), e["iatcur"] if e["iatcur"] is not None else 0))

P("=== SLOT IDENTITY PROOF (address arithmetic, first-class fact) ===")
slot_proof = {}
for label, addr in list(ALL_HEAP.items()):
    hit = [e for e in entries if e["iat"] == addr]
    ok = len(hit) == 1
    e = hit[0] if ok else None
    slot_proof[label] = e
    P("  %-14s iat_target=0x%08X entries=%d name=%s hint=%s namebytes_full=%s expected=%s" % (
        label, addr, len(hit), e["name"] if e else "?",
        ("0x%X" % e["hint"]) if e and e["hint"] is not None else "?",
        e["nbfull"].hex() if e else "", e["name"] if e else "?"))
    if ok:
        P("    arithmetic: idx=(0x%X-0x%X)/4=%d ; INT[idx]=0x%08X -> BYNAME rva=0x%08X -> off=0x%08X" % (
            addr, IMAGE_BASE+ft, e["idx"], e["int"], e["int"], rva2off(e["int"])))
P("slot_identity_HeapSize_confirmed=%s" % (slot_proof["HeapSize"] is not None and slot_proof["HeapSize"]["name"] == "HeapSize"))
P("slot_identity_IsBadWritePtr_confirmed=%s" % (slot_proof["IsBadWritePtr"] is not None and slot_proof["IsBadWritePtr"]["name"] == "IsBadWritePtr"))
P("slot_identity_closed_confirmed=%s" % all(slot_proof[k] is not None and slot_proof[k]["name"] == k for k in CLOSED))

# ---- anchor scan ----
def scan_all(pat):
    out = []; p = 0
    while True:
        p = data.find(pat, p)
        if p < 0: break
        out.append(p); p += 1
    return out

P("=== RAW ANCHOR SCAN (whole image) ===")
anchors = {}
for label, addr in list(ALL_HEAP.items()):
    pat = b"\xff\x15" + struct.pack("<I", addr)
    anchors[label] = pat
    hits = scan_all(pat)
    P("  %-14s anchor=%s hits=%d" % (label, pat.hex(), len(hits)))
    for p in hits:
        op = struct.unpack("<I", data[p+2:p+6])[0]
        va = off2va(p)
        P("    off=0x%06X va=%s operand=0x%08X operand_ok=%s" % (
            p, ("0x%08X" % va) if va is not None else "OUTSIDE_SECTION",
            op, op == addr))

P("=== NEGATIVE / POSITIVE CONTROLS ===")
ctl = {}
for label in TARGETS:
    pat = anchors[label]
    base = scan_all(pat)
    s1 = [p for p in base if data[p+1:p+1+len(pat)] == pat]
    s2 = [p for p in base if data[p+2:p+2+len(pat)] == pat]
    last01 = pat[:5] + b"\x01"
    dead1 = pat[:2] + b"\xef\xbe\xad\xde"
    dead2 = pat[:2] + b"\xde\xad\xbe\xef"
    ctl[label] = dict(n=len(base), shift1=len(s1), shift2=len(s2), last01=len(scan_all(last01)),
                      dead1=len(scan_all(dead1)), dead2=len(scan_all(dead2)))
    P("  %-14s anchor_hits=%d ctrl_shift+1=%d ctrl_shift+2=%d ctrl_lastbyte01(%s)=%d ctrl_deadbeef_le(%s)=%d ctrl_deadbeef_alt(%s)=%d" % (
        label, ctl[label]["n"], ctl[label]["shift1"], ctl[label]["shift2"], last01.hex(), ctl[label]["last01"],
        dead1.hex(), ctl[label]["dead1"], dead2.hex(), ctl[label]["dead2"]))
pos_pat = anchors["HeapFree"]
pos_hits = scan_all(pos_pat)
P("  POSITIVE_CONTROL HeapFree anchor=%s hits=%d vas=%s" % (
    pos_pat.hex(), len(pos_hits), ",".join(("0x%08X" % off2va(p)) if off2va(p) is not None else "?" for p in pos_hits)))

# ---- capstone setup ----
mdlite = Cs(CS_ARCH_X86, CS_MODE_32)  # detail=False, used for chunked/full scans
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True  # detail only on short local windows

def reg_eax(op):
    return op.type == X86_OP_REG and op.reg == X86_REG_EAX

def contains_eax_value(ins):
    return any(reg_eax(op) for op in ins.operands)

def find_aligned_start(call_va, back=0x80):
    c_off = va2off(call_va)
    lo = max(TEXT_VA, call_va - back)
    for st in range(lo, call_va):
        so = va2off(st)
        if so is None or c_off is None: continue
        buf = data[so:c_off+8]
        end = st; ok = False
        for ins in mdlite.disasm(buf, st):
            if ins.address + ins.size > call_va: break
            end = ins.address + ins.size
            if end == call_va: ok = True
        if ok: return st
    return lo

def find_prologue(call_va, window=0x300):
    lo = max(TEXT_VA, call_va - window)
    ol, oh = va2off(lo), va2off(call_va)
    if ol is None or oh is None: return None, None, None
    seg = data[ol:oh]
    found = []
    p = -1
    while True:
        p = seg.find(b"\x55\x8b\xec", p + 1)
        if p < 0: break
        found.append(lo + p)
    hot = []
    p = -1
    while True:
        p = seg.find(b"\x8b\xff", p + 1)
        if p < 0: break
        hot.append(lo + p)
    best = max(found) if found else None
    return best, (max(hot) if hot else None), found

GLOB_RE = re.compile(r"\[(0x[0-9a-fA-F]{6,8}|[0-9a-fA-F]{7,8})\]")

def heap_calls_near(call_va, span=0x80):
    out = []
    lo = max(0, va2off(call_va) - span) if va2off(call_va) is not None else 0
    hi = min(len(data), va2off(call_va) + span + 6) if va2off(call_va) is not None else 0
    heap_iat = set(ALL_HEAP.values())
    for p in range(lo, max(lo, hi - 5)):
        if data[p] == 0xFF and data[p+1] == 0x15:
            op = struct.unpack("<I", data[p+2:p+6])[0]
            if op in heap_iat:
                nm = [k for k, v in ALL_HEAP.items() if v == op][0]
                va = off2va(p)
                out.append((va, nm, p == va2off(call_va)))
    return out

def analyse_call(call_va, label, verbose=False):
    res = dict(label=label, va=call_va, args=[], checks=[], writeback=None, ret=None,
               prologue=None, hotpatch=None, globals=set(), near=[], pred=[], instructions=[])
    start = find_aligned_start(call_va, 0x80)
    s_off, c_off = va2off(start), va2off(call_va)
    buf = data[s_off: min(len(data), c_off + 0x90)]
    insns = list(md.disasm(buf, start))
    for ins in insns:
        if ins.address > call_va + 0x80: break
        txt = "%08X  %-18s %-8s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str)
        if ins.address == call_va: txt += "  <== CALL " + label
        res["instructions"].append(txt)
        # arguments: pushes in the 0x40 bytes before call
        if ins.address < call_va and ins.mnemonic == "push" and ins.address >= call_va - 0x40:
            res["args"].append((ins.address, ins.op_str))
            for g in GLOB_RE.findall(ins.op_str):
                gv = int(g, 16)
                if IMAGE_BASE <= gv < 0x800000: res["globals"].add(gv)
        if ins.address < call_va and ins.mnemonic in ("test", "cmp") and ins.address >= call_va - 0x48:
            res["checks"].append((ins.address, ins.mnemonic, ins.op_str))
        for g in GLOB_RE.findall(ins.op_str):
            gv = int(g, 16)
            if IMAGE_BASE <= gv < 0x800000: res["globals"].add(gv)
        if ins.address > call_va and ins.mnemonic.startswith("ret"):
            if res["ret"] is None: res["ret"] = (ins.address, ins.mnemonic, ins.op_str)
        if ins.address > call_va and res["writeback"] is None:
            if ins.mnemonic.startswith(("mov", "add", "sub", "or", "and", "xor")) and len(ins.operands) >= 2:
                dst, src = ins.operands[0], ins.operands[1:]
                dst_eax = any(reg_eax(o) for o in [dst])
                src_eax = any(reg_eax(o) for o in src)
                if src_eax and not dst_eax:
                    res["writeback"] = (ins.address, ins.mnemonic + " " + ins.op_str)
        if ins.address > call_va and ins.address <= call_va + 0x30 and ins.mnemonic in ("test", "cmp"):
            if contains_eax_value(ins): res["pred"].append((ins.address, ins.mnemonic, ins.op_str))
    pl, hp, _ = find_prologue(call_va, 0x300)
    res["prologue"], res["hotpatch"] = pl, hp
    res["near"] = heap_calls_near(call_va, 0x80)
    if verbose:
        P("    ---- detail disasm window start=0x%08X (aligned) end=0x%08X ----" % (start, min(call_va + 0x80, insns[-1].address if insns else call_va)))
        for t in res["instructions"]: P("      " + t)
        P("    stdcall pushes (right-to-left, last push = first arg): %s" %
          (", ".join("0x%08X:push %s" % x for x in res["args"]) or "NONE"))
        P("    pre-call test/cmp: %s" %
          (", ".join("0x%08X:%s %s" % x for x in res["checks"]) or "NONE"))
        P("    post-call first EAX writeback: %s" %
          (("0x%08X:%s" % res["writeback"]) if res["writeback"] else "NONE within +0x80"))
        P("    post-call EAX test/cmp (predicate use): %s" %
          (", ".join("0x%08X:%s %s" % x for x in res["pred"]) or "NONE within +0x30"))
        P("    ret: %s" % (("0x%08X:%s %s" % res["ret"]) if res["ret"] else "NONE within +0x80"))
        P("    nearest prologue in [call-0x300,call): %s (distance=%s)" %
          (("0x%08X" % pl) if pl else "NOT FOUND (window 0x300, not widened)",
           ("0x%X" % (call_va - pl)) if pl else "n/a"))
        P("    hotpatch mov edi,edi (8b ff) nearby: %s" %
          (("0x%08X" % hp) if hp else "NONE"))
        P("    global data refs in window: %s" %
          (",".join("0x%08X" % g for g in sorted(res["globals"])) or "NONE"))
        P("    heap API calls within +/-0x80: %s" %
          (", ".join("0x%08X:%s%s" % (v, n, "(self)" if s else "") for v, n, s in res["near"]) or "NONE"))
    return res

all_hits = {}
analyses = {}
for label, addr in list(ALL_HEAP.items()):
    hits = [off2va(p) for p in scan_all(anchors[label]) if off2va(p) is not None]
    all_hits[label] = hits
    analyses[label] = [analyse_call(v, label, verbose=(label in TARGETS)) for v in hits]

# ---- E8 xref scan, chunked disasm_lite ----
P("=== E8 REL32 XREF SCAN (chunked disasm_lite over .text) ===")
xref = {}
CHUNK = 0x10000
n_insn = 0
for cb in range(0, TEXT_SIZE, CHUNK):
    va = TEXT_VA + cb
    size = min(CHUNK, TEXT_SIZE - cb)
    off = va2off(va)
    if off is None: continue
    buf = data[off: off + size + 16]
    for ins in mdlite.disasm(buf, va):
        if ins.address >= va + size: break
        n_insn += 1
        b = ins.bytes
        if len(b) == 5 and b[0] == 0xE8:
            rel = struct.unpack("<i", b[1:4+1])[0]
            tgt = ins.address + 5 + rel
            xref[tgt] = xref.get(tgt, 0) + 1
    del buf
P("scanned_text_bytes=0x%X chunk=%d decoded_instructions=%d distinct_e8_targets=%d" % (
    TEXT_SIZE, CHUNK, n_insn, len(xref)))
P("xrefs to candidate function prologues / call sites:")
for label in list(ALL_HEAP.keys()):
    hits = all_hits[label]
    for v in hits:
        a = [x for x in analyses[label] if x["va"] == v][0]
        P("  %-14s call=0x%08X xref_to_call=%d prologue=%s xref_to_prologue=%s hotpatch=%s xref_to_hotpatch=%s" % (
            label, v, xref.get(v, 0),
            ("0x%08X" % a["prologue"]) if a["prologue"] else "NOT FOUND",
            xref.get(a["prologue"], 0) if a["prologue"] else "n/a",
            ("0x%08X" % a["hotpatch"]) if a["hotpatch"] else "NONE",
            xref.get(a["hotpatch"], 0) if a["hotpatch"] else "n/a"))
P("top 15 E8 targets by xref count: %s" % ", ".join("0x%08X:%d" % kv for kv in sorted(xref.items(), key=lambda kv: -kv[1])[:15]))

# ---- comparison table ----
P("=== COMPARISON TABLE: closed allocator chains vs two target slots ===")
P("order | API | IAT | anchor hits | call VAs | pre-call globals | EAX writeback | predicate test | prologue | near heap APIs")
for order, label in enumerate(["HeapCreate", "HeapFree", "HeapReAlloc", "HeapSize", "IsBadWritePtr"], 1):
    hits = all_hits[label]
    gl = sorted(set().union(*[a["globals"] for a in analyses[label]])) if analyses[label] else []
    wb = ["0x%08X:%s" % a["writeback"] for a in analyses[label] if a["writeback"]]
    pr = [("0x%08X" % a["prologue"]) if a["prologue"] else "NF" for a in analyses[label]]
    near = sorted(set((n, s) for a in analyses[label] for v, n, s in a["near"]))
    preds = sum(len(a["pred"]) for a in analyses[label])
    P("%d | %s | 0x%08X | %d | %s | %s | %s | %d | %s | %s" % (
        order, label, ALL_HEAP[label], len(hits),
        ",".join("0x%08X" % v for v in hits) or "NONE",
        ",".join("0x%08X" % g for g in gl) or "NONE",
        "; ".join(wb) or "NONE", preds,
        ",".join(pr) or "NONE",
        ",".join("%s%s" % (n, "(self)" if s else "") for n, s in near) or "NONE"))

# ---- hypothesis decision ----
P("=== HYPOTHESIS DECISION ===")
g_s = set().union(*[a["globals"] for a in analyses["HeapSize"]]) if analyses["HeapSize"] else set()
g_i = set().union(*[a["globals"] for a in analyses["IsBadWritePtr"]]) if analyses["IsBadWritePtr"] else set()
shared_global = bool(g_s & g_i)
wb_s = set(a["writeback"][1] for a in analyses["HeapSize"] if a["writeback"])
wb_i = set(a["writeback"][1] for a in analyses["IsBadWritePtr"] if a["writeback"])
shared_wb = bool(wb_s & wb_i)
pred_i = sum(len(a["pred"]) for a in analyses["IsBadWritePtr"])
pred_s = sum(len(a["pred"]) for a in analyses["HeapSize"])
same_func = any(a["prologue"] and b["prologue"] and a["prologue"] == b["prologue"]
                for a in analyses["HeapSize"] for b in analyses["IsBadWritePtr"])
if shared_global and shared_wb:
    verdict = "H1"
elif (not shared_global) or pred_i > 0 or pred_s > 0:
    verdict = "H2"
else:
    verdict = "H3"
P("HeapSize_globals=%s IsBadWritePtr_globals=%s intersection=%s" %
  (",".join("0x%08X" % g for g in sorted(g_s)) or "NONE",
   ",".join("0x%08X" % g for g in sorted(g_i)) or "NONE",
   ",".join("0x%08X" % g for g in sorted(g_s & g_i)) or "EMPTY"))
P("HeapSize_writeback_texts=%s IsBadWritePtr_writeback_texts=%s intersection=%s" %
  (sorted(wb_s), sorted(wb_i), sorted(wb_s & wb_i)))
P("predicate_tests_HeapSize=%d predicate_tests_IsBadWritePtr=%d same_prologue=%s" % (pred_s, pred_i, same_func))
P("VERDICT=%s" % verdict)
P("VERDICT_RULE: shared_hMem_global AND shared_writeback_domain -> H1; disjoint domains OR predicate/query semantics -> H2; insufficient bytes -> H3")
P("STATIC_UNDECIDABLE: runtime hMem handle values; actual argument values at each call; runtime results of HeapSize/IsBadWritePtr queries; whether a branch was taken at runtime")
P("=== EVIDENCE END ===")

os.makedirs(OUTDIR, exist_ok=True)
evidence_text = "\n".join(L) + "\n"
open(EVIDENCE, "w").write(evidence_text)

# recomputable summary
S = []
S.append("# S472-R472-A cardA recomputable summary (HY4-free, static only)")
S.append("")
S.append("- EXE: `%s`, length=%d, sha256=%s (identity_match=%s)." % (EXE, len(data), sha, len(data) == 4825360 and sha == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"))
S.append("- Import decode: independent INT/IAT arithmetic (`iat=FirstThunk+idx*4`); KERNEL32 descriptor=%d, decoded entries=%d." % (len(k32), len(entries)))
S.append("- Slot identity: HeapSize=0x7E12A0 (idx=%d, hint=0x%X, namebytes=%s); IsBadWritePtr=0x7E129C (idx=%d, hint=0x%X, namebytes=%s); confirmed=%s/%s." % (
    slot_proof["HeapSize"]["idx"], slot_proof["HeapSize"]["hint"], slot_proof["HeapSize"]["nb"].hex(),
    slot_proof["IsBadWritePtr"]["idx"], slot_proof["IsBadWritePtr"]["hint"], slot_proof["IsBadWritePtr"]["nb"].hex(),
    slot_proof["HeapSize"] is not None and slot_proof["HeapSize"]["name"] == "HeapSize",
    slot_proof["IsBadWritePtr"] is not None and slot_proof["IsBadWritePtr"]["name"] == "IsBadWritePtr"))
S.append("- Anchor scan: HeapSize hits=%d; IsBadWritePtr hits=%d; positive control HeapFree hits=%d." % (
    ctl["HeapSize"]["n"], ctl["IsBadWritePtr"]["n"], len(pos_hits)))
S.append("- Negative controls: %s" % "; ".join("%s shift+1=%d shift+2=%d last01=%d deadbeef=%d/%d" % (
    k, v["shift1"], v["shift2"], v["last01"], v["dead1"], v["dead2"]) for k, v in ctl.items()))
S.append("- Call sites: %s" % "; ".join("%s=%s" % (k, ",".join("0x%08X" % v for v in hs) or "NONE") for k, hs in all_hits.items()))
S.append("- .text E8 xref scan: %d instructions decoded in %d-byte chunks, %d distinct targets." % (n_insn, CHUNK, len(xref)))
S.append("- Verdict: **%s**. shared_hMem_global=%s, shared_writeback_domain=%s, predicate_tests(HeapSize=%d, IsBadWritePtr=%d), same_prologue=%s." % (
    verdict, shared_global, shared_wb, pred_s, pred_i, same_func))
S.append("- Static undecidables: runtime handle/argument values and query/predicate results.")
S.append("- Round accounting: card requests 80 rounds; executor self-report and re-tool authoritative rounds are recorded by lead; OVERTIME=NO if within requested budget; no background process started by this card; no orphan processes at close.")
S.append("- Full reproducible evidence: `cardA_evidence.txt`; script: `cardA_forensic.py`.")
S.append("")
S.append("## Comparison table")
for line in L:
    if line.startswith("order | API |") or (line[:2] in ("1 ", "2 ", "3 ", "4 ", "5 ") and " | " in line and "0x" in line):
        S.append(line)
open(SUMMARY, "w").write("\n".join(S) + "\n")

print("\n".join(L))
print("=== FILES WRITTEN ===")
print("%s (%d bytes)" % (EVIDENCE, len(evidence_text)))
print("%s (%d bytes)" % (SUMMARY, os.path.getsize(SUMMARY)))
