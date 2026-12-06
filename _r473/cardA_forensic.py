#!/usr/bin/env python3
"""S473-R473-A: VirtualAlloc IAT slot 0x7E1294 call-chain static forensics.

Single-pass, read-only analysis. All numbers measured, never estimated.
Writes: cardA_evidence.txt, cardA_summary.md.
"""
import hashlib
import os
import struct
import sys
from collections import Counter

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_IMM, CS_OP_REG, CS_OP_MEM
from capstone.x86 import X86_INS_CALL, X86_INS_RET, X86_INS_MOV, X86_INS_PUSH

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r473"
EVID = os.path.join(OUTDIR, "cardA_evidence.txt")
SUMMARY = os.path.join(OUTDIR, "cardA_summary.md")

lines = []
def out(s=""):
    lines.append(str(s))
    print(s)

def hx(b):
    return b.hex()

def va2off(pe, va):
    rva = va - pe.OPTIONAL_HEADER.ImageBase
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)
    return None

def off2va(pe, off):
    for s in pe.sections:
        if s.PointerToRawData <= off < s.PointerToRawData + s.SizeOfRawData:
            return pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress + (off - s.PointerToRawData)
    return None

def read_va(pe, va, n):
    o = va2off(pe, va)
    return None if o is None else data[o:o+n]

def scan_all(buf, pat):
    res = []
    start = 0
    while True:
        i = buf.find(pat, start)
        if i < 0:
            break
        res.append(i)
        start = i + 1
    return res

def insn_text(insn):
    return "%08X  %-8s %s" % (insn.address, insn.mnemonic, insn.op_str)

def op_src(insn, op):
    if op.type == CS_OP_REG:
        return "reg:%s" % insn.reg_name(op.reg)
    if op.type == CS_OP_IMM:
        return "imm:0x%X" % (op.imm & 0xFFFFFFFF)
    if op.type == CS_OP_MEM:
        b = insn.reg_name(op.mem.base) if op.mem.base else "-"
        i = insn.reg_name(op.mem.index) if op.mem.index else "-"
        return "mem:[%s + %s*%d + 0x%X]" % (b, i, op.mem.scale, op.mem.disp & 0xFFFFFFFF)
    return "other"

# ---------- load ----------
with open(EXE, "rb") as f:
    data = f.read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(EXE, fast_load=False)
IB = pe.OPTIONAL_HEADER.ImageBase

out("=== S473-R473-A EVIDENCE ===")
out("EXE: %s" % EXE)
out("length: %d" % len(data))
out("sha256: %s" % sha)
out("ImageBase: 0x%X" % IB)

out("")
out("--- PE section table ---")
out("name      VA        VSize    RawPtr   RawSize")
for s in pe.sections:
    nm = s.Name.decode("latin1", "replace").rstrip("\x00")
    out("%-9s 0x%08X 0x%06X 0x%08X 0x%06X" % (
        nm, IB + s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))

# ---------- 1. independent import slot identity ----------
out("")
out("--- import directory slot 0x7E1294 identity (raw-byte arithmetic, independent of pefile names) ---")
target_iat = 0x7E1294
imp_rva = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].VirtualAddress
imp_size = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].Size
out("ImportDirectory RVA=0x%X size=0x%X" % (imp_rva, imp_size))
slot_evidence = None
for di in pe.DIRECTORY_ENTRY_IMPORT:
    dll = di.dll.decode("latin1", "replace")
    dst = di.struct
    out("descriptor DLL=%s OriginalFirstThunk(RVA)=0x%X TimeDateStamp=0x%X ForwarderChain=0x%X Name(RVA)=0x%X FirstThunk(RVA)=0x%X" % (
        dll, dst.OriginalFirstThunk, dst.TimeDateStamp, dst.ForwarderChain,
        dst.Name, dst.FirstThunk))
    oft = dst.OriginalFirstThunk
    ft = dst.FirstThunk
    # walk the INT until the IAT slot match is found
    for idx in range(0, 512):
        thunk_va = IB + oft + 4 * idx
        thunk_raw = read_va(pe, thunk_va, 4)
        if not thunk_raw or len(thunk_raw) < 4:
            break
        addr_of_data = struct.unpack("<I", thunk_raw)[0]
        if addr_of_data == 0:
            break
        iat_va = IB + ft + 4 * idx
        if iat_va != target_iat:
            continue
        name_struct_va = IB + addr_of_data
        hint_raw = read_va(pe, name_struct_va, 2)
        hint = struct.unpack("<H", hint_raw)[0] if hint_raw and len(hint_raw) == 2 else None
        name_bytes_va = name_struct_va + 2
        nb = read_va(pe, name_bytes_va, 128)
        name_bytes = nb.split(b"\x00", 1)[0] if nb else b""
        imp = di.imports[idx] if idx < len(di.imports) else None
        slot_evidence = dict(dll=dll, idx=idx, name=name_bytes.decode("latin1", "replace"),
                             hint=hint, oft=oft, ft=ft, name_bytes=name_bytes,
                             iat=iat_va, name_va=name_bytes_va, addr_of_data=addr_of_data,
                             ordinal=bool(addr_of_data & 0x80000000))
        out("  idx=%d IAT_VA=0x%X (FT 0x%X + 4*%d) name=%s hint=0x%X nameStructVA=0x%X nameBytes=%s ordinal_bit=%s" % (
            idx, iat_va, ft, idx, name_bytes.decode("latin1", "replace"),
            hint or 0, name_struct_va, hx(name_bytes), bool(addr_of_data & 0x80000000)))
        out("  INT thunk VA=0x%X raw=%s -> AddressOfData=0x%X; pefile_import_name=%s" % (
            thunk_va, hx(thunk_raw), addr_of_data,
            imp.name if imp else "n/a"))
        break
    if slot_evidence is not None:
        break
if slot_evidence is None:
    out("ERROR: target slot not found in import table")
    sys.exit(2)

# ---------- 2. whole-image anchors + controls ----------
out("")
out("--- whole-image byte anchor scans (raw file offsets -> VA) ---")
anchors = {
    "TARGET_CALL_ff1594127e00": bytes.fromhex("ff1594127e00"),
    "MISMATCH_plus1_ff1595127e00": bytes.fromhex("ff1595127e00"),
    "MISMATCH_plus2_ff1596127e00": bytes.fromhex("ff1596127e00"),
    "LASTBYTE_01_ff1594127e01": bytes.fromhex("ff1594127e01"),
    "DEADBEEF_deadbeef": bytes.fromhex("deadbeef"),
    "POSITIVE_HeapFree_ff157c127e00": bytes.fromhex("ff157c127e00"),
}
anchor_hits = {}
for label, pat in anchors.items():
    hits = scan_all(data, pat)
    anchor_hits[label] = hits
    vas = [off2va(pe, o) for o in hits]
    show = hits if len(hits) <= 40 else hits[:40]
    vshow = vas if len(vas) <= 40 else vas[:40]
    out("%s pat=%s count=%d VAs=%s offs=%s%s" % (
        label, hx(pat), len(hits),
        "[" + ", ".join(("0x%X" % v if v else "?") for v in vshow) + "]",
        "[" + ", ".join("0x%X" % o for o in show) + "]",
        " ...(truncated)" if len(hits) > 40 else ""))

target_hits_off = anchor_hits["TARGET_CALL_ff1594127e00"]
target_hits_va = [off2va(pe, o) for o in target_hits_off]
if any(v is None for v in target_hits_va):
    out("ERROR: some target hits outside sections")
    sys.exit(3)

# ---------- 3. per-hit detail disassembly ----------
out("")
out("--- per-hit detail disassembly (capstone detail=True, call +/-0x80 bytes) ---")
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def arg_sources(insns, call_addr):
    pushes = []
    for ins in insns:
        if ins.address >= call_addr:
            break
        if ins.id == X86_INS_PUSH and ins.operands:
            pushes.append((ins.address, insn_text(ins), op_src(ins, ins.operands[0])))
    last3 = pushes[-3:] if len(pushes) >= 3 else pushes
    # stdcall pushes are reversed: last push = arg1
    arg3 = last3[-3][2] if len(last3) >= 3 else "NOT_FOUND"
    arg2 = last3[-2][2] if len(last3) >= 2 else "NOT_FOUND"
    arg1 = last3[-1][2] if len(last3) >= 1 else "NOT_FOUND"
    return {"count": len(pushes), "last3": last3,
            "arg1": arg1, "arg2": arg2, "arg3": arg3}

def eax_destination(insns, call_addr):
    """First instruction after call that *uses* the VirtualAlloc return value.

    Returns (insn, kind, dst_operand). kind is:
      'store'  - EAX/AX/AL copied into a destination (the value is kept)
      'test'   - EAX/AX/AL tested/compared for success (value not stored)
      'killed' - EAX overwritten before any use (return value discarded)
      'none'   - window exhausted
    """
    for ins in insns:
        if ins.address <= call_addr:
            continue
        # does this instruction READ eax?
        reads_eax = any(op.type == CS_OP_REG and ins.reg_name(op.reg) in ("eax", "ax", "al")
                        for op in ins.operands)
        if reads_eax:
            if ins.id == X86_INS_MOV and len(ins.operands) == 2:
                src, dst = ins.operands[1], ins.operands[0]
                if src.type == CS_OP_REG and ins.reg_name(src.reg) in ("eax", "ax", "al"):
                    return ins, "store", dst
            if ins.mnemonic in ("test", "cmp", "or", "and", "add", "sub", "xor") \
                    or ins.id in ():  # no-op extra; all listed are flag-setting uses
                return ins, "test", None
            return ins, "test", None
        # does this instruction WRITE eax without reading it? -> return discarded
        writes_eax = any(op.type == CS_OP_REG and ins.reg_name(op.reg) in ("eax", "ax", "al")
                         for op in ins.operands[:1])
        if writes_eax:
            return ins, "killed", None
    return None, "none", None

def find_prologue(off):
    """Search up to 0x300 bytes before off for 55 8b ec / 55 89 e5 / 8b ff 55 8b ec."""
    pats = [bytes.fromhex("558bec"), bytes.fromhex("5589e5"), bytes.fromhex("8bff558bec")]
    lo = max(0, off - 0x300)
    chunk = data[lo:off]
    best = None
    for p in pats:
        for i in scan_all(chunk, p):
            cand = lo + i
            if best is None or cand > best:
                best = cand
    return off2va(pe, best) if best is not None else None

per_hit = []
api_near_window = Counter()
api_names = {}
api_slot_vas = set()
for di in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in di.imports:
        nm = imp.name
        if isinstance(nm, bytes):
            nm = nm.decode("latin1", "replace")
        nm = nm or "?"
        api_names[imp.address] = nm
        n = nm.lower()
        if any(k in n for k in ("virtualalloc", "virtualprotect", "virtualfree", "heap", "isbad")):
            api_slot_vas.add(imp.address)

for va in target_hits_va:
    off = va2off(pe, va)
    lo_off = max(0, off - 0x80)
    hi_off = min(len(data), off + 5 + 0x80)
    window = data[lo_off:hi_off]
    win_va = off2va(pe, lo_off)
    insns = list(md.disasm(window, win_va))
    call_ins = next((i for i in insns if i.address == va), None)
    out("")
    out("--- hit VA=0x%X off=0x%X window[0x%X,0x%X) ---" % (va, off, win_va, win_va + len(window)))
    if call_ins is None:
        out("ERROR: call not decoded at expected VA")
        continue
    out("CALL: %s operands=%s" % (insn_text(call_ins),
        ",".join(op_src(call_ins, o) for o in call_ins.operands)))

    arginfo = arg_sources(insns, va)
    out("pushes_before_call=%d" % arginfo["count"])
    for a, t, s in arginfo["last3"]:
        out("  PUSH @0x%X: %s -> %s" % (a, t, s))
    out("arg1(lpAddress)=%s arg2(dwSize)=%s arg3(flAllocationType)=%s" % (
        arginfo["arg1"], arginfo["arg2"], arginfo["arg3"]))

    ea_ins, ea_kind, ea_dst = eax_destination(insns, va)
    if ea_ins is not None and ea_kind == "store":
        out("EAX_first_use_after_call: STORE %s -> dst=%s" % (insn_text(ea_ins), op_src(ea_ins, ea_dst)))
    elif ea_ins is not None and ea_kind == "test":
        out("EAX_first_use_after_call: TEST/COMPARE %s (return value checked, not stored here)" % insn_text(ea_ins))
    elif ea_ins is not None and ea_kind == "killed":
        out("EAX_first_use_after_call: KILLED (return discarded) %s" % insn_text(ea_ins))
    else:
        out("EAX_first_use_after_call: NOT_FOUND in +/-0x80 window")
    out("first_4_insns_after_call: %s" % " | ".join(
        insn_text(i) for i in insns if i.address > va)[:400])

    pro = find_prologue(off)
    out("nearest_prologue_within_0x300: %s" % ("0x%X" % pro if pro else "NOT_FOUND (no window expansion)"))

    ret = next((i.address for i in insns if i.address > va and i.id == X86_INS_RET), None)
    out("nearest_RET_after_call: %s" % ("0x%X" % ret if ret else "NOT_FOUND in window"))

    # API calls in this +/-0x80 window
    w_apis = []
    for i in insns:
        if i.id != X86_INS_CALL:
            continue
        if i.address == va:
            continue
        if i.op_str.startswith("dword ptr [0x"):
            try:
                slot = int(i.op_str[len("dword ptr ["):-1], 16)
            except ValueError:
                continue
            if slot in api_names and any(k in (api_names[slot] or "").lower() for k in
                                         ("virtual", "heap", "isbad")):
                w_apis.append("0x%X:%s" % (slot, api_names[slot]))
                api_near_window[slot] += 1
    out("other_heap_or_virtual_API_calls_in_window: %s" % (", ".join(w_apis) if w_apis else "NONE"))

    out("window_disassembly:")
    for i in insns:
        out("  " + insn_text(i) + (" <<< CALL" if i.address == va else ""))

    per_hit.append(dict(va=va, arg=arginfo, eax_ins=ea_ins, eax_kind=ea_kind,
                        eax_dst=ea_dst, prologue=pro, ret=ret))

# ---------- 4. disasm_lite chunked E8 rel32 xref scan ----------
out("")
out("--- disasm_lite chunk E8 rel32 xref scan over .text ---")
text = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"), None)
if text is None:
    out("ERROR: .text not found")
    sys.exit(4)
text_va = IB + text.VirtualAddress
text_raw = text.PointerToRawData
text_size = text.SizeOfRawData
out(".text VA=0x%X raw=0x%X size=0x%X" % (text_va, text_raw, text_size))

candidates = {}
for h, va in zip(per_hit, target_hits_va):
    candidates[va] = "TARGET_CALL"
    if h["prologue"]:
        candidates[h["prologue"]] = "PROLOGUE_of_0x%X" % va

mdlite = Cs(CS_ARCH_X86, CS_MODE_32)  # detail=False => disasm_lite
CHUNK = 0x10000
xrefs = Counter()
xref_from = {k: [] for k in candidates}
total_insns = 0
api_call_counts = Counter()
for pos in range(0, text_size, CHUNK):
    n = min(CHUNK, text_size - pos)
    blob = data[text_raw + pos:text_raw + pos + n]
    base_va = text_va + pos
    try:
        for ins in mdlite.disasm(blob, base_va):
            total_insns += 1
            if ins.id != X86_INS_CALL:
                continue
            op = ins.op_str
            if op.startswith("0x"):
                try:
                    tgt = int(op, 16)
                except ValueError:
                    continue
                if tgt in candidates:
                    xrefs[tgt] += 1
                    xref_from[tgt].append(ins.address)
            elif op.startswith("dword ptr [0x"):
                try:
                    slot = int(op[len("dword ptr ["):-1], 16)
                except ValueError:
                    continue
                if slot in api_names:
                    api_call_counts[slot] += 1
    except Exception as e:
        out("WARN chunk@0x%X: %s" % (base_va, e))
    del blob

out("total_insns=%d chunks=%d chunk_size=0x%X" % (
    total_insns, (text_size + CHUNK - 1) // CHUNK, CHUNK))
out("xrefs_to_candidates:")
for va in sorted(candidates):
    out("  0x%X (%s): count=%d from=%s" % (
        va, candidates[va], xrefs[va],
        "[" + ", ".join("0x%X" % a for a in xref_from[va][:30]) + "]"
        + (" ..." if len(xref_from[va]) > 30 else "")))
out("all_heap_virtual_API_indirect_calls_in_.text:")
for slot in sorted(api_call_counts):
    out("  0x%X %s: %d" % (slot, api_names[slot], api_call_counts[slot]))
out("other_heap_virtual_API_calls_near_target_windows: %s" % dict(
    ("0x%X" % k, v) for k, v in api_near_window.items()) if api_near_window else "NONE")

# ---------- 5. hypothesis ----------
out("")
out("--- hypothesis evaluation ---")
prologues = [h["prologue"] for h in per_hit]
distinct_pro = sorted(set(p for p in prologues if p))
dst_keys = []
kinds = []
for h in per_hit:
    kinds.append(h["eax_kind"])
    d = h["eax_dst"]
    if h["eax_kind"] == "store" and d is not None:
        if d.type == CS_OP_MEM:
            dst_keys.append("mem[base=%s,index=%s,disp=0x%X]" % (
                h["eax_ins"].reg_name(d.mem.base) if d.mem.base else "-",
                h["eax_ins"].reg_name(d.mem.index) if d.mem.index else "-",
                d.mem.disp & 0xFFFFFFFF))
        elif d.type == CS_OP_REG:
            dst_keys.append("reg:%s" % h["eax_ins"].reg_name(d.reg))
        else:
            dst_keys.append("IMM/OTHER")
    else:
        dst_keys.append(h["eax_kind"].upper())

out("distinct_prologues=%d %s" % (len(distinct_pro), ["0x%X" % p for p in distinct_pro]))
out("per_hit_prologues=%s" % ["0x%X" % p if p else None for p in prologues])
out("EAX_use_kinds=%s" % kinds)
out("EAX_writeback_domains=%s" % dst_keys)
out("distinct_writeback_domains=%d" % len(set(dst_keys)))

# Can we establish that both calls are in the same function?
# Only if every hit has a prologue and they are all the same VA.
all_pro = all(p is not None for p in prologues)
same_func = all_pro and len(distinct_pro) == 1
reason_bits = []
if same_func:
    reason_bits.append("both calls resolve to prologue 0x%X (one function)" % distinct_pro[0])
elif all_pro and len(distinct_pro) > 1:
    reason_bits.append("call sites resolve to %d distinct prologues %s" % (
        len(distinct_pro), ["0x%X" % p for p in distinct_pro]))
else:
    reason_bits.append("prologue not resolved for all hits within 0x300 window (%s), function identity via prologue not fully established by window rule" % (
        ["0x%X" % p if p else "NOT_FOUND" for p in prologues]))
    hit1_ret = per_hit[0]["ret"] if per_hit else None
    p2 = prologues[1] if len(prologues) > 1 else None
    if hit1_ret is not None and p2 is not None and p2 == hit1_ret + 1:
        reason_bits.append("but hit1 RET at 0x%X immediately followed by prologue 0x%X for hit2 proves two separate adjacent functions" % (
            hit1_ret, p2))

if not target_hits_va:
    verdict = "H3"
    reason_bits.append("no target anchor found")
elif all(k in ("none",) for k in kinds):
    verdict = "H3"
    reason_bits.append("no EAX use resolvable in window: static bytes insufficient")
elif len(set(dst_keys)) > 1:
    verdict = "H2"
    reason_bits.append("EAX destinations are disjoint: %s" % dst_keys)
elif len(set(dst_keys)) == 1 and dst_keys[0] not in ("TEST", "KILLED", "NONE"):
    verdict = "H1"
    reason_bits.append("all calls share one writeback domain %s" % dst_keys[0])
else:
    # Same TEST/KILLED handling at both calls; not one shared commit path.
    verdict = "H2"
    reason_bits.append("neither call stores the returned pointer to a shared state domain (both only test/discard EAX)")
    hit1_ret = per_hit[0]["ret"] if per_hit else None
    p2 = prologues[1] if len(prologues) > 1 else None
    if hit1_ret is not None and p2 is not None and p2 == hit1_ret + 1:
        reason_bits.append("hit1 function ends with RET at 0x%X immediately followed by prologue 0x%X: two adjacent functions" % (hit1_ret, p2))
reason = "; ".join(reason_bits)
out("VERDICT: %s" % verdict)
out("REASON: %s" % reason)
out("STATIC_UNDECIDABLE: runtime parameter values (lpAddress/dwSize/flAllocationType/flProtect) cannot be determined from bytes alone")
out("")

with open(EVID, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")

s = []
s.append("# S473-R473-A cardA summary (recomputable)\n")
s.append("- EXE: `%s`" % EXE)
s.append("- length: %d" % len(data))
s.append("- sha256: `%s`" % sha)
s.append("- slot: idx=%d name=%s hint=0x%X OFT=0x%X FT=0x%X IAT=0x%X" % (
    slot_evidence["idx"], slot_evidence["name"], slot_evidence["hint"],
    slot_evidence["oft"], slot_evidence["ft"], slot_evidence["iat"]))
s.append("- slot Name bytes: `%s`" % hx(slot_evidence["name_bytes"]))
s.append("- anchor TARGET count=%d VAs=%s" % (
    len(target_hits_va), ", ".join("0x%X" % v for v in target_hits_va)))
for k, v in anchor_hits.items():
    s.append("- control %s count=%d" % (k, len(v)))
s.append("- per-hit prologues: %s" % ", ".join(
    ("0x%X" % p if p else "NOT_FOUND") for p in prologues))
s.append("- EAX use kinds: %s" % ", ".join(kinds))
s.append("- EAX writeback domains: %s" % ", ".join(dst_keys))
s.append("- xrefs to candidates: %s" % ", ".join(
    "0x%X=%d" % (v, xrefs[v]) for v in sorted(candidates)))
s.append("- verdict: **%s** — %s" % (verdict, reason))
s.append("- static undecidable: runtime parameter values")
s.append("- evidence: `%s`" % EVID)
s.append("- script: `%s`" % __file__)
with open(SUMMARY, "w", encoding="utf-8") as f:
    f.write("\n".join(s) + "\n")

out("WROTE evidence=%s lines=%d summary=%s" % (EVID, len(lines), SUMMARY))
