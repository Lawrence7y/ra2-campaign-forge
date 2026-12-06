#!/usr/bin/env python3
# S476-R476-A : one-shot read-only static forensic for KERNEL32!GetLastError IAT slot 0x7E1200
import os, sys, hashlib, struct, time
from collections import Counter
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_READ, CS_AC_WRITE
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM, X86_INS_CALL, X86_INS_RET, X86_REG_EAX

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r476"
EV  = os.path.join(OUT, "cardA_evidence.txt")
SM  = os.path.join(OUT, "cardA_summary.md")

L = []
def emit(s=""):
    s = str(s)
    L.append(s)
    print(s)

def u32(data, off):
    return struct.unpack_from("<I", data, off)[0]

def u16(data, off):
    return struct.unpack_from("<H", data, off)[0]

def cstr(data, off):
    e = data.find(b"\x00", off)
    return data[off:e]

def find_all(data, needle):
    out, start = [], 0
    while True:
        i = data.find(needle, start)
        if i < 0:
            break
        out.append(i)
        start = i + 1
    return out

def render_op(insn, op):
    if op.type == X86_OP_REG:
        return insn.reg_name(op.reg)
    if op.type == X86_OP_IMM:
        return hex(op.imm & 0xFFFFFFFF)
    if op.type == X86_OP_MEM:
        m = op.mem
        parts = []
        if m.segment:
            parts.append(insn.reg_name(m.segment) + ":")
        if m.base:
            parts.append(insn.reg_name(m.base))
        if m.index:
            parts.append("+" + insn.reg_name(m.index) + "*" + str(m.scale))
        if m.disp:
            parts.append(("+" if m.disp > 0 else "-") + hex(abs(m.disp)))
        return "[" + "".join(parts) + "]"
    return "?"

# ---------------- 0. identity ----------------
t0 = time.time()
data = open(EXE, "rb").read()
emit("=== S476-R476-A ONE-SHOT FORENSIC ===")
emit("timestamp_utc: " + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
emit("EXE: " + EXE)
emit("length: %d (card expects 4825360 -> %s)" % (len(data), len(data) == 4825360))
sha = hashlib.sha256(data).hexdigest()
emit("sha256: " + sha)
emit("sha256_match: %s" % (sha == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"))

# ---------------- 1. PE header + section table (manual) ----------------
lf = u32(data, 0x3C)
emit("e_lfanew: 0x%X ; sig=%r" % (lf, data[lf:lf+4]))
coff = lf + 4
machine, nsec, tstamp, psym, nsym, sizeopt, chars = struct.unpack_from("<HHIIIHH", data, coff)
opt = coff + 20
magic = u16(data, opt)
imagebase = u32(data, opt + 28)
nrva = u32(data, opt + 92)
dd = opt + 96
import_rva, import_size = struct.unpack_from("<II", data, dd + 8)
emit("machine=0x%X sections=%d SizeOfOptionalHeader=0x%X magic=0x%X" % (machine, nsec, sizeopt, magic))
emit("ImageBase=0x%X (card 0x400000 -> %s) Nrva=%d" % (imagebase, imagebase == 0x400000, nrva))
emit("ImportDir RVA=0x%X size=0x%X" % (import_rva, import_size))

secs = []
for i in range(nsec):
    so = opt + sizeopt + 40 * i
    name = data[so:so+8].rstrip(b"\x00").decode("latin1")
    vsize, va, rawsize, raw = struct.unpack_from("<IIII", data, so + 8)
    secs.append({"name": name, "vsize": vsize, "va": va, "rawsize": rawsize, "raw": raw})
    emit("SECT[%d] %-8s VA=0x%8X VSize=0x%X RawPtr=0x%8X RawSize=0x%X" % (i, name, va, vsize, raw, rawsize))

hdrsize = u32(data, opt + 60)
def rva2va(rva):
    return imagebase + rva

def rva2off(rva):
    if rva < hdrsize:
        return rva
    for s in secs:
        span = max(s["vsize"], s["rawsize"])
        if s["va"] <= rva < s["va"] + span:
            return s["raw"] + (rva - s["va"])
    return None

def off2va(off):
    for s in secs:
        if s["raw"] <= off < s["raw"] + s["rawsize"]:
            return imagebase + s["va"] + (off - s["raw"])
    return None

text = next(s for s in secs if s["name"] == ".text")
rdata = next(s for s in secs if s["name"] == ".rdata")
emit("TEXT VA=0x%X raw=0x%X rawsize=0x%X ; RDATA VA=0x%X raw=0x%X rawsize=0x%X" %
     (rva2va(text["va"]), text["raw"], text["rawsize"], rva2va(rdata["va"]), rdata["raw"], rdata["rawsize"]))
emit("text_baseline_match: %s ; rdata_baseline_match: %s" %
     (rva2va(text["va"]) == 0x401000 and text["raw"] == 0x1000 and text["rawsize"] == 0x3E0000,
      rva2va(rdata["va"]) == 0x7E1000 and rdata["raw"] == 0x3E1000 and rdata["rawsize"] == 0x31000))

# ---------------- 2. manual import descriptor parse ----------------
emit("\n=== MANUAL IMPORT PARSE ===")
descs = []
for i in range(4096):
    o = rva2off(import_rva + i * 20)
    if o is None:
        break
    ilt, tds, fwd, name_rva, ft = struct.unpack_from("<IIIII", data, o)
    if (ilt, tds, fwd, name_rva, ft) == (0, 0, 0, 0, 0):
        break
    no = rva2off(name_rva)
    dll = cstr(data, no) if no is not None else b"<unmapped>"
    descs.append({"i": i, "ilt": ilt, "tds": tds, "fwd": fwd, "name": dll, "ft": ft, "off": o})
    emit("IMPORT_DESCRIPTOR[%d] off=0x%X OriginalFirstThunk=0x%X TimeDateStamp=0x%X ForwarderChain=0x%X NameRVA=0x%X Name=%s FirstThunk=0x%X" %
         (i, o, ilt, tds, fwd, name_rva, dll.decode("latin1"), ft))

k32 = next((d for d in descs if d["name"].upper() == b"KERNEL32.DLL"), None)
if k32 is None:
    emit("FATAL: KERNEL32.dll descriptor not found")
    sys.exit(2)
emit("KERNEL32 descriptor ownership index=%d of %d descriptors; OriginalFirstThunk=0x%X FirstThunk=0x%X" %
     (k32["i"], len(descs), k32["ilt"], k32["ft"]))

thunks = []
for j in range(4096):
    ilt_off = rva2off(k32["ilt"] + j * 4)
    if ilt_off is None:
        emit("ILT[%d] unmapped, stop" % j); break
    val = u32(data, ilt_off)
    if val == 0:
        break
    if val & 0x80000000:
        thunks.append({"i": j, "ordinal": val & 0xFFFF, "val": val})
        continue
    hno = rva2off(val)
    if hno is None:
        emit("ILT[%d] hintname RVA 0x%X unmapped" % (j, val)); break
    hint = u16(data, hno)
    nm = cstr(data, hno + 2)
    rawname = data[hno:hno + 2 + len(nm) + 1]
    thunks.append({"i": j, "hint": hint, "name": nm, "raw": rawname, "hn_rva": val})

gla = [t for t in thunks if t.get("name") == b"GetLastError"]
if len(gla) != 1:
    emit("FATAL: GetLastError occurrences=%d" % len(gla)); sys.exit(2)
g = gla[0]
idx = g["i"]
ft_off = rva2off(k32["ft"] + idx * 4)
iat_raw = u32(data, ft_off)
slot_rva = k32["ft"] + idx * 4
slot_va = imagebase + slot_rva
emit("GetLastError: idx=%d hint=0x%X OriginalFirstThunk=0x%X FirstThunk=0x%X hintnameRVA=0x%X" %
     (idx, g["hint"], k32["ilt"], k32["ft"], g["hn_rva"]))
emit("name_table_raw_bytes(%d): %s ; ascii=%r" % (len(g["raw"]), g["raw"].hex(), g["raw"]))
emit("IAT entry file_off=0x%X raw_dword=0x%X (must equal hintnameRVA=0x%X -> %s)" %
     (ft_off, iat_raw, g["hn_rva"], iat_raw == g["hn_rva"]))
emit("REAL SLOT: ImageBase(0x%X) + FirstThunk(0x%X) + 4*idx(%d*4=0x%X) = RVA 0x%X -> VA 0x%X" %
     (imagebase, k32["ft"], idx, 4 * idx, slot_rva, slot_va))
wrong_base = 0xBE10D0
emit("REJECT wrong basis 0xBE10D0 (= 0x7E10D0 + ImageBase double-add) + 4*idx = 0x%X (must != 0x7E1200)" % (wrong_base + 4 * idx))
emit("slot_va_match_card: %s" % (slot_va == 0x7E1200))
emit("total KERNEL32 thunks parsed=%d" % len(thunks))

# pefile cross-check
emit("\n=== PEFILE CROSS-CHECK ===")
pe = pefile.PE(EXE)
pe_cnt = 0
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    if entry.dll.upper() != b"KERNEL32.DLL":
        continue
    emit("pefile descriptor: Name=%s OFT=0x%X FT=0x%X imports=%d" %
         (entry.dll, entry.struct.OriginalFirstThunk, entry.struct.FirstThunk, len(entry.imports)))
    for imp in entry.imports:
        if imp.name and imp.name.upper() == b"GETLASTERROR":
            pe_cnt += 1
            emit("pefile GetLastError: hint=0x%X ordinal=%r address=0x%X struct.OFT/FT=0x%X/0x%X" %
                 (imp.hint, imp.ordinal, imp.address,
                  entry.struct.OriginalFirstThunk, entry.struct.FirstThunk))
            emit("pefile address_vs_manual_slot: 0x%X vs 0x%X -> %s" %
                 (imp.address, slot_va, imp.address == slot_va))
emit("pefile GetLastError count=%d" % pe_cnt)

# ---------------- 3. raw anchor scan + controls ----------------
emit("\n=== RAW ANCHOR SCAN (whole image) ===")
patterns = {
    "REAL_call_[0x7E1200]": "ff1500127e00",
    "CTRL_wrong_addr_+1":   "ff1501127e00",
    "CTRL_wrong_addr_+2":   "ff1502127e00",
    "CTRL_last_byte_01":    "ff1500127e01",
    "CTRL_deadbeef":        "deadbeef",
    "POS_HeapFree_[0x7E127C]": "ff157c127e00",
}
found = {}
for k, hx in patterns.items():
    offs = find_all(data, bytes.fromhex(hx))
    found[k] = offs
    vas = [off2va(o) for o in offs]
    emit("%-24s hex=%-14s count=%d VAs=%s" %
         (k, hx, len(offs), ", ".join("0x%X" % v if v is not None else "no-section(off=0x%X)" % o
                                      for o, v in zip(offs, vas)) if len(offs) <= 64 else "<too many>"))
real_offs = found["REAL_call_[0x7E1200]"]
emit("anchor_precision: real=%d wrong+1=%d wrong+2=%d last01=%d deadbeef=%d heapfree_pos=%d" %
     (len(real_offs), len(found["CTRL_wrong_addr_+1"]), len(found["CTRL_wrong_addr_+2"]),
      len(found["CTRL_last_byte_01"]), len(found["CTRL_deadbeef"]),
      len(found["POS_HeapFree_[0x7E127C]"])))

# ---------------- 4. per-hit detail disassembly ----------------
emit("\n=== PER-HIT DETAIL DISASM (detail=True) ===")
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
pro_pats = [bytes.fromhex("558bec"), bytes.fromhex("5589e5")]
hit_info = []
for n, off in enumerate(real_offs):
    va = off2va(off)
    emit("\n--- HIT %d file_off=0x%X VA=%s bytes=%s ---" % (n, off, "0x%X" % va if va else "?", data[off:off+6].hex()))
    if va is None:
        continue
    # align backward window so the call lands on a real instruction boundary
    wstart = max(0, off - 0x80)
    stream = None
    for sh in range(16):
        st = wstart + sh
        if st > off:
            break
        sva = off2va(st)
        if sva is None:
            continue
        cand = list(md.disasm(data[st:min(len(data), off + 0x200)], sva))
        if any(i.address == va for i in cand):
            stream = cand
            emit("backward_window_start=0x%X (shift=%d) aligned=True" % (sva, sh))
            break
    if stream is None:
        st = off
        stream = list(md.disasm(data[st:min(len(data), off + 0x200)], va))
        emit("backward_window_start=0x%X aligned=False (no boundary found in 0..15)" % va)
    emit("listing call-0x80..call+0x80:")
    for i in stream:
        if va - 0x80 <= i.address <= va + 0x80:
            emit("  0x%08X: %-24s %s %s%s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str,
                 "   <<< CALL SITE" if i.address == va else ""))

    # nearest prologue backward, <=0x300
    lo = max(0, off - 0x300)
    seg = data[lo:off]
    best = None
    for p in pro_pats:
        pos = seg.rfind(p)
        if pos >= 0 and (best is None or pos > best[0]):
            best = (pos, p)
    back_pro = ("0x%X" % off2va(lo + best[0]), best[1].hex()) if best else (None, None)
    emit("nearest_prologue_backward(<=0x300): %s %s" %
         (back_pro[0] or "NOT FOUND", "pattern=" + back_pro[1] if back_pro[1] else ""))

    # forward instructions from call+6, <=0x300
    fstart = off + 6
    fva = off2va(fstart)
    fwd = list(md.disasm(data[fstart:min(len(data), off + 6 + 0x300)], fva)) if fva else []
    fwd_pro = None
    fseg = data[fstart:min(len(data), fstart + 0x300)]
    for p in pro_pats:
        pos = fseg.find(p)
        if pos >= 0 and (fwd_pro is None or pos < fwd_pro[0]):
            fwd_pro = (pos, p)
    emit("nearest_prologue_forward(<=0x300): %s" %
         ("0x%X pattern=%s" % (off2va(fstart + fwd_pro[0]), fwd_pro[1].hex()) if fwd_pro else "NOT FOUND"))
    ret = next((i for i in fwd if i.id == X86_INS_RET), None)
    # push eax at call-6 = argument setup, not result write-back (counted separately)
    arg_push = [i.address for i in stream if i.address < va and i.mnemonic == "push" and i.op_str.strip() == "eax"]
    emit("arg_push_eax_before_call: %s" % (", ".join("0x%X" % a for a in arg_push) if arg_push else "NONE"))
    emit("first_ret_after_call: %s" % ("0x%08X %s %s" % (ret.address, ret.bytes.hex(), ret.mnemonic) if ret else "NOT FOUND within 0x300"))

    # first EAX write-back after the call
    wb = None
    for i in fwd:
        if i.address <= va:   # skip instructions at/before the call (including arg push eax)
            continue
        # explicit EAX read only (Capstone duplicate/implicit access can flag e.g. ch as eax)
        reads_eax = any(op.type == X86_OP_REG and op.reg == X86_REG_EAX for op in i.operands)
        if not reads_eax:
            continue
        if i.mnemonic == "push" and i.op_str.strip() == "eax":
            wb = "stack via push eax @0x%X" % i.address
            wb_class = "stack(push eax)"
            emit("EAX_read_instruction: 0x%X %s %s" % (i.address, i.mnemonic, i.op_str))
            break
        dests = [op for op in i.operands if (op.access & CS_AC_WRITE) and not (op.type == X86_OP_REG and op.reg == X86_REG_EAX)]
        if dests:
            d = dests[0]
            if d.type == X86_OP_MEM:
                wb_class = "memory"
            elif i.mnemonic == "mov" and d.type == X86_OP_REG:
                wb_class = "register(%s)" % render_op(i, d)
            else:
                wb_class = "other(%s)" % i.mnemonic
            wb = "%s @0x%X : %s %s (dest=%s)" % (i.mnemonic, i.address, i.mnemonic, i.op_str, render_op(i, d))
            emit("EAX_read_instruction: 0x%X %s %s" % (i.address, i.mnemonic, i.op_str))
            break
    emit("first_EAX_writeback_after_call: %s" % (wb if wb else "NOT FOUND within 0x300"))
    hit_info.append({"off": off, "va": va, "entry": back_pro[0], "entry_pat": back_pro[1],
                     "ret": ("0x%X" % ret.address) if ret else None, "wb": wb,
                     "wb_class": wb_class if wb else None})

# ---------------- 5. disasm_lite chunked E8 xref scan ----------------
emit("\n=== E8 BYTE-SCAN OVER .text (chunked, <=64KB) ===")
mdl = Cs(CS_ARCH_X86, CS_MODE_32)
CHUNK = 0x10000
e8_total = 0
tgt = Counter()
chunks = 0
for pos in range(0, text["rawsize"], CHUNK):
    end = min(pos + CHUNK, text["rawsize"])
    buf = data[text["raw"] + pos: text["raw"] + end]
    chunks += 1
    # byte-level E8 scan: count each E8 opcode whose immediate rel32 decodes to a target
    i = 0
    while i < len(buf) - 4:
        if buf[i] == 0xE8:
            e8_total += 1
            rel = struct.unpack_from("<i", buf, i + 1)[0]
            dest = (rva2va(text["va"]) + pos + i + 5 + rel) & 0xFFFFFFFF
            tgt[dest] += 1
            i += 5
        else:
            i += 1
emit("chunks=%d chunk_size=0x%x rawsize=0x%x ; E8_rel32_total=%d ; distinct_targets=%d" %
     (chunks, CHUNK, text["rawsize"], e8_total, len(tgt)))
# sanity: disasm_lite on first 64KB, confirm E8 opcodes are recognized as 'call'
sample = list(mdl.disasm_lite(data[text["raw"]:text["raw"] + CHUNK], rva2va(text["va"])))
sample_e8 = sum(1 for a, sz, mn, ops in sample if data[text["raw"] + (a - rva2va(text["va"]))] == 0xE8)
sample_calls = sum(1 for a, sz, mn, ops in sample if mn == "call")
emit("disasm_lite sanity(first chunk): instructions=%d E8_opcodes=%d call_mnemonics=%d" %
     (len(sample), sample_e8, sample_calls))
del sample
entries = sorted({h["entry"] for h in hit_info if h["entry"]})
emit("candidate_function_entries=%s" % (", ".join(entries) if entries else "NONE"))
for e in entries:
    emit("xref E8 -> function_entry 0x%s : %d" % (e[2:], tgt.get(int(e, 16), 0)))
for h in hit_info:
    emit("xref E8 -> callsite 0x%X : %d" % (h["va"], tgt.get(h["va"], 0)))
emit("xref E8 -> IAT_slot_value_as_code 0x%X : %d" % (slot_va, tgt.get(slot_va, 0)))

# ---------------- 6. hypothesis evaluation ----------------
emit("\n=== HYPOTHESIS EVALUATION ===")
distinct_entries = set(e for e in entries)
wbs = [h["wb"] for h in hit_info]
wb_classes = sorted(set(h["wb_class"] for h in hit_info if h["wb_class"]))
distinct_wb = set(w for w in wbs if w)
distinct_wb_classes = set(wb_classes)
emit("real_hit_count=%d ; distinct_entries=%d ; distinct_writebacks_raw=%d ; distinct_writeback_classes=%d %s" %
     (len(hit_info), len(distinct_entries), len(distinct_wb), len(distinct_wb_classes), wb_classes))
for i, h in enumerate(hit_info):
    emit("hit[%d] VA=0x%X entry=%s ret=%s wb=%s wb_class=%s" %
         (i, h["va"], h["entry"] or "NOT FOUND", h["ret"] or "NOT FOUND", h["wb"] or "NOT FOUND", h["wb_class"] or "NONE"))
all_entries_known = all(h["entry"] for h in hit_info)
if all_entries_known and len(distinct_entries) == 1 and len(distinct_wb_classes) == 1 and len(hit_info) > 0:
    verdict = "H1"
    reason = "all real call sites in one prologue-delimited function AND identical first EAX write-back class/target"
elif len(distinct_entries) >= 2 and len(distinct_wb_classes) >= 2:
    verdict = "H2"
    reason = "multiple distinct function entries AND distinct first EAX write-back classes"
elif len(distinct_entries) == 0 or not wb_classes:
    verdict = "H3"
    reason = "static bytes insufficient (no prologue or no EAX consumption found within 0x300)"
else:
    verdict = "H3"
    reason = "static bytes insufficient (one dimension ambiguous: entries=%d classes=%d)" % (len(distinct_entries), len(wb_classes))
emit("VERDICT: %s" % verdict)
emit("REASON: %s" % reason)
emit("STATIC_UNDECIDABLE:")
emit("  - runtime numeric value returned by GetLastError (last-error TLS slot contents)")
emit("  - whether a write-back to [reg+disp] is the same global/object instance across calls at runtime")
emit("  - runtime IAT rebinding / delay-load / hook that may change the target of slot 0x7E1200")
emit("  - whether a not-found prologue belongs to an optimizer-generated or non-standard frame")

# ---------------- write outputs ----------------
emit("\nelapsed_seconds=%.2f" % (time.time() - t0))
with open(EV, "w") as f:
    f.write("\n".join(L) + "\n")

summary = []
summary.append("# S476-R476-A cardA summary (GetLastError IAT slot 0x7E1200)")
summary.append("")
summary.append("## Identity (independently recomputed)")
summary.append("- EXE: `%s`" % EXE)
summary.append("- length `%d` (match=%s); SHA-256 `%s` (match=%s)" %
               (len(data), len(data) == 4825360, sha, sha == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"))
summary.append("- ImageBase `0x%X`; .text VA `0x%X` raw `0x%X` size `0x%X`; .rdata VA `0x%X` raw `0x%X` size `0x%X`" %
               (imagebase, rva2va(text["va"]), text["raw"], text["rawsize"], rva2va(rdata["va"]), rdata["raw"], rdata["rawsize"]))
summary.append("")
summary.append("## Slot identity (manual + pefile)")
summary.append("- KERNEL32.dll descriptor index `%d` of `%d`; OFT `0x%X`, FT `0x%X`" %
               (k32["i"], len(descs), k32["ilt"], k32["ft"]))
summary.append("- GetLastError idx `%d`, hint `0x%X`, hintname RVA `0x%X`, raw name bytes `%s`" %
               (idx, g["hint"], g["hn_rva"], g["raw"].hex()))
summary.append("- REAL slot = ImageBase + FT + 4*idx = `0x%X` (card match=%s); IAT raw dword `0x%X`" %
               (slot_va, slot_va == 0x7E1200, iat_raw))
summary.append("- rejected wrong basis `0xBE10D0 + 4*idx = 0x%X`; pefile GetLastError count=%d address=%s" %
               (wrong_base + 4 * idx, pe_cnt, "0x%X" % slot_va if pe_cnt == 1 else "see evidence"))
summary.append("")
summary.append("## Anchor counts")
summary.append("- real `ff1500127e00`: **%d** hit(s) %s" %
               (len(real_offs), ", ".join("0x%X" % off2va(o) for o in real_offs)))
summary.append("- controls: wrong+1=%d wrong+2=%d lastbyte01=%d deadbeef=%d ; positive HeapFree=%d" %
               (len(found["CTRL_wrong_addr_+1"]), len(found["CTRL_wrong_addr_+2"]),
                len(found["CTRL_last_byte_01"]), len(found["CTRL_deadbeef"]),
                len(found["POS_HeapFree_[0x7E127C]"])))
summary.append("")
summary.append("## Per-hit call graph")
for i, h in enumerate(hit_info):
    summary.append("- hit%d VA `0x%X`: entry=%s, first-ret=%s, first-EAX-writeback=%s" %
                   (i + 1, h["va"], h["entry"] or "NOT FOUND", h["ret"] or "NOT FOUND", h["wb"] or "NOT FOUND"))
summary.append("- E8 rel32 total=%d over %d chunks (<=64KB); inbound xrefs to entries: %s" %
               (e8_total, chunks, ", ".join("0x%s:%d" % (e[2:], tgt.get(int(e, 16), 0)) for e in entries) or "NONE"))
summary.append("")
summary.append("## Verdict")
summary.append("- **%s** — %s" % (verdict, reason))
summary.append("- statically undecidable: runtime GetLastError numeric value; runtime object-identity of write-back domains; runtime IAT rebinding/hooks; optimizer-generated prologues.")
summary.append("")
summary.append("## Round accounting")
summary.append("- card-self-reported rounds: see dispatch record; re-tool authoritative rounds: not available to this executor.")
summary.append("- background processes started by this card: none (foreground `timeout` run only); orphan processes at close: none.")
with open(SM, "w") as f:
    f.write("\n".join(summary) + "\n")

print("\n[written] %s (%d lines)" % (EV, len(L)))
print("[written] %s" % SM)
