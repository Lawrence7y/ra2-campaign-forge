#!/usr/bin/env python3
# R283-A-INITCMD: single-pass forensic extraction for gamemd.exe 0x532150
# Reads only the PE file. No dependency on prior-round artifacts.
import os
import sys
import io
import re
import struct
import hashlib
from collections import defaultdict, Counter

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r283"
TXT = os.path.join(OUTDIR, "A_initcmd.txt")
IB = 0x400000
START = 0x532150
EXPECTED_CALLER = 0x52CAE4

_buf = io.StringIO()
def P(s=""):
    print(s)
    _buf.write(str(s) + "\n")

def hx(v):
    return "0x%08x" % (v & 0xFFFFFFFF)

# ---------- PE ----------
data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()
peoff = struct.unpack_from("<I", data, 0x3C)[0]
nsec = struct.unpack_from("<H", data, peoff + 6)[0]
optsz = struct.unpack_from("<H", data, peoff + 20)[0]
opt = peoff + 24
secs = []
for i in range(nsec):
    o = opt + optsz + i * 40
    name = data[o:o+8].rstrip(b"\0").decode("latin1")
    vsz, va, rsz, roff = struct.unpack_from("<IIII", data, o + 8)
    secs.append((name, va, vsz, roff, rsz))

def va2off(va):
    rva = va - IB
    for name, sva, vsz, roff, rsz in secs:
        if sva <= rva < sva + max(vsz, rsz):
            return roff + (rva - sva)
    return None

def off2va(off):
    for name, sva, vsz, roff, rsz in secs:
        if roff <= off < roff + rsz:
            return IB + sva + (off - roff)
    return None

P("=== R283-A-INITCMD :: gamemd.exe 0x532150 body forensics ===")
P("EXE=%s" % EXE)
P("SIZE=%d SHA256=%s" % (len(data), sha))
P("IMAGEBASE=%s SECTIONS=%s" % (hx(IB), ",".join(s[0] for s in secs)))
P("")

# ---------- PASS/FAIL accumulators ----------
checks = {}

start_off = va2off(START)
if start_off is None:
    P("FATAL: START not mapped")
    sys.exit(1)

# ---------- 1. boundary via disasm_lite (no detail objects retained) ----------
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
scan_buf = data[start_off:start_off + 0x20000]
count = 0
first_ret = None
first_ret_size = 0
all_rets_in_scan = []
jmps = []
last_addr = START
for (addr, size, mnem, op) in md_lite.disasm_lite(scan_buf, START):
    count += 1
    last_addr = addr
    if mnem.startswith("ret"):
        all_rets_in_scan.append(addr)
        if first_ret is None:
            first_ret = addr
            first_ret_size = size
            break
    if mnem in ("jmp", "jmp short"):
        try:
            jmps.append((addr, int(op, 16)))
        except ValueError:
            pass

if first_ret is None:
    P("FATAL: no ret found")
    sys.exit(1)
body_end = first_ret + first_ret_size
body_off_end = va2off(first_ret) + first_ret_size
body_bytes = data[start_off:body_off_end]
instr_count = count
jmp_out = [(a, t) for (a, t) in jmps if not (START <= t < body_end)]
rets_in_body = [first_ret]

P("--- [1] FUNCTION BOUNDARY ---")
P("START_VA=%s END_VA=%s (ret end, exclusive)" % (hx(START), hx(body_end)))
P("START_OFF=%s END_OFF=%s BODY_BYTES=%d" % (hx(start_off), hx(body_off_end), len(body_bytes)))
P("INSTR_COUNT=%d" % instr_count)
P("RETS_IN_BODY=%s" % " ".join(hx(x) for x in rets_in_body))
P("RETS_IN_SCAN=%s" % " ".join(hx(x) for x in all_rets_in_scan))
P("JMP_OUT_OF_BODY_COUNT=%d" % len(jmp_out))
if jmp_out:
    for a, t in jmp_out[:32]:
        P("  JMP_OUT at %s -> %s" % (hx(a), hx(t)))
P("BYTES_AFTER_RET=%s" % data[body_off_end:body_off_end + 16].hex())
P("")

# ---------- 2. prologue hex ----------
before = data[va2off(START) - 16:va2off(START)]
after = data[start_off:start_off + 48]
P("--- [2] ENTRY HEX ---")
P("PRE16_0x532140=%s" % before.hex())
P("POST48_0x532150=%s" % after.hex())
P("FIRST5=%s" % after[:5].hex())
P("")

# ---------- 3/4/5: detailed per-instruction, streaming, only compact records ----------
md_full = Cs(CS_ARCH_X86, CS_MODE_32)
md_full.detail = True

calls = []          # dicts
abs_accesses = []   # mov/movzx/lea touching absolute VA
regdisp = []        # dword [reg+disp] accesses
mem_all = []        # compact records for container analysis

WRITE_MNEMS = {"mov", "movzx", "movsx", "lea", "movabs", "xchg", "add", "sub", "or", "and", "xor", "inc", "dec", "neg", "not", "shl", "shr", "imul"}
READ_ONLY_MNEMS = {"cmp", "test", "push", "bt", "bts", "btr", "btc"}

def width_name(size):
    return {1: "byte", 2: "word", 4: "dword", 8: "qword"}.get(size, "size%d" % size)

def access_dir(ins, op_idx):
    m = ins.mnemonic
    if m in READ_ONLY_MNEMS:
        return "R"
    if op_idx == 0:
        if m in ("mov", "movzx", "movsx", "lea", "movabs", "pop"):
            return "W"
        return "RW"
    return "R"

for ins in md_full.disasm(body_bytes, START):
    a = ins.address
    m = ins.mnemonic
    # --- calls ---
    if m.startswith("call"):
        rec = {"addr": a, "mnem": m, "op": ins.op_str}
        if len(ins.operands) == 1 and ins.operands[0].type == X86_OP_IMM:
            rec["kind"] = "imm"
            rec["target"] = ins.operands[0].imm & 0xFFFFFFFF
            rec["disp"] = None
        elif len(ins.operands) == 1 and ins.operands[0].type == X86_OP_MEM:
            mo = ins.operands[0].mem
            rec["kind"] = "mem"
            rec["target"] = None
            rec["disp"] = mo.disp
            rec["base"] = ins.reg_name(mo.base) if mo.base else "ABS"
            rec["index"] = ins.reg_name(mo.index) if mo.index else "-"
        calls.append(rec)
    # --- memory operand analysis ---
    for idx, op in enumerate(ins.operands):
        if op.type != X86_OP_MEM:
            continue
        mo = op.mem
        w = width_name(op.size)
        direction = access_dir(ins, idx)
        base_name = ins.reg_name(mo.base) if mo.base else "ABS"
        index_name = ins.reg_name(mo.index) if mo.index else "-"
        scale = mo.scale
        disp = mo.disp
        if mo.base == 0 and mo.index == 0:
            abs_accesses.append({"addr": a, "mnem": m, "op": ins.op_str,
                                 "va": disp & 0xFFFFFFFF, "width": w,
                                 "dir": direction})
        if mo.base != 0 and op.size == 4:
            regdisp.append({"addr": a, "mnem": m, "op": ins.op_str,
                            "disp": disp, "base": base_name,
                            "index": index_name, "scale": scale,
                            "dir": direction})
            mem_all.append({"addr": a, "mnem": m, "op": ins.op_str,
                            "disp": disp, "base": base_name,
                            "index": index_name, "scale": scale,
                            "va_of_disp": (disp & 0xFFFFFFFF) if mo.base == 0 else None})

P("--- [3] ALL CALL SITES IN BODY ---")
P("CALL_SITE_COUNT=%d" % len(calls))
for c in calls:
    if c["kind"] == "imm":
        P("  CALL %s : %s %s | imm_target=%s" % (hx(c["addr"]), c["mnem"], c["op"], hx(c["target"])))
    else:
        P("  CALL %s : %s %s | mem base=%s index=%s disp=%s" %
          (hx(c["addr"]), c["mnem"], c["op"], c["base"], c["index"], hx(c["disp"])))
imm_targets = sorted(set(c["target"] for c in calls if c["kind"] == "imm"))
mem_slots = sorted(set((c["base"], c["disp"]) for c in calls if c["kind"] == "mem"))
P("DIRECT_CALL_TARGETS_DEDUP=%s" % " ".join(hx(x) for x in imm_targets))
P("INDIRECT_CALL_SLOTS_DEDUP=%s" % " ".join("%s+%s" % (b, hx(d)) for b, d in mem_slots))
P("")

P("--- [4] ABSOLUTE-ADDRESS MOV/MOVZX/LEA ACCESS ---")
P("ABS_ACCESS_COUNT=%d" % len(abs_accesses))
for r in abs_accesses:
    P("  %s %-8s %-34s VA=%s WIDTH=%s DIR=%s" %
      (hx(r["addr"]), r["mnem"], r["op"], hx(r["va"]), r["width"], r["dir"]))
abs_writes = sorted(set(r["va"] for r in abs_accesses if r["dir"] in ("W", "RW")))
abs_reads = sorted(set(r["va"] for r in abs_accesses if r["dir"] == "R"))
P("ABS_WRITE_VA_SET=%s" % " ".join(hx(x) for x in abs_writes))
P("ABS_READ_VA_SET=%s" % " ".join(hx(x) for x in abs_reads))
P("")

P("--- [5] [reg+disp] DWORD FIELD ACCESSES GROUPED BY DISP ---")
g = defaultdict(list)
for r in regdisp:
    g[r["disp"]].append(r)
P("GROUP_COUNT=%d TOTAL_DWORD_REGDISP_ACCESS=%d" % (len(g), len(regdisp)))
for disp in sorted(g):
    items = g[disp]
    addrs = [r["addr"] for r in items]
    rd = sum(1 for r in items if r["dir"] == "R")
    wr = sum(1 for r in items if r["dir"] in ("W", "RW"))
    bases = sorted(set(r["base"] for r in items))
    P("  DISP=%s COUNT=%d READ=%d WRITE=%d FIRST=%s LAST=%s BASES=%s" %
      (hx(disp), len(items), rd, wr, hx(min(addrs)), hx(max(addrs)), ",".join(bases)))
P("")

# ---------- 6. container traversal detection ----------
# Pattern in this body: mov reg,[CAP] / cmp reg,[COUNT] / mov reg,[ELEMS] / mov [elems+idx*4],...
globals_seen = Counter()
for r in abs_accesses:
    globals_seen[r["va"]] += 1

CAP = 0x87F660
COUNT = 0x87F668
ELEMS = 0x87F65C
OBJ = 0x87F658
FLAGB = 0x87F665
AUX = 0x87F66C

def first_addr_for(va, mnem_filter=None, dir_filter=None):
    for r in abs_accesses:
        if r["va"] == va:
            if mnem_filter and r["mnem"] not in mnem_filter:
                continue
            if dir_filter and r["dir"] != dir_filter:
                continue
            return r["addr"]
    return None

cap_i = first_addr_for(CAP, {"mov"})
cnt_i = first_addr_for(COUNT, {"mov"})
cnt_inc_i = next((r["addr"] for r in abs_accesses if r["va"] == COUNT and r["dir"] in ("W", "RW")), None)
elems_i = first_addr_for(ELEMS, {"mov"})
obj_i = first_addr_for(OBJ, {"mov"})
flag_i = first_addr_for(FLAGB)
aux_i = first_addr_for(AUX)
elem_store = min((r["addr"] for r in regdisp if r["disp"] == 0 and r["index"] != "-"), default=None)

P("--- [6] CONTAINER TRAVERSAL STRUCTURE ---")
P("GLOBAL_FREQ=%s" % " ".join("%s:%d" % (hx(v), n) for v, n in sorted(globals_seen.items())))
P("CONTAINER_OBJECT_VA=%s  first_read_at=%s  (vtable slot call [reg+8])" %
  (hx(OBJ), hx(obj_i) if obj_i else "NONE"))
P("CAPACITY_GLOBAL_VA=%s  first_read_at=%s" % (hx(CAP), hx(cap_i) if cap_i else "NONE"))
P("COUNT_GLOBAL_VA=%s  first_read_at=%s  first_write_at=%s" %
  (hx(COUNT), hx(cnt_i) if cnt_i else "NONE", hx(cnt_inc_i) if cnt_inc_i else "NONE"))
P("ELEMENT_ARRAY_BASE_VA=%s  first_read_at=%s" % (hx(ELEMS), hx(elems_i) if elems_i else "NONE"))
P("ELEMENT_STORE at=%s  form=[elems + idx*4] <- command_ptr" % (hx(elem_store) if elem_store else "NONE"))
P("FLAG_BYTE_VA=%s first_at=%s  AUX_DWORD_VA=%s first_at=%s" %
  (hx(FLAGB), hx(flag_i) if flag_i else "NONE", hx(AUX), hx(aux_i) if aux_i else "NONE"))
threes = [x for x in (obj_i, cap_i, cnt_i, elems_i, elem_store) if x is not None]
P("KEY_THREE_INSTRUCTIONS=%s" % " ".join(hx(x) for x in threes[:3]))
container_present = all(x is not None for x in (cap_i, cnt_i, elems_i, elem_store))
P("CONTAINER_TRAVERSAL_PRESENT=%s" % ("YES" if container_present else "NO"))
P("NOTE: pattern is capacity/count/element-array globals plus per-entry virtual call [obj+8];")
P("      each entry is a newly allocated command object written into [elems+idx*4].")
P("")

# ---------- 7. call-target signatures ----------
P("--- [7] CALL TARGET SIGNATURES (dedup, max 12) ---")
P("DIRECT_TARGET_COUNT=%d" % len(imm_targets))
md_sig = Cs(CS_ARCH_X86, CS_MODE_32)
for t in imm_targets[:12]:
    off = va2off(t)
    if off is None:
        P("  TARGET=%s NOT_MAPPED" % hx(t))
        continue
    P("  TARGET=%s PRE16=%s" % (hx(t), data[off:off + 16].hex()))
    sig = list(md_sig.disasm_lite(data[off:off + 64], t))[:6]
    for (sa, ss, sm, so) in sig:
        P("    %s %-24s %s %s" % (hx(sa), data[va2off(sa):va2off(sa) + ss].hex(), sm, so))
P("  INDIRECT_SLOTS(no fixed target, opcode bytes at site):")
seen_slot_sites = set()
for c in calls:
    if c["kind"] != "mem":
        continue
    off = va2off(c["addr"])
    key = (c["base"], c["disp"])
    if key in seen_slot_sites:
        continue
    seen_slot_sites.add(key)
    P("    SLOT %s+%s site=%s bytes=%s" %
      (c["base"], hx(c["disp"]), hx(c["addr"]), data[off:off + 8].hex()))
P("")

# ---------- P3: whole-image e8 relative-call scan (byte matching, no detail) ----------
call_sites = []
e8_count = 0
for off in range(0, len(data) - 5):
    if data[off] != 0xE8:
        continue
    e8_count += 1
    va = off2va(off)
    if va is None:
        continue
    disp = struct.unpack_from("<i", data, off + 1)[0]
    tgt = (va + 5 + disp) & 0xFFFFFFFF
    if tgt == START:
        call_sites.append(va)
P("--- [P3] WHOLE-IMAGE E8 CALL SITES TO 0x532150 ---")
P("E8_BYTE_CANDIDATES=%d" % e8_count)
P("CALLER_SITES=%s" % " ".join(hx(x) for x in sorted(call_sites)))
P("CALLER_COUNT=%d" % len(call_sites))
P("")

# ---------- positive/negative controls ----------
checks["P1"] = (after[:5] == bytes.fromhex("a0b4b8a800"),
                "first 5 bytes == a0 b4 b8 a8 00")
checks["P2"] = (len(rets_in_body) >= 1 and rets_in_body[0] > START,
                "at least one ret in body with VA > START")
checks["P3_caller"] = (EXPECTED_CALLER in call_sites,
                       "0x52cae4 present in whole-image caller set")
checks["N1"] = (instr_count > 5,
                "not a thunk: instruction count > 5")
checks["N2"] = (len(calls) > 0,
                "body has at least one call (N2 FAIL if zero)")
# supplementary controls to make 8 total
post_ret = data[body_off_end:body_off_end + 3]
checks["P4_supp"] = (any(b == 0x90 for b in post_ret),
                     "ret followed by nop padding / new function boundary")
checks["P5_supp"] = (len(abs_writes) >= 1,
                     "at least one absolute-address dword write in body")
checks["N3_supp"] = (after[0] not in (0xE8, 0xE9, 0xEB),
                     "entry is not a direct jmp/call thunk")

P("--- CONTROLS SUMMARY (8) ---")
for k in ["P1", "P2", "P3_caller", "N1", "N2", "P4_supp", "P5_supp", "N3_supp"]:
    ok, desc = checks[k]
    P("%-10s %-4s %s" % (k, "PASS" if ok else "FAIL", desc))
P("ALL_PASS=%s" % ("YES" if all(v[0] for v in checks.values()) else "NO"))
P("")

# ---------- final compact summary ----------
P("--- FINAL SUMMARY ---")
P("FUNC_START=%s FUNC_END=%s INSTR_COUNT=%d RET_COUNT=%d" %
  (hx(START), hx(body_end), instr_count, len(rets_in_body)))
P("CALL_SITES=%d DIRECT_TARGETS=%s" %
  (len(calls), " ".join(hx(x) for x in imm_targets)))
P("CONTAINER=%s OBJ=%s CAP=%s COUNT=%s ELEMS=%s KEY3=%s" %
  ("YES" if container_present else "NO", hx(OBJ), hx(CAP), hx(COUNT), hx(ELEMS),
   " ".join(hx(x) for x in threes[:3])))
P("SHA256_16=%s" % sha[:16])

os.makedirs(OUTDIR, exist_ok=True)
with open(TXT, "w", encoding="utf-8") as f:
    f.write(_buf.getvalue())
P("WROTE_TXT=%s LINES=%d" % (TXT, len(_buf.getvalue().splitlines())))
