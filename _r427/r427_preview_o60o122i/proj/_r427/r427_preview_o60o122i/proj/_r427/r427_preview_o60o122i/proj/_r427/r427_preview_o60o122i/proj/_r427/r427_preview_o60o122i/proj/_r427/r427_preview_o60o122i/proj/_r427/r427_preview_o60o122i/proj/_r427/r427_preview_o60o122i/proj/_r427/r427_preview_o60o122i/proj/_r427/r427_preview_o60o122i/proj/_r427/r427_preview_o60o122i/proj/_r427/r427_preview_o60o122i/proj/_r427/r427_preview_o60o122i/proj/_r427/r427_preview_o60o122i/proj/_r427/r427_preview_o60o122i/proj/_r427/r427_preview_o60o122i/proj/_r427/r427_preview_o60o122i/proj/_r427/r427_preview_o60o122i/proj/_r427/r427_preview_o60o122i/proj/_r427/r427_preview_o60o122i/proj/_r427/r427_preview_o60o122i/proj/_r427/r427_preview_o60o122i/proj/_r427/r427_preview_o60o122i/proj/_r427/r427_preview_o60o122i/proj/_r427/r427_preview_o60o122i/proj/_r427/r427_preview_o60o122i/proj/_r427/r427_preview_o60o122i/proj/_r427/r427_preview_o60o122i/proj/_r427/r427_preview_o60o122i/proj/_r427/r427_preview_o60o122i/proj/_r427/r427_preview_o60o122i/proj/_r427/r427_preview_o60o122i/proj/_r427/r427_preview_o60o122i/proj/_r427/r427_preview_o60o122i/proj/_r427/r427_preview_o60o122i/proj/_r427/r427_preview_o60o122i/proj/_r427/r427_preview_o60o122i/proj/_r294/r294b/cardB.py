#!/usr/bin/env python3
# R294 Card B, static-only. No backticks anywhere in this file or its output.
import os, re, hashlib
from collections import defaultdict

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
BIN = ROOT + "/ra2bench/gamemd.exe"
OUT = ROOT + "/_r294/r294b/cardB.txt"
IB = 0x400000
FIELDS = (0xabfda0, 0xabfda4, 0xabfdb0, 0xabfdb4)
TARGETS = (0x5d7d08, 0x5d86d0, 0x5d5b28, 0x5d89f0)
HITS = set(TARGETS) | {0x5d8a25, 0x7c8e17, 0x7c8b3d}

L = []
def emit(s=""):
    L.append(str(s))
def hx(n):
    return "0x%x" % n

# Pass 1: stream rows, collect only evidence needed. No full disassembly objects.
rows = {}
e8_callers = defaultdict(list)
field_writes = defaultdict(list)
vtable_refs = []
call_targets = defaultdict(list)
row_count = 0
sha = hashlib.sha256()
tsv_bytes = {}
with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
    for line in f:
        row_count += 1
        sha.update(line.encode("utf-8", "replace"))
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        addr = int(p[0], 16)
        b, m, o = p[1].strip().lower(), p[2].strip().lower(), p[3].strip()
        rows[addr] = (addr, b, m, o)
        if addr in HITS:
            tsv_bytes[addr] = b
        if m.startswith("call"):
            mm = re.match(r"^(?:0x)?([0-9a-fA-F]+)$", o.strip())
            if mm:
                call_targets[addr].append(int(mm.group(1), 16))
            if m == "call" and b.startswith("e8") and len(b) >= 10:
                rel = int.from_bytes(bytes.fromhex(b[2:10]), "little", signed=True)
                dest = (addr + 5 + rel) & 0xffffffff
                e8_callers[dest].append(addr)
        # Destination-only writes to the four global container fields.
        if m.startswith("mov") and "," in o:
            src, dst = [x.strip() for x in o.split(",", 1)]
            if re.search(r"\[0x[0-9a-fA-F]+\]", dst):
                for fld in FIELDS:
                    if re.search(r"\[0x%x\]" % fld, dst, re.I):
                        if re.fullmatch(r"0x[0-9a-fA-F]+", src):
                            kind = "immediate"
                        elif re.fullmatch(r"[a-z]{2,3}", src):
                            kind = "register"
                        else:
                            kind = "other"
                        field_writes[fld].append((addr, b, m, o, src, kind))
        if "0x7eed20" in o.lower() or "0x7eed40" in o.lower():
            vtable_refs.append((addr, b, m, o))
insn_sha = sha.hexdigest()[:16]
hbin = hashlib.sha256()
with open(BIN, "rb") as f:
    for chunk in iter(lambda: f.read(1 << 20), b""):
        hbin.update(chunk)
bin_sha = hbin.hexdigest()[:16]
addrs = sorted(rows)

def function(entry):
    # TSV rows contain variable-length instructions; advance by byte length.
    # Stop at the first ret followed by a nop alignment run.
    out, rets = [], []
    a = entry
    while a in rows:
        r = rows[a]
        out.append(r)
        if r[2] in ("ret", "retn", "retf"):
            rets.append(a)
            # Stop at the first ret 8 (c20800) for the initializer; otherwise
            # stop at a ret followed by nop alignment.
            if r[1] == "c20800" or (a + 1 in rows and rows[a + 1][2] == "nop"):
                break
        a += max(1, len(r[1]) // 2)
    return out, rets

def marks(stream):
    out = []
    for i, (addr, b, m, o) in enumerate(stream):
        tags = []
        for fld in FIELDS:
            if re.search(r"\[0x%x\]" % fld, o, re.I):
                tags.append("FIELD:" + hx(fld))
        if m.startswith("call"):
            tags.append("CALL")
        if m in ("push", "pop", "add", "sub") and "esp" in o.lower():
            tags.append("STACK")
        if "0x7eed20" in o.lower() or "0x7eed40" in o.lower():
            tags.append("VTABLE")
        if "0x5d86d0" in o.lower() or "0x5d89f0" in o.lower() or "0x7c8b3d" in o.lower():
            tags.append("TARGET_CALL")
        if tags:
            out.append((i, addr, ",".join(tags)))
    return out

def print_stream(title, stream):
    emit("[" + title + "]")
    mk = {addr: tag for _, addr, tag in marks(stream)}
    for i, (addr, b, m, o) in enumerate(stream):
        emit("%04d %s %-24s %-8s %s%s" % (i, hx(addr), b, m, o, ("  ### " + mk[addr]) if addr in mk else ""))

# T1/T2
s1, rets1 = function(0x5d7ce0)
mk1 = marks(s1)
emit("=== T1 DERIVED FUNCTION BOUNDARY ===")
emit("site=0x5d7d08 entry=0x5d7ce0 last_insn=" + hx(s1[-1][0]) if s1 else "EMPTY")
emit("ret_addresses=" + " ".join(hx(x) for x in rets1))
emit("instruction_count=" + str(len(s1)))
emit("ordered_key_events:")
for i, (addr, b, m, o) in enumerate(s1):
    for fld in FIELDS:
        if re.search(r"\[0x%x\]" % fld, o, re.I):
            emit("  pos=%d addr=%s field_ref=%s bytes=%s insn=%s %s" % (i, hx(addr), hx(fld), b, m, o))
    if m.startswith("call") and 0x5d86d0 in call_targets.get(addr, []):
        emit("  pos=%d addr=%s CALL_INIT_5d86d0 bytes=%s %s" % (i, hx(addr), b, o))
    if hx(0xabfda0) in o.lower() and m == "mov":
        emit("  pos=%d addr=%s load_or_lea_container_ref bytes=%s %s" % (i, hx(addr), b, o))
for addr, b, m, o in vtable_refs:
    if 0x5d7ce0 <= addr <= s1[-1][0]:
        emit("  addr=%s vtable_ref bytes=%s %s" % (hx(addr), b, o))
emit("NOTE: no store to 0xabfda0/0xabfda4/0xabfdb0/0xabfdb4 inside this function; 0x5d7d1a is a read/cmp of 0xabfdb0, and 0x5d7d03 only loads ECX with the container address for the initializer.")
emit("=== T2 DERIVED FUNCTION STREAM ===")
print_stream("derived_0x5d7ce0", s1)

# T3
s3, rets3 = function(0x5d86d0)
emit("=== T3 INITIALIZER 0x5d86d0 ===")
emit("entry=0x5d86d0 ret8_addresses=" + " ".join(hx(x) for x in rets3))
emit("ret8_bytes=" + ",".join(rows[r][1] for r in rets3))
print_stream("init_0x5d86d0", s3)
emit("key_sequences:")
for addr, b, m, o in s3:
    low = o.lower()
    if ("0x7eed20" in low or "0x7eed40" in low or "0x7c8e17" in low or
        re.search(r"\[esi \+ 0x?(4|8|c|d)\]", low) or m in ("shl", "push")):
        emit("  " + hx(addr) + " " + b + " " + m + " " + o)
pos = e8_callers.get(0x5d86d0, [])
neg = e8_callers.get(0x5d8a25, [])
emit("T3_positive_control_direct_E8_callers_of_0x5d86d0=" + " ".join(hx(x) for x in pos))
emit("T3_positive_control_PASS=" + str(pos == [0x5d7d08]))
emit("T3_negative_control_direct_E8_callers_of_0x5d8a25=" + " ".join(hx(x) for x in neg))
emit("T3_negative_control_PASS=" + str(len(neg) == 0))

# T4
s4, rets4 = function(0x5d5b20)
emit("=== T4 BASE SITE FUNCTION ===")
emit("site=0x5d5b28 entry=0x5d5b20 ret_addresses=" + " ".join(hx(x) for x in rets4))
emit("instruction_count=" + str(len(s4)))
print_stream("base_0x5d5b20", s4)
emit("base_key_events:")
for addr, b, m, o in s4:
    for fld in FIELDS:
        if re.search(r"\[0x%x\]" % fld, o, re.I):
            emit("  " + hx(addr) + " field_ref " + hx(fld) + " " + b + " " + m + " " + o)
    if m.startswith("call"):
        emit("  " + hx(addr) + " CALL " + b + " " + o)
for addr, b, m, o in vtable_refs:
    if 0x5d5b20 <= addr <= s4[-1][0]:
        emit("  " + hx(addr) + " VTABLE_REF " + b + " " + o)
for t in (0x5d89f0, 0x7c8b3d):
    emit("base_calls_to_" + hx(t) + "=" + " ".join(hx(a) for a, ts in call_targets.items() if t in ts and s4[0][0] <= a <= s4[-1][0]))

# T5
emit("=== T5 PE BYTE VERIFICATION ===")
pe_ok = True
try:
    import pefile
    pe = pefile.PE(BIN, fast_load=True)
    def rva2off(rva):
        for sec in pe.sections:
            if sec.VirtualAddress <= rva < sec.VirtualAddress + max(sec.Misc_VirtualSize, sec.SizeOfRawData):
                return sec.PointerToRawData + rva - sec.VirtualAddress
        return None
    for target in TARGETS:
        off = rva2off(target - IB)
        if off is None:
            emit(hx(target) + " PE_MAP_FAIL")
            pe_ok = False
            continue
        win = pe.__data__[off:off + 64].hex()
        tsvb = tsv_bytes.get(target, "")
        match = win.startswith(tsvb)
        emit(hx(target) + " rva=" + hx(target - IB) + " file_off=" + hx(off))
        emit("  PE64=" + win)
        emit("  TSV=" + tsvb + " MATCH=" + str(match))
        if not match:
            pe_ok = False
except Exception as ex:
    pe_ok = False
    emit("PE_ERROR=" + repr(ex))
emit("T5_ALL_MATCH=" + str(pe_ok))

# T6
emit("=== T6 VERDICT ===")
derived_calls = [a for a, ts in call_targets.items() if 0x5d86d0 in ts and s1[0][0] <= a <= s1[-1][0]]
derived_writes = {f: [r[0] for r in field_writes[f] if s1[0][0] <= r[0] <= s1[-1][0]] for f in FIELDS}
derived_vptr = [r[0] for r in vtable_refs if s1[0][0] <= r[0] <= s1[-1][0] and "0x7eed20" in r[3].lower()]
vptr_before = bool(derived_vptr and derived_calls and min(derived_vptr) < min(derived_calls))
all_fields = all(derived_writes.values())
verdict = "H1" if (vptr_before and all_fields) else "H2"
emit("derived_vptr_refs=" + " ".join(hx(x) for x in derived_vptr))
emit("derived_init_calls=" + " ".join(hx(x) for x in derived_calls))
emit("derived_field_writes=" + " ".join(hx(f) + ":" + ",".join(hx(x) for x in derived_writes[f]) for f in FIELDS))
emit("vptr_before_init=" + str(vptr_before) + " all_fields_present=" + str(all_fields))
emit("VERDICT=" + verdict)
if verdict == "H2":
    emit("missing_evidence=" + ",".join(hx(f) for f in FIELDS if not derived_writes[f]) + (";vptr_store_absent" if not derived_vptr else "") + (";init_call_absent" if not derived_calls else ""))
emit("init_installs_derived_vptr_at_0x5d8713=" + str(any(r[0] == 0x5d8713 for r in vtable_refs)))
emit("SCOPE=static_field_write_order_only_no_runtime_or_container_content_claims")

# self-check: emit tail lines, then write body + count-corrected tail in one pass
emit("=== SELF CHECK ===")
emit("sha256_insn_tsv_prefix=" + insn_sha)
emit("sha256_gamemd_exe_prefix=" + bin_sha)
emit("row_count=" + str(row_count))
body = "\n".join(L) + "\n"
tail = []
tail.append("output_line_count=" + str(len(L) + 6))
tail.append("backtick_count=" + str((body + "\n".join(tail)).count(chr(96))))
tail.append("cr_count=" + str((body + "\n".join(tail)).count(chr(13))))
tail.append("T3_positive=" + ("PASS" if pos == [0x5d7d08] else "FAIL"))
tail.append("T3_negative=" + ("PASS" if len(neg) == 0 else "FAIL"))
tail.append("T5_PE=" + ("PASS" if pe_ok else "FAIL"))
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(body + "\n".join(tail) + "\n")
print("WROTE", OUT, "lines", len(L) + 6)
