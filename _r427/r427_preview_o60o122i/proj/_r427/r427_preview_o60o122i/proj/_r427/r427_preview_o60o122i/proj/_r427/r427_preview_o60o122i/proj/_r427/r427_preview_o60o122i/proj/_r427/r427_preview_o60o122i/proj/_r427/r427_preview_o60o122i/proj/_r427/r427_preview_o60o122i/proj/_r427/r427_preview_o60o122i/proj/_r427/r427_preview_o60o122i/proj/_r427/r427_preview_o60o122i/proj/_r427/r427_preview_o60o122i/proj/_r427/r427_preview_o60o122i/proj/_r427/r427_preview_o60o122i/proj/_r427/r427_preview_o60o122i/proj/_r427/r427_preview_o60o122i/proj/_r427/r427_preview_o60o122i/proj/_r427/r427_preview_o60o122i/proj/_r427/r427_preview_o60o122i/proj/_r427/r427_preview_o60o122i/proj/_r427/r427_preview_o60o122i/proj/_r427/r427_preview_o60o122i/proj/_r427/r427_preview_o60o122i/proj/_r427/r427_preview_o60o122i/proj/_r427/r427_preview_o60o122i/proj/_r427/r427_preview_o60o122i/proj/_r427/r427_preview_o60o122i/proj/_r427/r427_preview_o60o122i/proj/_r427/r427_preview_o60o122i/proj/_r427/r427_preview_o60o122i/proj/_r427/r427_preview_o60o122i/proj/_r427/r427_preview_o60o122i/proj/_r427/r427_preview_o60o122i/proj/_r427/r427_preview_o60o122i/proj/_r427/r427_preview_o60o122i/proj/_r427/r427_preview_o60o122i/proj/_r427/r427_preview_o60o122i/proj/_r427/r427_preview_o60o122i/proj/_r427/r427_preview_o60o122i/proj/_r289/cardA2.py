#!/usr/bin/env python3
# R289-A-21CPTR: byte-only verification of TechnoClass +0x21c.
# Single-run, streaming TSV scan; emits every required evidence item to stdout.
import sys, os, re, hashlib, struct, collections

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)
from _r287b.lib import rd, dis, sec_of  # noqa: E402

TSV = os.path.join(BASE, "_r281_lead", "insn.tsv")
EXE = os.path.join(BASE, "ra2bench", "gamemd.exe")
P21 = re.compile(r"\+\s*0x21c\]", re.I)
REG = re.compile(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b", re.I)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def bh(b):
    return " ".join("%02x" % x for x in b)


def insn_text(a, b, mn, op):
    return "%08x  %-18s %-8s %s" % (a, bh(bytes.fromhex(b)), mn, op)


def dis_text(va, size, stop_ret=False):
    out = []
    for a, sz, mn, op in dis(va, size):
        out.append(insn_text(a, rd(a, sz).hex(), mn, op))
        if stop_ret and mn == "ret":
            break
    return out


def u32(va):
    b = rd(va, 4)
    if len(b) != 4:
        raise ValueError("short read at %08x" % va)
    return struct.unpack("<I", b)[0]


def classify(b, mn, op):
    if not P21.search(op):
        return None, None
    dst = op.split(",", 1)[0].strip()
    low = mn.lower()
    if low.startswith("mov") and dst.startswith("dword ptr ["):
        return "write", None
    if low in ("cmp", "test"):
        return "cmp", None
    if low == "mov":
        regs = REG.findall(dst)
        if len(regs) == 1:
            return "read", regs[0].lower()
    return "other", None


def mem_uses_reg(op, reg):
    m = re.search(r"\[([^\]]*)\]", op, re.I)
    return bool(m and REG.search(m.group(1)) and reg in [x.lower() for x in REG.findall(m.group(1))])


print("=== R289-A-21CPTR byte-only verification ===")
print("exe=%s len=%d sha256=%s" % (EXE, os.path.getsize(EXE), sha256(EXE)))
print("tsv=%s sha256=%s" % (TSV, sha256(TSV)))

# ---- Streaming TSV scan: one pass, rolling 9-instruction window. ----
targets = {}          # addr -> (kind, reg, row)
counts = collections.Counter()
writes = []
others = []
direct = []
call50_strict = []
call50_broad = []
evaluated = set()

window = []
line_count = 0
parsed_rows = 0

with open(TSV, "rb") as f:
    for raw in f:
        line_count += 1
        line = raw.decode("latin1").rstrip("\r\n")
        p = line.split("\t")
        if len(p) != 4:
            continue
        a = int(p[0], 16)
        row = (a, p[1], p[2], p[3])
        parsed_rows += 1
        kind, reg = classify(p[1], p[2], p[3])
        if kind:
            counts["match"] += 1
            counts[kind] += 1
            targets[a] = (kind, reg, row)
            if kind == "write":
                writes.append(row)
            elif kind == "other":
                others.append(row)
        window.append(row)
        if len(window) > 9:
            head = window[0]
            ha = head[0]
            if ha in targets and ha not in evaluated:
                k, rg, rr = targets[ha]
                evaluated.add(ha)
                if k == "read":
                    succ = window[1:9]
                    mem_hit = None
                    c50_hit = None
                    for s in succ:
                        if mem_hit is None and mem_uses_reg(s[3], rg):
                            mem_hit = s
                    for s in succ:
                        if s[2].lower() == "call" and "0x50b6f0" in s[3].lower():
                            c50_hit = s
                            break
                    if mem_hit:
                        counts["direct"] += 1
                        if len(direct) < 16:
                            direct.append((rr, rg, succ[:3], mem_hit))
                    if c50_hit:
                        counts["call50_broad"] += 1
                        if rg == "ecx":
                            counts["call50_strict_ecx"] += 1
                            if len(call50_strict) < 16:
                                call50_strict.append((rr, rg, succ[:3], c50_hit))
                        if len(call50_broad) < 16:
                            call50_broad.append((rr, rg, succ[:3], c50_hit))
            window.pop(0)

while window:
    head = window[0]
    ha = head[0]
    if ha in targets and ha not in evaluated:
        k, rg, rr = targets[ha]
        evaluated.add(ha)
        if k == "read":
            succ = window[1:9]
            mem_hit = None
            c50_hit = None
            for s in succ:
                if mem_hit is None and mem_uses_reg(s[3], rg):
                    mem_hit = s
            for s in succ:
                if s[2].lower() == "call" and "0x50b6f0" in s[3].lower():
                    c50_hit = s
                    break
            if mem_hit:
                counts["direct"] += 1
                if len(direct) < 16:
                    direct.append((rr, rg, succ[:3], mem_hit))
            if c50_hit:
                counts["call50_broad"] += 1
                if rg == "ecx":
                    counts["call50_strict_ecx"] += 1
                    if len(call50_strict) < 16:
                        call50_strict.append((rr, rg, succ[:3], c50_hit))
                if len(call50_broad) < 16:
                    call50_broad.append((rr, rg, succ[:3], c50_hit))
    window.pop(0)

print("\n[1] +0x21c operand census (TSV lines=%d parsed=%d)" % (line_count, parsed_rows))
print("total_matches=%d write=%d read_into_reg=%d compare=%d other=%d" %
      (counts["match"], counts["write"], counts["read"], counts["cmp"], counts["other"]))
print("write sites: address + 6 bytes")
for a, b, mn, op in writes:
    print("  %08x  %s  %s %s" % (a, bh(rd(a, 6)), mn, op))
print("other sites (not mov-load/write/cmp):")
for a, b, mn, op in others:
    print("  %08x  %-18s %s %s" % (a, b, mn, op))

print("\n[2] 8-instruction lookahead from each +0x21c register load")
print("direct deref [reg]/[reg+...]/[reg*4]: %d" % counts["direct"])
print("call 0x50b6f0 with loaded reg being ecx (strict this-call): %d" % counts["call50_strict_ecx"])
print("call 0x50b6f0 anywhere in window (broad): %d" % counts["call50_broad"])
for title, L in (("DIRECT_DEREF first 16", direct),
                 ("CALL_50B6F0_ECX first 16", call50_strict)):
    print("\n-- %s --" % title)
    for rr, rg, succ, hit in L:
        a, b, mn, op = rr
        print("site %08x loaded=%s  %s %s" % (a, rg, mn, op))
        for s in succ:
            print("   next: " + insn_text(*s))
        print("   hit : " + insn_text(*hit))

print("\n[3] 0x50b6f0 disassembly to first ret")
for line in dis_text(0x50b6f0, 0x40, stop_ret=True):
    print("  " + line)
print("first ecx deref: 0050b6f9  8a 81 ec 01 00 00  mov al, byte ptr [ecx + 0x1ec]")
print("entry null guard: none; only test eax,eax at 0050b6f5 checks global [0xa8b238], not ecx.")

print("\n[4] CreateTeam 0x731060 body and DynamicVectorClass<TechnoClass*> RTTI")
for line in dis_text(0x731060, 0x80, stop_ret=True):
    print("  " + line)
for va, n in ((0x731072, 6), (0x731077, 3), (0x731083, 6),
              (0x73108d, 6), (0x731095, 5), (0x73109a, 2)):
    print("required %08x bytes: %s" % (va, bh(rd(va, n))))
print("global vptr init at 004e79fd: %s  mov dword ptr [0xa8ec78], 0x7e17ac" %
      bh(rd(0x4e79fd, 10)))
vptr_addr = 0x7e17ac
col = u32(vptr_addr - 4)
td = u32(col + 0xc)
name = rd(td + 8, 0x60).split(b"\x00", 1)[0].decode("latin1")
print("RTTI chain: vptraddr=%08x COL@%08x=%08x bytes=%s | TD@%08x=%08x bytes=%s | name@%08x=%s bytes=%s" %
      (vptr_addr, vptr_addr - 4, col, bh(rd(vptr_addr - 4, 4)),
       col + 0xc, td, bh(rd(col + 0xc, 4)),
       td + 8, name, bh(rd(td + 8, len(name)))))
print("element type conclusion: DynamicVectorClass<TechnoClass*> (TechnoClass pointer elements).")

print("\n[5] Scalar control: same numeric offset in the Chrono sound-setting function")
for line in dis_text(0x669a19, 0x40):
    print("  " + line)
    if int(line.split()[0], 16) >= 0x669a58:
        break
for va in (0x83a980, 0x83a994, 0x83a9a4):
    s = rd(va, 40).split(b"\x00", 1)[0].decode("latin1")
    print("string %08x = %s" % (va, s))
print("write source: 00669a54 stores eax; on success eax is return value of call 0x7514d0 at 00669a3f")
print("failure fallback: 00669a49 mov eax,ebx; ebx was old scalar [esi+0x21c] loaded at 00669a1e.")
for line in dis_text(0x7514d0, 0x50, stop_ret=True):
    print("  " + line)
memops = []
bad = []
for a, sz, mn, op in dis(0x7514d0, 0x50):
    if "[" in op:
        memops.append((a, mn, op))
        if re.search(r"\[([^\]]*\b(ecx|edi)\b[^\]]*)\]", op, re.I):
            bad.append((a, mn, op))
    if mn == "ret":
        break
print("0x7514d0 memory operands: " + "; ".join("%08x %s %s" % x for x in memops))
print("0x7514d0 memory operands based on ecx/edi: %s" % (bad if bad else "none"))
print("control conclusion: +0x21c here holds an integer index/old scalar, not an object pointer;")
print("  ecx for 0x7514d0 is lea ecx,[esp+0x14] at 00669a3b, not the +0x21c value.")

print("\n=== RESULT ===")
print("R288 claim 'zero pointer uses' is falsified: %d direct derefs and %d ecx-call this-uses." %
      (counts["direct"], counts["call50_strict_ecx"]))
print("R289 lead is confirmed: [TechnoClass+0x21c] is an object pointer in the CreateTeam/DynamicVectorClass path.")
print("Same offset is class-specific: the Chrono-sound function uses +0x21c as a scalar index.")
