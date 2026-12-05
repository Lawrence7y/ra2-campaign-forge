#!/usr/bin/env python3
"""R334 independent auditor: single-pass, bounded-memory streaming recomputation.

Reads insn.tsv exactly once (line by line, no whole-text detail disassembly)
and gamemd.exe once via pefile. Only small address windows and a handful of
tracked operand values are retained; memory stays a few MB.
"""
import hashlib
import re
import struct
import pefile

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
A_RES = "/home/t628/projects/ra2-campaign-forge/_r334/a/result.txt"
B_RES = "/home/t628/projects/ra2-campaign-forge/_r334/b/result.txt"

# Windows of interest: keep decoded rows only in these address ranges.
WINDOWS = [
    (0x7D5F30, 0x7D6090),   # table walker A4
    (0x7CD860, 0x7CD920),   # caller A5
    (0x7CF6A0, 0x7CF7A0),   # writers B1/B2
]
TRACK = {0x87CBA8, 0x87CC38, 0x87CB00, 0x7FFFFFF0, 0xB78B9C, 0x87C584}
CALL_INTEREST = {0x7D1386, 0x7CF6B1, 0x7CF776, 0x7CF77F}

HEX_IMM = re.compile(r"0x([0-9a-fA-F]{1,8})\b")
MEM_IMM = re.compile(r"(?:\[[^\]]*?\+\s*0x([0-9a-fA-F]{1,8})\]|\[0x([0-9a-fA-F]{1,8})\])")
DIRECT_TARGET = re.compile(r"^0x([0-9a-fA-F]{1,8})$")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hx(v):
    return "%08x" % (v & 0xFFFFFFFF)


def in_window(a):
    return any(lo <= a <= hi for lo, hi in WINDOWS)


window_rows = {}    # addr -> (raw, mn, op) only inside windows
refs = {v: [] for v in TRACK}
rows_at_fake = []
call_targets = {v: [] for v in CALL_INTEREST}
physical_rows = 0
parse_failures = 0

with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        physical_rows += 1
        parts = line.rstrip("\r\n").split("\t")
        if len(parts) < 4:
            parse_failures += 1
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            parse_failures += 1
            continue
        raw, mn, op = parts[1], parts[2], parts[3]

        if in_window(addr):
            window_rows[addr] = (raw, mn, op)
        if addr == 0x87CB00:
            rows_at_fake.append((hx(addr), raw, mn, op))

        values = set()
        for m in HEX_IMM.finditer(op):
            values.add(int(m.group(1), 16) & 0xFFFFFFFF)
        for m in MEM_IMM.finditer(op):
            g = m.group(1) or m.group(2)
            if g:
                values.add(int(g, 16) & 0xFFFFFFFF)
        for v in values & TRACK:
            refs[v].append((hx(addr), raw, mn, op))

        if mn == "call":
            m = DIRECT_TARGET.match(op.strip())
            if m:
                tgt = int(m.group(1), 16) & 0xFFFFFFFF
                if tgt in CALL_INTEREST:
                    call_targets[tgt].append((hx(addr), raw, mn, op))


def txt(a):
    r = window_rows.get(a)
    return "%s\t%s\t%s\t%s" % (hx(a), r[0], r[1], r[2]) if r else "NA"


def next_row(a):
    """Next present decoded row address after a (TSV may have gaps)."""
    ks = [k for k in window_rows if k > a]
    return min(ks) if ks else None


def prev_row(a):
    """Previous present decoded row address before a."""
    ks = [k for k in window_rows if k < a]
    return max(ks) if ks else None


def strict_body(entry):
    """Decoded rows from entry through the first ret, inclusive."""
    out = []
    a = entry
    while a is not None and a in window_rows:
        out.append(a)
        if window_rows[a][1] == "ret":
            break
        a = next_row(a)
    return out


def prev_ret(a):
    p = prev_row(a)
    while p is not None:
        if window_rows[p][1] == "ret":
            return p
        p = prev_row(p)
    return None


pe = pefile.PE(PE, fast_load=False)
image_base = pe.OPTIONAL_HEADER.ImageBase
data = pe.__data__


def raw_at(va, n):
    rva = va - image_base
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
        vsize = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + vsize:
            off = s.PointerToRawData + (rva - s.VirtualAddress)
            status = "%s:%s" % (name, "RAW_OK" if off + n <= len(data) else "RAW_OOB")
            if off + n > len(data):
                return None, status
            return data[off:off + n], status
    return None, "NO_SECTION"


print("=== A1 HASHES AND COUNTS ===")
for label, path in (("corpus_sha256", TSV), ("pe_sha256", PE),
                    ("a_result_sha256", A_RES), ("b_result_sha256", B_RES)):
    print(label, sha256_file(path))
print("physical_rows", physical_rows)
print("parse_failures", parse_failures)
print("image_base", hx(image_base))
print("window_rows_kept", len(window_rows))

print("=== A2 PE TABLE BYTES ===")
tab = []
for va in range(0x87CBA8, 0x87CC39, 8):
    b, status = raw_at(va, 8)
    if b is None:
        tab.append((va, None, status))
    else:
        lo, hi = struct.unpack("<II", b)
        tab.append((va, (lo, hi, b.hex(" ")), status))
for va, val, status in tab:
    print("va", hx(va), "val", val, status)
r12 = tab[12][1]
print("index12_stride8_value", hx(r12[0]), "index12_stride8_ptr", hx(r12[1]))
print("index12_stride4_value", hx(tab[12][1][0]))
print("stride8_entry_count", len(tab))
print("entry_end_byte", tab[-1][1][2] if tab[-1][1] else "NA")

print("=== A3 OPERAND REFERENCES ===")
for target in (0x87CBA8, 0x87CC38, 0x87CB00, 0x7FFFFFF0):
    lst = refs[target]
    print("operand_refs", hx(target), len(lst))
    for row in lst:
        print("  REF", "\t".join(row))
print("rows_at_0x87cb00", len(rows_at_fake))
for row in rows_at_fake:
    print("  ROW_AT_FAKE", "\t".join(row))

print("=== A4 STRICT BODY 0x7d5f31 ===")
b = strict_body(0x7D5F31)
print("body_first", hx(b[0]) if b else "NA", "body_last", hx(b[-1]) if b else "NA",
      "body_rows", len(b), "prev_ret", hx(prev_ret(0x7D5F31)))
for a in b:
    tags = []
    if a in (0x7D5F4C, 0x7D5F59):
        tags.append("TABLE_COMPARE")
    if window_rows[a][1] == "call":
        tags.append("CALL")
    print("  BODY", txt(a), "TAGS=" + ",".join(tags) if tags else "")

print("=== A5 CALL SITES INTO 0x7d1386 ===")
sites = call_targets[0x7D1386]
print("call_sites_7d1386", len(sites))
for row in sites:
    print("  CALLSITE", "\t".join(row))
    site_addr = int(row[0], 16)
    pr = prev_ret(site_addr)
    first = pr + 1 if pr is not None else site_addr
    last = site_addr
    while last in window_rows and window_rows[last][1] != "ret":
        last += 1
    cb = strict_body(first)
    print("  caller_first", hx(first), "caller_last", hx(last), "rows", len(cb))
    for a in (0x7CD872, 0x7CD874, 0x7CD879, 0x7CD87A, 0x7CD93C):
        if a in window_rows:
            print("  KEYROW", txt(a))
    # Does EAX from 0x7cd93c reach ECX or an argument at 0x7cd87a?
    # Check every row from the producer to the call for ECX/EAX transfer.
    reach = False
    for a in range(0x7CD93C, site_addr + 1):
        if a in window_rows:
            mn, op = window_rows[a][1], window_rows[a][2]
            if a > 0x7CD93C and re.search(r"\becx\b", op):
                if re.search(r"\beax\b", op) or mn in ("mov", "lea", "pop", "xchg"):
                    reach = True
                    print("  EAX_REACH_ROW", txt(a))
    print("  EAX_TO_ECX_OR_ARG", "YES" if reach else "NO")

print("=== B1 STRICT BODIES ===")
for writer in (0x7CF6CA, 0x7CF778):
    pr = prev_ret(writer)
    first = pr + 1 if pr is not None else writer
    b = strict_body(first)
    print("BODY writer", hx(writer), "prev_ret", hx(pr), "first", hx(b[0]),
          "last", hx(b[-1]), "rows", len(b))
    for a in b:
        print("  BODY", txt(a))

print("=== B2 DECODED CALLS / CALL SITES ===")
for entry in (0x7CF6B1, 0x7CF776):
    b = strict_body(entry)
    calls = [a for a in b if window_rows[a][1] == "call"]
    print("BODY", hx(entry), "calls_in_body", len(calls))
    for a in calls:
        print("  CALL", txt(a))
    for a in calls:
        m = DIRECT_TARGET.match(window_rows[a][2].strip())
        if m:
            tgt = int(m.group(1), 16)
            print("  DIRECT_TARGET", hx(tgt), "sites", len(call_targets.get(tgt, [])))
            for row in call_targets.get(tgt, []):
                print("  SITE", "\t".join(row))
    into = call_targets.get(entry, [])
    print("  call_sites_into", len(into))
    for row in into:
        print("  INTO", "\t".join(row))

print("=== B3 EAX BACKWARD WRITES / GLOBAL REFS ===")
for writer, glob in ((0x7CF6CA, 0xB78B9C), (0x7CF778, 0x87C584)):
    pr = prev_ret(writer)
    b = strict_body(pr + 1 if pr is not None else writer)
    print("WRITER", hx(writer), "global", hx(glob), "body", hx(b[0]), hx(b[-1]))
    for a in b:
        mn, op = window_rows[a][1], window_rows[a][2]
        dest = op.split()[0] if op else ""
        if dest in ("eax", "al") and mn in ("xor", "mov", "lea", "sete", "pop", "add", "inc", "dec", "test"):
            print("  EAX_WRITE", txt(a), "class", "DEF" if mn not in ("test",) else "TEST")
        if a in {int(r[0], 16) for r in refs[glob]}:
            cls = "WRITE" if mn == "mov" and op.startswith("dword ptr [0x") else "READ"
            print("  GLOBAL_REF", hx(glob), cls, txt(a))

print("=== B4 PE ANCHORS ===")
for va in (0x87C584, 0xB78B9C, 0x7CF778, 0x7CF6CA, 0x7CF6B1, 0x7CF776, 0x7FFFFFF4):
    b, status = raw_at(va, 8)
    if b is None:
        print("ANCHOR", hx(va), "rva", hx(va - image_base), "raw32=UNAVAILABLE", status)
    else:
        d0, d1 = struct.unpack("<II", b)
        print("ANCHOR", hx(va), "rva", hx(va - image_base), "raw32", b.hex(" "),
              "dwords", hx(d0), hx(d1), status)

print("=== B2 CALL TARGET 0x7cf77f DETAIL ===")
for a in (0x7CF77F, 0x7CF6D1):
    if a in window_rows:
        print("  ROW", txt(a))
print("=== DONE ===")
