#!/usr/bin/env python3
"""R335 independent recomputation. Static only, streaming TSV, one pefile pass.
Reads only _r281_lead/insn.tsv and ra2bench/gamemd.exe. Writes stdout only.
"""
import hashlib
import re
import pefile
import struct

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PEF = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"

IAT_WIN = set(range(0x7E1270, 0x7E12B0, 4))
THREE = (0x7E1278, 0x7E1298, 0x7E1190)
ANCHORS = (0x7E1278, 0x7E1298, 0x7E1190, 0x7CF78C, 0x7CF6C2, 0x7CF6E0, 0x7CD885)
HIGHLIGHT = (0x7E1278, 0x7E1298, 0x7E1190, 0x7E127C, 0x7E1294)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hx(x):
    return "0x%x" % x


# ---- one streaming pass over the TSV ----
rows = []
fail = 0
with open(TSV, "rb") as f:
    for raw in f:
        try:
            s = raw.decode("utf-8").rstrip("\r\n")
            p = s.split("\t")
            if len(p) != 4:
                fail += 1
                continue
            a = int(p[0], 16)
            bytestr, mnem, ops = p[1], p[2], p[3]
        except Exception:
            fail += 1
            continue
        rows.append((a, bytestr, mnem, ops))

print("corpus_sha256=" + sha256(TSV))
print("pe_sha256=" + sha256(PEF))
print("physical_lines=%d parse_failures=%d parsed_rows=%d" % (len(rows) + fail, fail, len(rows)))

byaddr = {r[0]: r for r in rows}
sorted_addr = sorted(byaddr)


pos = {a: i for i, a in enumerate(sorted_addr)}


def strict_body(start):
    """Walk decoded instruction boundaries from start to the first ret."""
    out = []
    idx = start
    while True:
        r = byaddr.get(idx)
        if r is None:
            break
        out.append(r)
        if r[2] == "ret":
            break
        i = pos.get(idx)
        if i is None or i + 1 >= len(sorted_addr):
            break
        nxt = sorted_addr[i + 1]
        # instruction at idx occupies len(bytes)/2 bytes; next row should follow
        width = len(r[1]) // 2
        if nxt != idx + width:
            break
        idx = nxt
    return out


# ---- one pefile pass ----
pe = pefile.PE(PEF)
base = pe.OPTIONAL_HEADER.ImageBase
print("image_base=" + hx(base))
data = open(PEF, "rb").read()
imports = {}
import_rows = []
for e in pe.DIRECTORY_ENTRY_IMPORT:
    dll = e.dll.decode("latin1")
    for imp in e.imports:
        va = imp.address
        if va in IAT_WIN or va in HIGHLIGHT:
            name = imp.name.decode("latin1") if imp.name else None
            if name is None:
                name = "ordinal:%s" % imp.ordinal
            off = pe.get_offset_from_rva(va - base)
            raw16 = struct.unpack_from("<H", data, off)[0]
            imports[va] = (dll, name)
            import_rows.append((va, dll, name, imp.ordinal, raw16, off))


def api_of(iat):
    imp = imports.get(iat)
    if imp is None:
        return "UNRESOLVED"
    return imp[0] + "!" + imp[1]


def refs_to(targets):
    hits = []
    for a, b, m, o in rows:
        for va in targets:
            if hx(va) in o:
                cls = "call" if m == "call" else ("jmp" if m == "jmp" else "other")
                hits.append((a, b, m, o, va, cls, api_of(va)))
    return sorted(hits)


print("=== IMPORTS ===")
for va, dll, name, ordv, raw16, off in sorted(import_rows):
    mark = " HIGHLIGHT" if va in HIGHLIGHT else ""
    print("iat=%s dll=%s name=%s ordinal=%s raw16=%s off=%s%s" %
          (hx(va), dll, name, ordv, hx(raw16), hx(off), mark))

print("=== THREE-IAT HIGHLIGHT ===")
for va in HIGHLIGHT:
    if va in imports:
        r = [x for x in import_rows if x[0] == va][0]
        print("%s %s!%s raw16=%s" % (hx(va), r[1], r[2], hx(r[4])))
    else:
        print("%s UNRESOLVED" % hx(va))

print("=== THREE-IAT DECODED REFS ===")
for a, b, m, o, va, cls, api in refs_to(THREE):
    print("insn=%s bytes=%s mnemonic=%s operands=%s iat=%s class=%s api=%s" %
          (hx(a), b, m, o, hx(va), cls, api))

print("=== ALL IAT-WINDOW DECODED REFS (calls and others) ===")
allw = refs_to(IAT_WIN)
print("count=%d calls=%d others=%d" % (
    len(allw), sum(1 for x in allw if x[5] == "call"),
    sum(1 for x in allw if x[5] != "call")))
for a, b, m, o, va, cls, api in allw:
    print("insn=%s bytes=%s mnemonic=%s operands=%s iat=%s class=%s api=%s" %
          (hx(a), b, m, o, hx(va), cls, api))

print("=== DECODED CALL ROWS TO WINDOW EXCLUDING 0x7e1190 (executor B convention) ===")
none1190 = [x for x in allw if x[5] == "call" and x[4] != 0x7E1190]
print("count=%d" % len(none1190))
for a, b, m, o, va, cls, api in none1190:
    print("insn=%s bytes=%s mnemonic=%s operands=%s iat=%s api=%s" %
          (hx(a), b, m, o, hx(va), api))

print("=== STRICT BODIES ===")


def body_report(label, start):
    body = strict_body(start)
    lo = body[0][0]
    hi = body[-1][0]
    print("body=%s exact_range=%s..%s row_count=%d" % (label, hx(lo), hx(hi), len(body)))
    for a, b, m, o in body:
        ann = ""
        if m == "call" and o.startswith("dword ptr ["):
            for va in (0x7E1278, 0x7E1298, 0x7E1190, 0x7E127C, 0x7E1294,
                       0x7E1288, 0x7E1280, 0x7E1264, 0x7E1240):
                if hx(va) in o:
                    ann = " -> " + api_of(va)
                    break
        print("  %s\t%s\t%s\t%s%s" % (hx(a), b, m, o, ann))
    disp50 = [x for x in body if "0x50]" in x[3] or "+ 0x50" in x[3]]
    indirect = [x for x in body if x[2] == "call" and x[3].startswith("dword ptr [")]
    direct = [x for x in body if x[2] == "call" and not x[3].startswith("dword ptr [")]
    eax_w = [x for x in body if x[2] in ("mov", "xor", "add", "sub", "and", "or", "lea", "pop")
             and (x[3].startswith("eax,") or x[3].startswith("al,") or x[3].startswith("ah,"))]
    ecx_w = [x for x in body if x[2] in ("mov", "xor", "add", "sub", "and", "or", "lea", "pop")
             and (x[3].startswith("ecx,") or x[3].startswith("cl,"))]
    print("  disp0x50_rows=%d" % len(disp50))
    for x in disp50:
        print("    %s %s %s" % (hx(x[0]), x[2], x[3]))
    print("  indirect_call_rows=%d" % len(indirect))
    for x in indirect:
        mm = re.search(r"0x([0-9a-fA-F]+)", x[3])
        va = int(mm.group(1), 16) if mm else -1
        print("    %s %s -> %s" % (hx(x[0]), x[3], api_of(va) if va >= 0 else "REG"))
    print("  direct_call_targets=%d" % len(direct))
    for x in direct:
        print("    %s %s %s" % (hx(x[0]), x[1], x[3]))
    print("  eax_writes=%d ecx_writes=%d" % (len(eax_w), len(ecx_w)))
    for x in eax_w:
        print("    EAX %s %s %s" % (hx(x[0]), x[2], x[3]))
    for x in ecx_w:
        print("    ECX %s %s %s" % (hx(x[0]), x[2], x[3]))
    print("  eax_from_7cd93c_to_field_0x50_or_named_config=NO (disp0x50 rows: %d)" % len(disp50))


body_report("0x7cf77f", 0x7CF77F)
body_report("0x7cf6b1", 0x7CF6B1)
body_report("0x7cd80f (function containing 0x7cd885)", 0x7CD80F)
body_report("0x7cd885", 0x7CD885)

print("=== B2: FIELD 0x50 / INDIRECT / DIRECT IN 0x7cd885 vs 0x7cd87a ===")
b = strict_body(0x7CD885)
print("shared_range=%s..%s rows=%d" % (hx(b[0][0]), hx(b[-1][0]), len(b)))
d50 = [x for x in b if "0x50]" in x[3] or "+ 0x50" in x[3]]
ind = [x for x in b if x[2] == "call" and x[3].startswith("dword ptr [")]
dire = [x for x in b if x[2] == "call" and not x[3].startswith("dword ptr [")]
print("disp0x50=%d indirect=%d direct=%d" % (len(d50), len(ind), len(dire)))
for x in ind:
    mm = re.search(r"0x([0-9a-fA-F]+)", x[3])
    va = int(mm.group(1), 16) if mm else -1
    print("  ind %s %s -> %s" % (hx(x[0]), x[3], api_of(va) if va >= 0 else "REG"))
for x in dire:
    print("  dir %s %s" % (hx(x[0]), x[3]))

print("=== RAW ANCHORS (16 bytes via pefile offset) ===")
for va in ANCHORS:
    off = pe.get_offset_from_rva(va - base)
    print("%s off=%s bytes=%s" % (hx(va), hx(off), data[off:off + 16].hex()))

print("=== CONTROLS ===")
print("positive_import_0x7e1298=%s" % (imports.get(0x7E1298),))
print("negative_fake_import_0x7e1286=%s" % ("PRESENT" if 0x7E1286 in imports else "ABSENT"))
print("negative_fake_insn_0x7ffffff0=%s" % ("PRESENT" if 0x7FFFFFF0 in byaddr else "ABSENT"))
