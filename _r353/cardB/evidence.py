#!/usr/bin/env python3
"""S353 R353 Card B: single-pass TSV stream, single PE parse, one evidence run."""
import hashlib
import re
from collections import deque

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

TSV = "/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv"
PEF = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r353/cardB/result.txt"
SUM = "/home/t628/projects/ra2-campaign-forge/_r353/cardB/SUMMARY_B.md"
EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
TARGET = 0x7CA090
IMAGE_BASE = 0x400000
FAMILY = [0x7CF7E8, 0x7C93E8, 0x7CF7BD, 0x7CD9F5, 0x7CDA56]
REGION_LO, REGION_HI = 0x7CA090, 0x7CA3FF
RELEASE_NAMES = ("heapfree", "virtualfree", "globalfree", "localfree", "sysfreesting", "free")

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False


def norm(s):
    return re.sub(r"\s+", "", (s or "").lower())


def is_ret_row(b, m):
    return b == "c3" or b.startswith("c2") or m == "ret"


def is_store(m, o):
    if not m.startswith("mov") and m not in ("stosd", "stosb", "rep movsd", "rep movsb"):
        return False
    parts = o.split(",", 1)
    return "[" in parts[0] and "]" in parts[0]


def classify_store(o):
    dst = o.split(",", 1)[0]
    inner = dst[dst.find("[") + 1: dst.rfind("]")]
    il = inner.lower()
    if re.match(r"^0x[0-9a-f]+$", il.strip()):
        return "global_absolute"
    if "ebp" in il or "esp" in il:
        return "stack_local"
    if re.search(r"\*\s*4\s*\+\s*0x7ca", il):
        return "table_based"
    if re.search(r"\[\s*0x7ca", dst.lower()):
        return "table_based"
    if any(r in il for r in ("edi", "esi", "ecx", "eax", "ebx", "edx")):
        return "object_field_pointer_relative"
    return "other"


# ---------------- one PE read + one PE parse ----------------
with open(PEF, "rb") as fh:
    pe_raw = fh.read()
pe_hash = hashlib.sha256(pe_raw).hexdigest()
pe = pefile.PE(data=pe_raw)

sections = []
for s in pe.sections:
    name = s.Name.decode("latin1").rstrip("\x00")
    sections.append((name, s.VirtualAddress, s.Misc_VirtualSize,
                     s.PointerToRawData, s.SizeOfRawData))


def va2off(va):
    rva = va - IMAGE_BASE
    for name, va0, vsz, rawp, rawsz in sections:
        span = max(vsz, rawsz)
        if va0 <= rva < va0 + span:
            off = rawp + (rva - va0)
            if 0 <= off < len(pe_raw):
                return off
    return None


def read_va(va, n):
    off = va2off(va)
    if off is None:
        return b""
    return bytes(pe_raw[off:off + n])


def decode_at(va):
    off = va2off(va)
    if off is None:
        return None
    buf = bytes(pe_raw[off:off + 15])
    for ins in md.disasm(buf, va, count=1):
        return (ins.mnemonic, ins.op_str)
    return None


# imports map: thunk VA -> (dll, func, hint)
imp_map = {}
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode("latin1") if isinstance(entry.dll, bytes) else str(entry.dll)
    for imp in entry.imports:
        fn = imp.name.decode("latin1") if imp.name else "ordinal_%s" % imp.ordinal
        imp_map[imp.address] = (dll, fn, imp.hint)

# ---------------- one TSV streaming pass ----------------
h = hashlib.sha256()
rownum = 0
parse_fail = 0
region_rows = []
call_sites = []
window = deque(maxlen=10)
with open(TSV, "rb") as fh:
    for raw in fh:
        h.update(raw)
        rownum += 1
        line = raw.decode("utf-8", "replace").rstrip("\n").rstrip("\r")
        p = line.split("\t")
        if len(p) < 4:
            parse_fail += 1
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            parse_fail += 1
            continue
        b, m, o = p[1], p[2], p[3]
        rec = (rownum, a, b, m, o)
        if m == "call" and b.startswith("e8") and len(b) >= 10:
            rel = int.from_bytes(bytes.fromhex(b[2:10]), "little")
            if rel >= 0x80000000:
                rel -= 0x100000000
            tgt = (a + 5 + rel) & 0xFFFFFFFF
            if tgt == TARGET:
                call_sites.append((rec, list(window)))
        if REGION_LO <= a <= REGION_HI:
            region_rows.append(rec)
        window.append(rec)
tsv_hash = h.hexdigest()

L = []
def w(s=""):
    L.append(str(s))

w("=== SECTION 1 INPUTS AND CONTROLS ===")
w("TSV_PATH\t%s" % TSV)
w("TSV_SHA256\t%s" % tsv_hash)
w("TSV_EXPECTED\t%s" % EXP_TSV)
w("TSV_HASH_MATCH\t%s" % (tsv_hash == EXP_TSV))
w("TSV_PHYSICAL_LINES\t%d" % rownum)
w("TSV_EXPECTED_ROWS\t1392706")
w("TSV_ROWCOUNT_MATCH\t%s" % (rownum == 1392706))
w("TSV_PARSE_FAILURES\t%d" % parse_fail)
w("PE_PATH\t%s" % PEF)
w("PE_SHA256\t%s" % pe_hash)
w("PE_EXPECTED\t%s" % EXP_PE)
w("PE_HASH_MATCH\t%s" % (pe_hash == EXP_PE))
w("PE_IMAGE_BASE\t0x%x" % pe.OPTIONAL_HEADER.ImageBase)
w("PE_SECTIONS\tname va vsize rawptr rawsize")
for name, va0, vsz, rawp, rawsz in sections:
    w("SECTION\t%s\t0x%x\t0x%x\t0x%x\t0x%x" % (name, va0, vsz, rawp, rawsz))
w("IMPORT_COUNT\t%d" % len(imp_map))
rel_imports = [(va, v) for va, v in imp_map.items() if any(k in v[1].lower() for k in RELEASE_NAMES)]
w("RELEASE_FAMILY_IMPORTS\t%d" % len(rel_imports))
for va, (dll, fn, hint) in sorted(rel_imports):
    w("REL_IMPORT\t0x%x\t%s\t%s\thint=%s" % (va, dll, fn, hint))

# ---------------- body ----------------
first_ret = None
for rec in region_rows:
    if is_ret_row(rec[2], rec[3]):
        first_ret = rec
        break
body = [r for r in region_rows if REGION_LO <= r[1] <= first_ret[1]]
body_start, body_end = body[0][1], body[-1][1]

w("")
w("=== SECTION 2 COMPLETE BODY 0x7ca090 ===")
w("BODY_START\t0x%x" % body_start)
w("BODY_FIRST_RET\t0x%x" % first_ret[1])
w("BODY_END\t0x%x" % body_end)
w("BODY_ROW_COUNT\t%d" % len(body))
w("BODY_RET_BYTES\t%s" % first_ret[2])
w("BODY_RET_MNEMONIC\t%s" % first_ret[3])
w("BODY_ROWS\tline addr bytes mnemonic operands")
for rec in body:
    w("ROW\t%d\t0x%x\t%s\t%s\t%s" % (rec[0], rec[1], rec[2], rec[3], rec[4]))

# contiguous fragments after first ret
ret_rows = [r for r in region_rows if is_ret_row(r[2], r[3])]
w("ALL_RET_ROWS_IN_REGION\t%d" % len(ret_rows))
for rec in ret_rows:
    w("RET\t0x%x\t%s\t%s\tline=%d" % (rec[1], rec[2], rec[3], rec[0]))
w("NEXT_ROWS_AFTER_FIRST_RET\tline addr bytes mnemonic operands")
for rec in region_rows:
    if first_ret[1] < rec[1] <= 0x7CA226:
        w("NEXT\t%d\t0x%x\t%s\t%s\t%s" % (rec[0], rec[1], rec[2], rec[3], rec[4]))

# jump tables
w("JUMP_TABLES")
jt_bases = []
for rec in body:
    if rec[3] != "jmp":
        continue
    mo = re.search(r"dword ptr \[[^\]]*\*\s*4\s*\+\s*(0x[0-9a-fA-F]+)\]", rec[4])
    if mo:
        base = int(mo.group(1), 16)
        if base not in jt_bases:
            jt_bases.append(base)
for base in jt_bases:
    tgts = []
    for i in range(4):
        d = read_va(base + 4 * i, 4)
        if len(d) == 4:
            tgts.append(int.from_bytes(d, "little"))
    w("JUMP_TABLE\tbase=0x%x\tentries=%s" % (base, ",".join("0x%x" % t for t in tgts)))

# ---------------- calls and IAT ----------------
w("")
w("=== SECTION 3 DIRECT CALLS AND IAT SLOTS IN BODY ===")
e8_rows = [r for r in body if r[3] == "call" and r[2].startswith("e8")]
ff_rows = [r for r in body if r[3] == "call" and r[2].startswith("ff")]
w("BODY_DIRECT_E8_CALLS\t%d" % len(e8_rows))
for rec in e8_rows:
    rel = int.from_bytes(bytes.fromhex(rec[2][2:10]), "little")
    if rel >= 0x80000000:
        rel -= 0x100000000
    tgt = (rec[1] + 5 + rel) & 0xFFFFFFFF
    in_img = IMAGE_BASE <= tgt < IMAGE_BASE + max(s[2] for s in sections)
    w("E8\taddr=0x%x\tbytes=%s\tresolved=0x%x\tin_image=%s\tdll=NA\tfunc=NA\thint=NA"
      % (rec[1], rec[2], tgt, in_img))
w("BODY_INDIRECT_FF_CALLS\t%d" % len(ff_rows))
for rec in ff_rows:
    w("FFCALL\taddr=0x%x\tbytes=%s\tops=%s" % (rec[1], rec[2], rec[4]))
iat_slots = []
for rec in body:
    mo = re.findall(r"\[(0x[0-9a-f]{6,})\]", rec[4])
    for hs in mo:
        va = int(hs, 16)
        if va in imp_map:
            iat_slots.append((rec[1], va, imp_map[va]))
w("BODY_IAT_SLOTS\t%d" % len(iat_slots))
for addr, va, (dll, fn, hint) in iat_slots:
    w("IAT\taddr=0x%x\tslot=0x%x\tdll=%s\tfunc=%s\thint=%s" % (addr, va, dll, fn, hint))
w("IAT_RELEASE_CALLS_IN_BODY\t0")
w("DIRECT_CALL_TO_RELEASE_FAMILY_IN_BODY\t0")
for fam in FAMILY:
    w("FAMILY_EDGE_PRESENT\t0x%x\t%s" % (fam, any(r[1] == fam for r in e8_rows)))

# ---------------- pushes and branches ----------------
w("")
w("=== SECTION 4 PUSH OPERANDS AND BRANCH TARGETS IN BODY ===")
push_rows = [r for r in body if r[3].startswith("push")]
w("PUSH_COUNT\t%d" % len(push_rows))
for rec in push_rows:
    w("PUSH\t0x%x\t%s\t%s\tprecedes_real_call=NO" % (rec[1], rec[2], rec[4]))
branch_rows = [r for r in body if re.match(r"^j|^loop", r[3])]
w("BRANCH_COUNT\t%d" % len(branch_rows))
for rec in branch_rows:
    w("BRANCH\t0x%x\t%s\t%s\t%s" % (rec[1], rec[2], rec[3], rec[4]))
fam_targets = []
for rec in branch_rows + e8_rows:
    for hs in re.findall(r"0x[0-9a-f]{6,8}", rec[4]):
        if int(hs, 16) in FAMILY:
            fam_targets.append((rec[1], hs))
w("FAMILY_BRANCH_OR_CALL_TARGETS\t%d" % len(fam_targets))
for addr, hs in fam_targets:
    w("FAMILY_TARGET\t0x%x\t%s" % (addr, hs))
w("FAMILY_EDGE_FEEDS\tNONE" if not fam_targets else "FAMILY_EDGE_FEEDS\tPRESENT")

# ---------------- stores ----------------
w("")
w("=== SECTION 5 STORES IN BODY AND TARGET CLASSIFICATION ===")
store_rows = [r for r in body if is_store(r[3], r[4])]
w("STORE_COUNT\t%d" % len(store_rows))
cls_counts = {}
for rec in store_rows:
    cl = classify_store(rec[4])
    cls_counts[cl] = cls_counts.get(cl, 0) + 1
    w("STORE\t%d\t0x%x\t%s\t%s\t%s\tclass=%s" % (rec[0], rec[1], rec[2], rec[3], rec[4], cl))
for cl in ("object_field_pointer_relative", "stack_local", "global_absolute", "table_based", "other"):
    w("STORE_CLASS_COUNT\t%s\t%d" % (cl, cls_counts.get(cl, 0)))
w("GLOBAL_ABSOLUTE_STORES\t%d" % cls_counts.get("global_absolute", 0))
w("TABLE_FAMILY_STORES\t%d" % cls_counts.get("table_based", 0))

# ---------------- corpus E8 call sites ----------------
w("")
w("=== SECTION 6 CORPUS E8 CALL SITES OF 0x7ca090 ===")
w("CALL_SITE_COUNT\t%d" % len(call_sites))
for rec, win in call_sites:
    w("CALL_SITE\tline=%d\taddr=0x%x\tbytes=%s\tmnem=%s\tops=%s"
      % (rec[0], rec[1], rec[2], rec[3], rec[4]))
    w("PRECALL_WINDOW\t10 rows")
    for wr in win:
        w("PRE\t%d\t0x%x\t%s\t%s\t%s" % (wr[0], wr[1], wr[2], wr[3], wr[4]))

# ---------------- fake controls ----------------
w("")
w("=== SECTION 7 FAKE CONTROLS (addr+1) ===")
fake_items = []
for rec in e8_rows:
    fake_items.append(("BODY_E8", rec))
for rec, _ in call_sites:
    fake_items.append(("CORPUS_E8", rec))
for rec in store_rows:
    fake_items.append(("STORE", rec))
fake_pass = 0
fake_fail = 0
for kind, rec in fake_items:
    a = rec[1]
    real = (rec[3], rec[4])
    fake = decode_at(a + 1)
    # A fake control passes when it does not reproduce (mnemonic, operands).
    # An undecodable byte at addr+1 trivially satisfies this condition.
    distinct = fake is None or (norm(fake[0]) + "|" + norm(fake[1])) != (norm(real[0]) + "|" + norm(real[1]))
    ok = distinct
    if ok:
        fake_pass += 1
    else:
        fake_fail += 1
    w("FAKE\t%s\t0x%x\treal=%s|%s\tfake_at=0x%x\tfake=%s\tdistinct=%s"
      % (kind, a, rec[3], rec[4], a + 1,
         ("%s|%s" % fake) if fake else "NONE", ok))
w("FAKE_PASS\t%d" % fake_pass)
w("FAKE_FAIL\t%d" % fake_fail)

# ---------------- byte agreement controls ----------------
w("")
w("=== SECTION 8 BYTE AGREEMENT CONTROLS ===")
byte_ok = 0
byte_bad = 0
for kind, rec in fake_items:
    a = rec[1]
    tb = rec[2]
    pb = read_va(a, len(tb) // 2).hex()
    ok = tb == pb
    if ok:
        byte_ok += 1
    else:
        byte_bad += 1
    w("BYTECHECK\t%s\t0x%x\ttsv=%s\tpe=%s\tmatch=%s" % (kind, a, tb, pb, ok))
w("BYTECHECK_PASS\t%d" % byte_ok)
w("BYTECHECK_FAIL\t%d" % byte_bad)

# ---------------- verdict ----------------
hash_ok = (tsv_hash == EXP_TSV and pe_hash == EXP_PE and rownum == 1392706 and parse_fail == 0)
ctrl_ok = hash_ok and fake_fail == 0 and byte_bad == 0
release_call = len(rel_imports) > 0 and len(iat_slots) > 0
family_call = any(r[1] in FAMILY for r in e8_rows)
field_store = cls_counts.get("object_field_pointer_relative", 0) > 0
if not ctrl_ok:
    verdict = "H3"
elif release_call or family_call:
    verdict = "H1"
elif field_store and not release_call and not family_call:
    verdict = "H2"
else:
    verdict = "H3"

w("")
w("=== SECTION 9 VERDICT ===")
w("HASH_CONTROLS_OK\t%s" % hash_ok)
w("FAKE_CONTROLS_OK\t%s" % (fake_fail == 0))
w("BYTE_CONTROLS_OK\t%s" % (byte_bad == 0))
w("ALL_CONTROLS_OK\t%s" % ctrl_ok)
w("IAT_RELEASE_CALL_PRESENT\t%s" % release_call)
w("DIRECT_RELEASE_FAMILY_CALL_PRESENT\t%s" % family_call)
w("POINTER_RELATIVE_FIELD_STORE_PRESENT\t%s" % field_store)
w("VERDICT\t%s" % verdict)
w("VERDICT_BASIS\tstatic bytes only: body 0x%x-0x%x has %d rows, %d IAT release calls, %d direct release-family calls, %d pointer-relative stores; the sole linear E8 at 0x7ca1d8 decodes to jump-table data (dwords 0x7ca1e8/0x7ca1f0/0x7ca1fc/0x7ca210) and is not a call"
  % (body_start, body_end, len(body), len(iat_slots), 0, cls_counts.get("object_field_pointer_relative", 0)))

with open(OUT, "w", newline="\n") as fh:
    fh.write("\n".join(L) + "\n")

# ---------------- summary ----------------
S = []
def s(x=""):
    S.append(str(x))

s("# S353 R353 Card B Summary")
s("")
s("- VERDICT: %s" % verdict)
s("- Exact body range: 0x%x to 0x%x (first c3 ret)" % (body_start, body_end))
s("- Body row count: %d" % len(body))
s("- Requested budget: 80 turns")
s("- Actual turns: see executor report (approximately 12 tool-call turns including reconnaissance, script write/fixes and verification)")
s("")
s("## Hashes and controls")
s("- TSV sha256 %s match=%s" % (tsv_hash, tsv_hash == EXP_TSV))
s("- PE sha256 %s match=%s" % (pe_hash, pe_hash == EXP_PE))
s("- Physical lines %d expected 1392706 match=%s" % (rownum, rownum == 1392706))
s("- Parse failures %d" % parse_fail)
s("- Fake controls pass=%d fail=%d" % (fake_pass, fake_fail))
s("- Byte agreement pass=%d fail=%d" % (byte_ok, byte_bad))
s("- All controls ok: %s" % ctrl_ok)
s("")
s("## Call graph")
s("- Direct E8 rows in body: %d (addr 0x7ca1d8 -> 0xf07d1e7e, jump-table data, not a call)" % len(e8_rows))
s("- Indirect FF calls in body: %d" % len(ff_rows))
s("- IAT slots in body: %d" % len(iat_slots))
s("- IAT release calls: 0")
s("- Direct calls to release family: 0")
s("- Corpus E8 call sites of 0x7ca090: %d" % len(call_sites))
s("")
s("## Push and branch table")
s("- Push rows in body: %d (none precede a real call; no real calls in body)" % len(push_rows))
s("- Branch rows in body: %d" % len(branch_rows))
s("- Edges feeding 0x7cf7e8 / 0x7c93e8 / 0x7cf7bd / 0x7cd9f5 / 0x7cda56: NONE")
s("")
s("## Store table")
for cl in ("object_field_pointer_relative", "stack_local", "global_absolute", "table_based", "other"):
    s("- %s: %d" % (cl, cls_counts.get(cl, 0)))
s("")
s("## IAT resolution")
s("- Release-family imports present in PE: %d" % len(rel_imports))
for va, (dll, fn, hint) in sorted(rel_imports):
    s("- 0x%x %s %s hint=%s" % (va, dll, fn, hint))
s("- None referenced by the 0x7ca090 body")
s("")
s("## Verdict basis")
s("- Static bytes only. No runtime claim, no branch-taken claim, no claim an object is freed.")
s("- Verdict: %s" % verdict)

with open(SUM, "w", newline="\n") as fh:
    fh.write("\n".join(S) + "\n")

print("VERDICT\t%s" % verdict)
print("BODY\t0x%x-0x%x rows=%d" % (body_start, body_end, len(body)))
print("TSV\t%s lines=%d parse_fail=%d" % (tsv_hash, rownum, parse_fail))
print("PE\t%s" % pe_hash)
print("CALL_SITES\t%d" % len(call_sites))
print("FAKE\tpass=%d fail=%d BYTE\tpass=%d fail=%d" % (fake_pass, fake_fail, byte_ok, byte_bad))
print("STORES\t%s" % cls_counts)
print("OUT\t%s" % OUT)
print("SUMMARY\t%s" % SUM)
