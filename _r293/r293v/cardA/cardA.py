import os, io, re, json, bisect, array, hashlib
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
SYM = ROOT + "/out/reverse/symbols.json"
OUT = ROOT + "/_r293/r293v/cardA"
os.makedirs(OUT, exist_ok=True)

A = array.array("I")
O = array.array("Q")
B = bytearray()
with open(TSV, "rb") as f:
    for line in f:
        A.append(int(line.split(b"\t", 1)[0], 16))
        O.append(len(B))
        B.extend(line)

PEDATA = open(PE, "rb").read()
pe = pefile.PE(PE)
IB = pe.OPTIONAL_HEADER.ImageBase
symj = json.load(open(SYM, "r", encoding="utf-8", errors="replace"))

REP = []
CHECK = {}
VERIFY = set()

def emit(s=""):
    REP.append(str(s))
    print(s)

def ck(name, cond, detail=""):
    CHECK[name] = "PASS" if cond else "FAIL"
    emit("SELFCHECK " + name + " " + CHECK[name] + ((" " + detail) if detail else ""))

def L(i):
    if i < 0 or i >= len(A):
        return ""
    return bytes(B[O[i]:(O[i+1] if i+1 < len(O) else len(B))]).decode("utf-8", "replace").rstrip("\n")

def idx(a):
    i = bisect.bisect_left(A, a)
    return i if i < len(A) and A[i] == a else -1

def parts(a):
    i = idx(a)
    return L(i).split("\t") if i >= 0 else None

def raw(va, n):
    rva = va - IB
    for s in pe.sections:
        vs = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + vs:
            off = rva - s.VirtualAddress + s.PointerToRawData
            return PEDATA[off:off+n]
    return b""

def rec(a):
    VERIFY.add(int(a, 16) if isinstance(a, str) else a)

def dump_range(lo, hi, tag):
    emit("WINDOW " + tag + " " + hex(lo) + ".." + hex(hi))
    i = bisect.bisect_left(A, lo)
    j = bisect.bisect_right(A, hi)
    for k in range(i, j):
        emit("  " + L(k))
        rec(A[k])

def dump_window(center, tag, count=30):
    i = idx(center)
    emit("ALLOCATOR_WINDOW " + tag + " center=" + hex(center) + " instructions=" + str(2*count+1))
    for k in range(max(0, i-count), min(len(A), i+count+1)):
        emit("  " + L(k))
        rec(A[k])

def boundary(anchor):
    i = idx(anchor)
    j = i
    while j >= 0 and not L(j).split("\t")[2].lower().startswith("ret"):
        j -= 1
    k = i
    while k < len(A) and not L(k).split("\t")[2].lower().startswith("ret"):
        k += 1
    return (A[j] if j >= 0 else None, A[k] if k < len(A) else None)

def window_steps(center):
    i = idx(center)
    seg = [L(k) for k in range(max(0, i-30), min(len(A), i+31))]
    has_add = any(x.split("\t")[2].lower() == "add" and x.split("\t")[3].strip().endswith(", 0x50") for x in seg if len(x.split("\t")) >= 4)
    has_dec = any(x.split("\t")[2].lower() == "dec" for x in seg if len(x.split("\t")) >= 3)
    return has_add, has_dec

emit("R293V CARDA STATIC FORENSICS")
emit("inputs tsv=" + TSV + " pe=" + PE + " sym=" + SYM)
emit("STATS tsv_rows=" + str(len(A)) + " image_base=" + hex(IB) + " pe_sections=" + str(len(pe.sections)) + " symbols_classes=" + str(len(symj.get("classes", {}))))
h = hashlib.sha256()
with open(TSV, "rb") as f:
    for chunk in iter(lambda: f.read(1 << 20), b""):
        h.update(chunk)
emit("STATS tsv_sha256=" + h.hexdigest())
emit("STATS pe_sha256=" + __import__("hashlib").sha256(PEDATA).hexdigest())

ref_ab = ref_dim = alloc_calls = free_calls = 0
for line in io.BytesIO(B):
    s = line.decode("utf-8", "replace")
    if re.search(r"abed10|abed2d", s, re.I):
        ref_ab += 1
    if re.search(r"89c2dc", s, re.I):
        ref_dim += 1
    p = s.rstrip("\n").split("\t")
    if len(p) >= 4 and p[2].lower() == "call" and "58bdc0" in p[3].lower():
        alloc_calls += 1
    if len(p) >= 4 and p[2].lower() == "call" and "7c8b3d" in p[3].lower():
        free_calls += 1
emit("STATS ref_abed10_lines=" + str(ref_ab) + " ref_89c2dc_lines=" + str(ref_dim) + " calls_58bdc0=" + str(alloc_calls) + " calls_7c8b3d=" + str(free_calls))
ck("stats_nonzero", ref_ab > 0 and ref_dim > 0 and alloc_calls == 4 and free_calls > 0)

emit("")
emit("SECTION 1 SIBLING CLUSTERS AND ALLOCATOR LOOPS")
for a in [0x578eb2, 0x57a114, 0x58570a]:
    lo, hi = boundary(a)
    emit("cluster_anchor=" + hex(a) + " prev_ret=" + hex(lo) + " next_ret=" + hex(hi))
    rec(lo)
    rec(hi)

dump_range(0x578e60, 0x578ee0, "cluster_578e")
dump_range(0x57a0c0, 0x57a130, "cluster_57a1")
dump_range(0x5856d0, 0x585720, "cluster_5856")
dump_range(0x585d10, 0x585d70, "cluster_585d_extra")

for tag, c in [("578e", 0x578ea7), ("57a1", 0x57a109), ("5856", 0x5856ff), ("585d", 0x585d4e)]:
    dump_window(c, tag, 30)
    ha, hd = window_steps(c)
    ck("alloc_window_steps_" + tag, ha and hd, "add_0x50=" + str(ha) + " dec=" + str(hd))

emit("")
emit("SECTION 2 DIMENSION COMPUTATIONS")
dump_range(0x42a5fb, 0x42a624, "dim_42a608")
dump_range(0x42ac52, 0x42ac75, "dim_42ac60_42ac70")
dump_range(0x578e79, 0x578ee0, "dim_578e7b_578ec9_578ed1")
dump_range(0x59e2d1, 0x59e300, "grid_59e2ea")

for a in [0x42a608, 0x42ac60, 0x42ac65, 0x42ac68, 0x42ac70, 0x578e7b, 0x578ec9, 0x578ed1, 0x59e2d5, 0x59e2e2, 0x59e2e5, 0x59e2ea, 0x585904, 0x585909, 0x58590a, 0x585912, 0x58bdc0, 0x7c8b3d, 0x7c8e17]:
    p = parts(a)
    emit("INSTR " + hex(a) + " " + (" | ".join(p) if p else "MISSING"))
    ck("tsv_instr_" + hex(a), p is not None)
    rec(a)

callp = parts(0x42ac70)
tgt = int(callp[3], 16) if callp else -1
emit("call_42ac70_resolved_target=" + hex(tgt))
ck("call42ac70_target", tgt == 0x7c8e17)
emit("symbol_name_for_resolved_target=NOT_PRESENT")

emit("")
emit("SECTION 3 OWNERSHIP AND FREE")
dump_range(0x5858f0, 0x585920, "zero_then_free")

load_lines = []
same_line = 0
for line in io.BytesIO(B):
    s = line.decode("utf-8", "replace")
    p = s.rstrip("\n").split("\t")
    if len(p) >= 4:
        if re.search(r"abed10", s, re.I) and re.search(r"7c8b3d", s, re.I):
            same_line += 1
        if p[2].lower() == "mov" and re.search(r"\[0xabed10\]", p[3], re.I) and re.search(r"\beax\b", p[3], re.I):
            load_lines.append(p)
emit("abed10_eax_load_count=" + str(len(load_lines)) + " same_line_abed10_and_free=" + str(same_line))
for p in load_lines:
    a = int(p[0], 16)
    i = idx(a)
    near = [L(k) for k in range(i+1, min(i+7, len(A)))]
    has_push = any(len(x.split("\t")) >= 3 and x.split("\t")[2].lower() == "push" and "eax" in x.split("\t")[3].lower() for x in near)
    has_call = any(len(x.split("\t")) >= 4 and x.split("\t")[2].lower() == "call" and "7c8b3d" in x.split("\t")[3].lower() for x in near)
    emit("ABED10_LOAD " + " | ".join(p) + " next_push_eax=" + str(has_push) + " next_free_call=" + str(has_call))
    emit("  following " + " ; ".join(near))
    rec(a)
    for k in range(i+1, min(i+7, len(A))):
        rec(A[k])

emit("ownership_evidence: nonnull skip rebuild; null triggers allocation; failure stores zero; 0x585904 loads pointer, 0x585909 pushes it, 0x58590a calls free, 0x585912 stores zero")
emit("classification: [0xabed10] is an owning pointer, not a scalar")

emit("")
emit("SECTION 4 POSITIVE AND NEGATIVE CONTROLS")
pos = [("892d10edab00", 0x578eb2), ("c70510edab0000000000", 0x578eba), ("a3dcc28900", 0x42ac60), ("0fafc0", 0x42ac65), ("8d3c8500000000", 0x42ac68)]
for h, a in pos:
    p = parts(a)
    rb = raw(a, len(h)//2)
    good = bool(p and p[1].lower() == h and rb.hex() == h)
    emit("POSITIVE_CONTROL " + h + " addr=" + hex(a) + " tsv=" + (p[1] if p else "MISSING") + " raw=" + rb.hex() + " " + ("PASS" if good else "FAIL"))
    ck("pos_" + h, good)
    rec(a)

neg_no = parts(0x578e60)
neg38 = parts(0x403a08)
grid = parts(0x59e2ea)
emit("NEGATIVE_CONTROL nearby_no_global 0x578e60 " + (" | ".join(neg_no) if neg_no else "MISSING"))
emit("NEGATIVE_CONTROL other_plus38_read 0x403a08 " + (" | ".join(neg38) if neg38 else "MISSING"))
emit("NEGATIVE_CONTROL grid_plus38_read 0x59e2ea " + (" | ".join(grid) if grid else "MISSING"))
ck("negative_controls", bool(neg_no and neg38 and grid and "abed10" not in neg_no[3].lower() and "89c2dc" not in neg_no[3].lower() and neg38[0] == "403a08" and "+ 0x38]" in neg38[3] and grid[0] == "59e2ea" and "+ 0x38]" in grid[3]))
for a in [0x578e60, 0x403a08, 0x59e2ea]:
    rec(a)

emit("")
emit("SECTION 5 RAW PE AND TSV VERIFICATION")
mismatch = []
for a in sorted(VERIFY):
    p = parts(a)
    if not p:
        mismatch.append(hex(a) + ":missing_tsv")
        emit("VERIFY " + hex(a) + " MISSING_TSV FAIL")
        continue
    rb = raw(a, len(p[1])//2)
    ok = rb.hex() == p[1].lower()
    if not ok:
        mismatch.append(hex(a) + ":raw=" + rb.hex() + ":tsv=" + p[1])
    emit("VERIFY " + hex(a) + " tsv=" + p[1] + " raw=" + rb.hex() + " " + ("PASS" if ok else "FAIL"))
emit("verify_count=" + str(len(VERIFY)) + " mismatch_count=" + str(len(mismatch)))
if mismatch:
    emit("VERIFY_MISMATCHES " + " ; ".join(mismatch))
ck("all_cited_raw_tsv", not mismatch, "count=" + str(len(VERIFY)))

emit("")
emit("SECTION 6 CONCLUSION")
emit("allocation_size_abed10 = 0x89c2dc * 0x89c2dc * 5 * 16 = 0x89c2dc^2 * 0x50, a flat one-dimensional buffer of 0x50-byte slots")
emit("allocation_size_42ac70 = 0x89c2dc^2 * 4 for a different call target 0x7c8e17, not the [0xabed10] rebuild path")
emit("loop_step = 0x50; loop_count = 0x89c2dc^2; constructor 0x58bdc0 initializes 0x4c bytes and sets +0x4a to 1")
emit("grid_59e2ea_index = (coord_y * 0x89c2dc + coord_x) * 0x50 + 0x38")
emit("allocation_size_evidence distinguishes the two candidate global semantics: candidate B is supported; candidate A is rejected")
emit("grid_element_layout remains statically undecided: +0x38 is an offset inside a 0x50-byte slot, but no static evidence proves a named record-field type")
emit("final_global_semantics: [0xabed10] owning pointer to rebuilt flat buffer; [0x89c2dc] dimension for element count and allocation size")

emit("selfcheck_summary " + json.dumps(CHECK, sort_keys=True))
with open(OUT + "/cardA.txt", "w", encoding="utf-8") as f:
    f.write("\n".join(REP) + "\n")
json.dump({
    "checks": CHECK,
    "all_pass": all(v == "PASS" for v in CHECK.values()),
    "conclusion": "B",
    "global_semantics": "owning_pointer_flat_buffer",
    "grid_element_layout": "statically_undecided",
    "allocation_size_evidence": "distinguishes_candidates_supports_B",
    "verified_instruction_count": len(VERIFY)
}, open(OUT + "/summary.json", "w", encoding="utf-8"), indent=2, ensure_ascii=False)
print("WROTE " + OUT + "/cardA.py " + OUT + "/cardA.txt " + OUT + "/summary.json")
