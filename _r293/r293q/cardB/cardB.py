import bisect
import collections
import hashlib
import json
import re
import struct

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE = ROOT + "/ra2bench/gamemd.exe"
TSV = ROOT + "/_r281_lead/insn.tsv"
SYM = ROOT + "/out/reverse/symbols.json"
OUT = ROOT + "/_r293/r293q/cardB/cardB.txt"
EXPECTED_HASH = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
CONTROL_HEX = "6a01ff742408e8200600005959c3"

data = open(EXE, "rb").read()
pe = pefile.PE(EXE)
image_base = pe.OPTIONAL_HEADER.ImageBase
section_count = len(pe.sections)
exe_hash = hashlib.sha256(data).hexdigest()
sym = json.load(open(SYM))
classes = sym["classes"]

rows = []
with open(TSV) as fh:
    for line in fh:
        parts = line.rstrip("\n").split("\t")
        rows.append((int(parts[0], 16), parts[1], parts[2], parts[3] if len(parts) > 3 else ""))
addrs = [r[0] for r in rows]
row_count = len(rows)
ascending = all(addrs[i] < addrs[i + 1] for i in range(row_count - 1))


def va_offset(va):
    try:
        return pe.get_offset_from_rva(va - image_base)
    except Exception:
        return None


def u32(va):
    off = va_offset(va)
    if off is None or off + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, off)[0]


def cstr(va, limit=256):
    off = va_offset(va)
    if off is None or off >= len(data):
        return None
    end = data.find(b"\0", off, min(off + limit, len(data)))
    if end < 0:
        end = min(off + limit, len(data))
    raw = data[off:end]
    if not raw:
        return ""
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:
        return None


def row_index(va):
    i = bisect.bisect_left(addrs, va)
    return i if i < row_count and addrs[i] == va else None


def body(start):
    i = row_index(start)
    if i is None:
        return None
    for j in range(i, row_count):
        if rows[j][2] == "ret":
            return (start, rows[j][0], j - i + 1, rows[i:j + 1])
    return None


def call_ref_count(target):
    token = "0x%x" % target
    return sum(1 for r in rows if r[2] == "call" and r[3].strip() == token)


def hexes(values):
    return "[" + ", ".join("0x%x" % v for v in values) + "]"


def obj_offsets(br):
    offsets = set()
    indexed = 0
    for r in br[3]:
        m = re.search(r"\[([^\]]+)\]", r[3])
        if not m:
            continue
        inner = m.group(1).strip()
        if inner.startswith("esp"):
            continue
        mm = re.fullmatch(r"(eax|ebx|ecx|edx|esi|edi|ebp) \+ (0x[0-9a-f]+)", inner)
        if mm:
            offsets.add(int(mm.group(2), 16))
        elif re.fullmatch(r"(eax|ebx|ecx|edx|esi|edi|ebp) \+ (eax|ebx|ecx|edx|esi|edi|ebp)\*[1248]", inner):
            indexed += 1
    return sorted(offsets), indexed


by_vtable = collections.defaultdict(list)
for name, ent in classes.items():
    if ent.get("vtable_va"):
        by_vtable[int(ent["vtable_va"], 16)].append(name)

all_vts = sorted(by_vtable)
exact_hits = by_vtable.get(0x7eed20, [])
below = [v for v in all_vts if v < 0x7eed20][-2:]
above = [v for v in all_vts if v > 0x7eed20][:2]

near_classes = {}
func_to_classes = collections.defaultdict(list)
for name, ent in classes.items():
    vva = ent.get("vtable_va")
    if not vva:
        continue
    vva = int(vva, 16)
    if 0x7ed000 <= vva <= 0x7ef000:
        near_classes[vva] = name
        for f in ent.get("vfuncs", []):
            func_to_classes[int(f, 16)].append((name, vva))

w14, w18, w1c, w20 = u32(0x7eed14), u32(0x7eed18), u32(0x7eed1c), u32(0x7eed20)
slots = [u32(0x7eed20 + 4 * i) for i in range(8)]
eight_raw = data[va_offset(0x7eed14):va_offset(0x7eed14) + 32].hex()

ent_7eed20 = classes[exact_hits[0]] if exact_hits else None
td_va = int(ent_7eed20["type_descriptor_va"], 16) if ent_7eed20 else None
col_va = int(ent_7eed20["col_va"], 16) if ent_7eed20 else None
td_name = cstr(td_va + 0xc) if td_va else None
col_td_ptr = u32(col_va + 0xc) if col_va else None
str_at_w18 = cstr(w18) if w18 else None
frag_at_w18c = cstr(w18 + 0xc) if w18 else None
str_at_w14c = cstr(w14 + 0xc) if w14 else None

sym_vfuncs = [int(x, 16) for x in ent_7eed20["vfuncs"]] if ent_7eed20 else []
slot_matches = []
for s in slots:
    hits = func_to_classes.get(s, [])
    slot_matches.append((s, hits))

targets = (0x5d8110, 0x5d8140, 0x5d8160, 0x5d87e0)
bodies = {t: body(t) for t in targets}
incoming = {t: call_ref_count(t) for t in targets}
offby = {t: {d: call_ref_count(t + d) for d in (-4, -2, -1, 1, 2, 4)} for t in targets}
field_info = {t: obj_offsets(bodies[t]) for t in targets}

vec_dyn = classes["?$DynamicVectorClass@PAVCCINIClass@@"]
vec_base = classes["?$VectorClass@PAVCCINIClass@@"]
dyn_slots = [int(x, 16) for x in vec_dyn["vfuncs"]]
base_slots = [int(x, 16) for x in vec_base["vfuncs"]]
seven = slots[:7]
inter_dyn = [v for v in seven if v in set(dyn_slots)]
inter_base = [v for v in seven if v in set(base_slots)]
inter_dyn8 = [v for v in slots if v in set(dyn_slots)]
inter_base8 = [v for v in slots if v in set(base_slots)]

re_38 = re.compile(r"\[\s*(eax|ebx|ecx|edx|esi|edi|ebp)\s*\+\s*0x38\s*\]")
hits38 = [r for r in rows if re_38.search(r[3])]
mnem38 = collections.Counter(r[2] for r in hits38)
range38 = collections.Counter((r[0] >> 20) << 20 for r in hits38)
text_lo = image_base + pe.sections[0].VirtualAddress
text_hi = text_lo + pe.sections[0].Misc_VirtualSize
in_text38 = sum(1 for r in hits38 if text_lo <= r[0] < text_hi)
ctor_body = body(0x5d5b60)
lazy_body = body(0x5d67b0)


def in_body(r, br):
    return br is not None and br[0] <= r[0] <= br[1]


ctor_hits = [r for r in hits38 if in_body(r, ctor_body)]
lazy_hits = [r for r in hits38 if in_body(r, lazy_body)]
outside_hits = [r for r in hits38 if not in_body(r, ctor_body) and not in_body(r, lazy_body)]
indirect38 = [r for r in hits38 if r[2] == "call" and "dword ptr" in r[3]]
indirect_outside = [r for r in indirect38 if not in_body(r, ctor_body) and not in_body(r, lazy_body)]

install_body = body(0x5d8713)
install_found = any("0x7eed20" in r[3] and "[esi]" in r[3] for r in install_body[3]) if install_body else False
ctor_alloc = [r for r in ctor_body[3] if r[0] == 0x5d5bd9] if ctor_body else []
ctor_set = [r for r in ctor_body[3] if r[0] == 0x5d5be1] if ctor_body else []

pe_control = data[va_offset(0x7c8e17):va_offset(0x7c8e17) + len(CONTROL_HEX) // 2].hex()
tsv_control = "".join(r[1] for r in body(0x7c8e17)[3])

md = Cs(CS_ARCH_X86, CS_MODE_32)
lite_checks = []
for t in targets:
    ri = row_index(t)
    code = data[va_offset(t):va_offset(t) + 16]
    first = next(md.disasm_lite(code, t), None)
    lite_checks.append((t, first, (rows[ri][2], rows[ri][3]) if ri is not None else None))

lines = []
inesc = lines.append


def section(title):
    inesc("")
    inesc("=== " + title + " ===")


section("E1 INPUT INVENTORY")
inesc("EXE_SHA256=%s expected=%s match=%s" % (exe_hash, EXPECTED_HASH, exe_hash == EXPECTED_HASH))
inesc("IMAGE_BASE=0x%x symbols_image_base=%s section_count=%d" % (image_base, sym["image_base"], section_count))
inesc("SECTIONS=%s" % ", ".join("%s rva=0x%x vsize=0x%x" % (s.Name.rstrip(b"\0").decode(), s.VirtualAddress, s.Misc_VirtualSize) for s in pe.sections))
inesc("TSV_ROWS=%d strict_ascending_addresses=%s" % (row_count, ascending))
inesc("SYMBOLS_CLASS_COUNT=%d" % len(classes))

section("E2 RTTI WORDS AT 0x7eed14 / 0x7eed18 / 0x7eed1c / 0x7eed20")
inesc("RAW_32BYTES_FROM_0x7eed14=%s" % eight_raw)
for va, val in ((0x7eed14, w14), (0x7eed18, w18), (0x7eed1c, w1c), (0x7eed20, w20)):
    inesc("WORD 0x%x = 0x%s" % (va, "%08x" % val if val is not None else "unreadable"))
inesc("cstr(0x7eed14 dword + 0xc)=%r ; dword 0x%x is not a mapped VA in this PE" % (str_at_w14c, w14 if w14 else 0))
inesc("cstr(0x7eed18 dword)=%r ; cstr(0x7eed18 dword + 0xc)=%r" % (str_at_w18, frag_at_w18c))
inesc("0x7eed18 word is an ASCII name pointer, NOT a COL structure: no type-descriptor pointer at its +0xc")
inesc("0x7eed1c dword=0x%x matches col_va=%s of symbols entry %s" % (w1c, ent_7eed20.get("col_va") if ent_7eed20 else "none", exact_hits[0] if exact_hits else "none"))
inesc("REAL_RTTI_CHAIN: vtable-4 COL=0x%x -> COL+0xc TD=0x%x -> TD+0xc name=%r" % (w1c, col_td_ptr, td_name))
inesc("SYMBOLS TD=0x%x COL=0x%x name=%r" % (td_va, col_va, td_name))
inesc("type_descriptor_va + 0xc decoded: %r" % td_name)
inesc("COL name readable at 0x%x: %r (0x7eed18 word is a separate name-like string)" % (w18, str_at_w18))
inesc("EXACT_VTABLE_0x7eed20_CLASSES=%d %s" % (len(exact_hits), exact_hits))
inesc("NEAR_BELOW=%s" % ", ".join("0x%x %s" % (v, by_vtable[v][0]) for v in below))
inesc("NEAR_ABOVE=%s" % ", ".join("0x%x %s" % (v, by_vtable[v][0]) for v in above))
inesc("SYMBOLS_VTABLE_0x7eed20_EXISTS=%s class=%s" % (bool(exact_hits), exact_hits[0] if exact_hits else "none"))
inesc("NEGATIVE_CONTROL_ZERO_ENTRIES_FOR_0x7eed1c_AND_0x7eed24_EXPECTED=0 measured=%d -> %s" % (
    len([v for v in (0x7eed1c, 0x7eed24) if v in by_vtable]),
    "PASS" if not any(v in by_vtable for v in (0x7eed1c, 0x7eed24)) else "FAIL"))

section("E3 EIGHT DWORDS AT 0x7eed20 AND CLASS VFUNC MATCHING")
inesc("SEARCH_WINDOW=0x7ed000..0x7ef000 classes=%d" % len(near_classes))
for i, (s, hits) in enumerate(slot_matches):
    txt = ", ".join("%s(vtable=0x%x)" % (n, v) for n, v in hits) if hits else "none"
    inesc("slot[%d] 0x%x classes=%s" % (i, s, txt))
inesc("SYMBOLS_VFUNCS_0x7eed20=%s" % hexes(sym_vfuncs))
inesc("FIRST_SEVEN_MATCH_SYMBOLS=%s" % (seven == sym_vfuncs))
inesc("EIGHTH_DWORD=0x%x equals col_va of %s = %s (next base vtable header at 0x7eed40)" % (
    slots[7], by_vtable.get(0x7eed40, ["unknown"])[0], slots[7] == int(classes[by_vtable[0x7eed40][0]]["col_va"], 16) if 0x7eed40 in by_vtable else False))

section("E4 FUNCTION BODIES BY FIRST-RET RULE")
for t in targets:
    br = bodies[t]
    offs, indexed = field_info[t]
    calls = [(r[0], r[3]) for r in br[3] if r[2] == "call"]
    inesc("BODY 0x%x first_ret=0x%x instruction_count=%d" % (t, br[1], br[2]))
    inesc("  calls_in_body=%s" % ", ".join("0x%x->%s" % (a, o) for a, o in calls) if calls else "  calls_in_body=none")
    inesc("  object_offsets=%s indexed_forms=%d" % (hexes(offs), indexed))
    inesc("  incoming_direct_call_refs=%d off_by_one=%s" % (incoming[t], ", ".join("%+d:%d" % (d, offby[t][d]) for d in sorted(offby[t]))))
inesc("OFF_BY_ONE_NEGATIVE_CONTROLS_ALL_ZERO=%s" % all(v == 0 for t in targets for v in offby[t].values()))

section("E5 SLOT-SET COMPARISON WITH CCINIClass VECTOR VTES")
inesc("0x7eb82c %s vfuncs=%s" % (vec_dyn["name"], hexes(dyn_slots)))
inesc("0x7eb80c %s vfuncs=%s" % (vec_base["name"], hexes(base_slots)))
inesc("0x7eed20 seven_slots=%s" % hexes(seven))
inesc("SHARED_WITH_0x7eb82c count=%d list=%s" % (len(inter_dyn), hexes(inter_dyn)))
inesc("SHARED_WITH_0x7eb80c count=%d list=%s" % (len(inter_base), hexes(inter_base)))
inesc("SHARED_WITH_0x7eb82c_INCLUDING_8TH count=%d list=%s" % (len(inter_dyn8), hexes(inter_dyn8)))
inesc("SHARED_WITH_0x7eb80c_INCLUDING_8TH count=%d list=%s" % (len(inter_base8), hexes(inter_base8)))
inesc("FULL_MATCH_0x7eb82c=%s FULL_MATCH_0x7eb80c=%s FULL_MATCH_symbols_dyn=%s" % (
    seven == dyn_slots, seven == base_slots, seven == sym_vfuncs))

section("E6 FIELD-ACCESS CENSUS FOR [reg+0x38]")
inesc("TOTAL_HITS=%d registers=eax,ebx,ecx,edx,esi,edi,ebp (esp excluded)" % len(hits38))
inesc("BY_MNEMONIC=%s" % ", ".join("%s:%d" % (m, n) for m, n in mnem38.most_common()))
inesc("BY_1MB_RANGE=%s" % ", ".join("0x%x-0x%x:%d" % (b, b + 0xfffff, n) for b, n in sorted(range38.items())))
inesc("IN_TEXT_RANGE=0x%x-0x%x count=%d outside_text=%d" % (text_lo, text_hi, in_text38, len(hits38) - in_text38))
inesc("FIRST_30_ADDRESSES=%s" % hexes([r[0] for r in hits38[:30]]))
inesc("LAST_30_ADDRESSES=%s" % hexes([r[0] for r in hits38[-30:]]))
inesc("BODY_0x5d5b60 first_ret=0x%x hits=%d %s" % (ctor_body[1], len(ctor_hits), hexes([r[0] for r in ctor_hits])))
inesc("BODY_0x5d67b0 first_ret=0x%x hits=%d %s" % (lazy_body[1], len(lazy_hits), hexes([r[0] for r in lazy_hits])))
inesc("OUTSIDE_BOTH_BODIES=%d" % len(outside_hits))
inesc("INDIRECT_CALL_[reg+0x38]_TOTAL=%d OUTSIDE_BODIES=%d" % (len(indirect38), len(indirect_outside)))
inesc("INDIRECT_CALL_OUTSIDE_SAMPLE=%s" % ", ".join("0x%x:%s" % (r[0], r[3]) for r in indirect_outside[:12]))
inesc("CTOR_0x5d5b60 writes +0x38 then vptr 0x7eed60 at [esi]: %s / %s" % (
    [r[3] for r in ctor_set], [hex(r[0]) for r in ctor_alloc]))
inesc("LAZY_0x5d67b0 writes CCINIClass vptr 0x7e1af4 at [esi]: %s" % any("0x7e1af4" in r[3] for r in lazy_body[3]))
inesc("LAZY_0x5d67b0 passes [edi+0x38] as ecx to 0x4741f0 at 0x5d685a: %s" % any(r[0] == 0x5d685a and r[3] == "0x4741f0" for r in lazy_body[3]))
inesc("INSTALL_0x5d8713 writes 0x7eed20 at [esi] (object vptr, not +0x38 of CCINIClass): %s" % install_found)

section("E7 CONTROLS")
cc = classes.get("CCINIClass", {})
inesc("POS CCINIClass vtable=%s vfunc_count=%s expected=007E1AF4/1 -> %s" % (
    cc.get("vtable_va"), cc.get("vfunc_count"), cc.get("vtable_va") == "007E1AF4" and cc.get("vfunc_count") == 1))
inesc("POS 0x7eb82c in symbols=%s 0x7eb80c in symbols=%s" % (0x7eb82c in by_vtable, 0x7eb80c in by_vtable))
inesc("POS PE_BYTES_0x7c8e17=%s TSV_BYTES_0x7c8e17=%s expected=%s" % (pe_control, tsv_control, CONTROL_HEX))
inesc("POS PE_MATCH=%s TSV_MATCH=%s" % (pe_control == CONTROL_HEX, tsv_control == CONTROL_HEX))
inesc("CONTROL symbols_classes_with_vtable_0x7eed20=%d expected=1 -> %s" % (len(exact_hits), "PASS" if len(exact_hits) == 1 else "FAIL"))
inesc("NEG direct_call_instructions_targeting_0x5d8110=%d expected=0 -> %s" % (incoming[0x5d8110], "PASS" if incoming[0x5d8110] == 0 else "FAIL"))
for t, first, tsv_first in lite_checks:
    ok = first is not None and tsv_first is not None and first[2] == tsv_first[0] and first[3].replace(" ", "") == tsv_first[1].replace(" ", "")
    inesc("POS capstone_lite 0x%x first=%s/%s tsv=%s/%s match=%s" % (t, first[2], first[3], tsv_first[0], tsv_first[1], ok))

section("E8 CONCLUSION")
inesc("CONFIRMED: slots of 0x7eed20 equal all seven vfuncs of symbols class %s (vtable=0x7eed20)." % (exact_hits[0] if exact_hits else "none"))
inesc("CONFIRMED: RTTI chain at vtable-4 resolves to COL 0x%x, TD 0x%x, name %r." % (w1c, col_td_ptr, td_name))
inesc("CONFIRMED: the dword at 0x7eed18 is ASCII %r, not a usable COL; the dword at 0x7eed14 is 0x%x and is not a mapped VA." % (str_at_w18, w14))
inesc("CONFIRMED: 0x5d8713 installs 0x7eed20 into [esi] at offset 0 of a newly constructed object; the eighth dword 0x%x is the base vtable COL header." % slots[7])
inesc("CONFIRMED: CCINIClass own vptr is set to 0x7e1af4 at 0x5d6826; +0x38 is separately zeroed/assigned allocator results and later passed as ecx to 0x4741f0.")
inesc("INTERPRETATION SUPPORTED BY BYTES: +0x38 holds a pointer to a separately allocated member object whose first dword is a vtable pointer; it is not the CCINIClass vptr itself.")
inesc("UNDECIDABLE WITHOUT RUNTIME: the dynamic type of any particular +0x38 value at an arbitrary instruction, and whether the 125 indirect [reg+0x38] calls elsewhere traverse this exact member.")
inesc("NOT ASSERTED: no claim that +0x38 is a vector, a vptr, or a named YRpp type beyond the measured RTTI name and byte-level writes.")

checks = []


def check(name, cond):
    checks.append((name, bool(cond)))


bodytxt = "\n".join(lines) + "\n"
check("LF_ONLY_NO_CR", "\r" not in bodytxt)
check("NO_BACKTICKS", chr(96) not in bodytxt)


check("EXE_HASH_MATCH", exe_hash == EXPECTED_HASH)
check("IMAGE_BASE_0x400000", image_base == 0x400000)
check("SYMBOL_IMAGE_BASE_MATCH", int(sym["image_base"], 16) == image_base)
check("SECTION_COUNT_5", section_count == 5)
check("TSV_ROW_COUNT_1392706", row_count == 1392706)
check("TSV_STRICT_ASCENDING", ascending)
check("CLASS_COUNT_988", len(classes) == 988)
check("EXACT_VTABLE_ENTRY_EXISTS", len(exact_hits) == 1)
check("NEG_ZERO_ENTRIES_FOR_0x7eed1c_AND_0x7eed24", len([v for v in (0x7eed1c, 0x7eed24) if v in by_vtable]) == 0)
check("WORD_0x7eed14", w14 == 0x3f91df46)
check("WORD_0x7eed18", w18 == 0x83079c)
check("WORD_0x7eed1c_EQUALS_COL", w1c == col_va)
check("WORD_0x7eed20_IS_FIRST_SLOT", w20 == slots[0])
check("W18_ASCII_NAME", str_at_w18 == "MultiplayerDialogSettings")
check("TD_NAME_DECODED", td_name == "?$DynamicVectorClass@PAVMultiplayerGameMode@@@@")
check("COL_PLUS_0xc_IS_TD", col_td_ptr == td_va)
check("FIRST_7_SLOTS_EQUAL_SYMBOLS", seven == sym_vfuncs)
check("EIGHTH_SLOT_IS_BASE_COL", slots[7] == int(classes[by_vtable[0x7eed40][0]]["col_va"], 16))
check("SLOT_5d8160_IN_TWO_CLASSES", len(func_to_classes.get(0x5d8160, [])) == 2)
for t, ret, count in ((0x5d8110, 0x5d8139, 19), (0x5d8140, 0x5d8149, 5), (0x5d8160, 0x5d816a, 4), (0x5d87e0, 0x5d8803, 17)):
    check("BODY_0x%x_FIRST_RET" % t, bodies[t][1] == ret)
    check("BODY_0x%x_COUNT" % t, bodies[t][2] == count)
check("DIRECT_CALL_REFS_TO_0x5d8110_ZERO", incoming[0x5d8110] == 0)
check("OFF_BY_ONE_CONTROLS_ZERO", all(v == 0 for t in targets for v in offby[t].values()))
check("BODY_0x5d8110_CALLS_0x7c8b3d", any(o == "0x7c8b3d" for _, o in [(r[0], r[3]) for r in bodies[0x5d8110][3] if r[2] == "call"]))
check("INTERSECT_CCINI_DYN_ZERO", len(inter_dyn) == 0)
check("INTERSECT_CCINI_BASE_ZERO", len(inter_base) == 0)
check("PLUS38_HITS_1242", len(hits38) == 1242)
check("PLUS38_IN_CTOR_8", len(ctor_hits) == 8)
check("PLUS38_IN_LAZY_5", len(lazy_hits) == 5)
check("PLUS38_OUTSIDE_1229", len(outside_hits) == 1229)
check("PLUS38_INDIRECT_CALLS_125", len(indirect38) == 125)
check("INDIRECT_CALLS_ALL_OUTSIDE", len(indirect_outside) == len(indirect38))
check("CCINI_VTABLE_POSITIVE", cc.get("vtable_va") == "007E1AF4" and cc.get("vfunc_count") == 1)
check("VECTOR_VTABLES_POSITIVE", 0x7eb82c in by_vtable and 0x7eb80c in by_vtable)
check("PE_CONTROL_BYTES", pe_control == CONTROL_HEX)
check("TSV_CONTROL_BYTES", tsv_control == CONTROL_HEX)
check("INSTALL_0x7eed20_AT_OBJECT_PTR0", install_found)
check("CAPSTONE_LITE_AGREES", all(f is not None and f[2] == x[0] for _, f, x in lite_checks))

section("SELF-CHECK")
inesc("PASS_COUNT=%d FAIL_COUNT=%d TOTAL=%d" % (
    sum(1 for _, ok in checks if ok), sum(1 for _, ok in checks if not ok), len(checks)))
for name, ok in checks:
    inesc("%s %s" % ("PASS" if ok else "FAIL", name))

bodytxt = "\n".join(lines) + "\n"
final = "\n".join(lines) + "\n"
with open(OUT, "w", encoding="ascii", newline="\n") as fh:
    fh.write(final)

p = sum(1 for _, ok in checks if ok)
f = sum(1 for _, ok in checks if not ok)
print("WROTE", OUT)
print("LINES", final.count("\n"))
print("PASS_COUNT", p, "FAIL_COUNT", f, "TOTAL", len(checks))
for name, ok in checks:
    if not ok:
        print("FAIL", name)
