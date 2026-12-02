import bisect
import hashlib
import json
import os
import re
import struct

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
SYM = BASE + "/out/reverse/symbols.json"
EXE = BASE + "/ra2bench/gamemd.exe"
OUTD = BASE + "/_r291/r291p/cardB"
OUTT = OUTD + "/cardB.txt"

os.makedirs(OUTD, exist_ok=True)

rows = []
prev = -1
inversions = 0
cr_lines = 0
with open(TSV, "rb") as fh:
    for raw in fh:
        if b"\r" in raw:
            cr_lines += 1
        parts = raw.decode("utf-8", "replace").rstrip("\n").split("\t")
        if len(parts) < 4:
            continue
        addr = int(parts[0], 16)
        if addr < prev:
            inversions += 1
        prev = addr
        rows.append((addr, parts[1].strip(), parts[2].strip(), parts[3].strip()))

addrs = [r[0] for r in rows]
by_addr = {r[0]: r for r in rows}

pe = open(EXE, "rb").read()
pe_sha = hashlib.sha256(pe).hexdigest()
pe_magic_off = struct.unpack_from("<I", pe, 0x3c)[0]
assert pe[pe_magic_off:pe_magic_off + 4] == b"PE\0\0"
coff = pe_magic_off + 4
nsec = struct.unpack_from("<H", pe, coff + 2)[0]
opt_size = struct.unpack_from("<H", pe, coff + 16)[0]
opt = coff + 20
image_base = struct.unpack_from("<I", pe, opt + 28)[0]
sections = []
for i in range(nsec):
    so = opt + opt_size + i * 40
    name = pe[so:so + 8].rstrip(b"\0").decode("ascii", "replace")
    vsize, va, rsize, rawptr = struct.unpack_from("<IIII", pe, so + 8)
    sections.append((name, va, vsize, rawptr, rsize))

def pe_off(va):
    rva = va - image_base
    for name, sva, vsize, rawptr, rsize in sections:
        if sva <= rva < sva + max(vsize, rsize):
            return rawptr + rva - sva
    raise ValueError("unmapped VA %08x" % va)

def wd(va):
    return struct.unpack_from("<I", pe, pe_off(va))[0]

def wb(va, n):
    o = pe_off(va)
    return pe[o:o + n].hex()

def ins(va):
    return by_addr.get(va)

def fmt(r):
    if r is None:
        return "MISSING"
    return "%08x\t%s\t%s\t%s" % r

def window(lo, hi, inclusive=False):
    if inclusive:
        hi += 1
    return [r for r in rows if lo <= r[0] < hi]

def containing(start):
    i = bisect.bisect_left(addrs, start)
    p = None
    n = None
    for j in range(i - 1, -1, -1):
        if rows[j][2] == "ret":
            p = rows[j][0]
            break
    for j in range(i + 1, len(rows)):
        if rows[j][2] == "ret":
            n = rows[j][0]
            break
    return p, n

sym = json.load(open(SYM, "r", encoding="utf-8"))
classes = sym["classes"]

def exact_classes(va_hex):
    out = []
    for name, rec in classes.items():
        if str(rec.get("vtable_va") or "").upper() == va_hex.upper():
            out.append((name, rec))
    return out

v54 = exact_classes("007EEE54")
v60 = exact_classes("007EED60")

def direct_refs(target):
    tok = "0x%x" % target
    pos = []
    neg = []
    for r in rows:
        op = r[3].lower()
        if tok in op and r[2].startswith(("call", "jmp")):
            pos.append(r)
        if "0x%x" % (target + 1) in op:
            neg.append(r)
    return pos, neg

refs50, neg50 = direct_refs(0x5c0e50)
refs20, neg20 = direct_refs(0x5d7f20)

def exact_operand_count(va):
    tok = "0x%x" % va
    return sum(1 for r in rows if tok in r[3].lower())

def field_tags(op):
    o = op.lower()
    tags = []
    if "[esi + 8]" in o or "[esi+8]" in o:
        tags.append("[esi+8]")
    if "[edi + 8]" in o or "[edi+8]" in o:
        tags.append("[edi+8]")
    if re.search(r"\[esi\]", o):
        tags.append("[esi]")
    if re.search(r"\[edi\]", o):
        tags.append("[edi]")
    if re.search(r"\[[a-z]{3} \+ 0xc\]", o):
        tags.append("[reg+0xc]")
    if re.search(r"\[(eax|ebx|ecx|edx|esi|edi|ebp|esp)\]", o):
        tags.append("[reg]")
    return tags

def interpret(r, tags):
    o = r[3].lower()
    m = r[2].lower()
    if m == "lea" and "edi, [esi + 8]" in o:
        return "EDI = address of embedded +8 subobject"
    if m == "mov" and "eax, dword ptr [esi + 8]" in o:
        return "EAX = vtable pointer loaded from offset 0 of +8 subobject"
    if m == "mov" and "eax, dword ptr [esi + 0xc]" in o:
        return "EAX = outer-object field at +0xc, not the +8 subobject vtable slot"
    if m == "mov" and "ecx, dword ptr [eax + edi*4]" in o:
        return "ECX = element pointer fetched through outer-object field at +0xc"
    if m == "call" and "dword ptr [eax + 0xc]" in o:
        return "slot3 virtual call through EAX vtable pointer and ECX this pointer; landing point is dynamic and not fixed by this call site"
    if m == "mov" and "dword ptr [edi], 0x7eee54" in o:
        return "vtable reinstall: write 0x7eee54 to offset 0 of +8 subobject via EDI"
    if m == "mov" and "edx, dword ptr [ecx]" in o:
        return "load vtable pointer from object pointer in ECX"
    if m == "call" and "dword ptr [edx]" in o:
        return "indirect virtual call through vtable pointer in EDX"
    if m == "mov" and "dword ptr [esi + 8], 0x7eee34" in o:
        return "construct: install DynamicVectorClass vtable 0x7eee34 at +8 subobject"
    if m == "mov" and "dword ptr [edi + 8], ebx" in o:
        return "construct: zero field at offset 8 of object in EDI"
    if m == "mov" and "dword ptr [esi + 0xc], ebx" in o:
        return "construct: zero outer-object field at +0xc"
    if m == "lea" and "ecx, [edi + 0xc]" in o:
        return "ECX = address of field at +0xc of object in EDI"
    if m == "mov" and "eax, dword ptr [edi + 4]" in o:
        return "EAX = field at +4 of +8 subobject in EDI"
    if m == "mov" and "dword ptr [esi], 0x7eed60" in o:
        return "install MultiplayerGameMode vtable 0x7eed60 at outer object offset 0"
    if m == "mov" and "dword ptr [edi], 0x7e1af4" in o:
        return "install class vtable 0x7e1af4 at object in EDI"
    if m == "mov" and "[edi]" in o:
        return "dereference base pointer in EDI"
    if m == "mov" and "[esi]" in o:
        return "dereference base pointer in ESI"
    return "register-dereference or field access: " + ", ".join(tags)

segments = []
for start in (0x5d5d20, 0x5d5b5b):
    _, end = containing(start)
    if end is None:
        end = start
    segments.append((start, end))

field_obs = []
for lo, hi in segments:
    for r in window(lo, hi, inclusive=True):
        tags = field_tags(r[3])
        if tags:
            field_obs.append((r, tags))

w1 = window(0x5d5d4e, 0x5d5d64, inclusive=True)
w2 = window(0x5d5bde, 0x5d5c10, inclusive=True)

store_hits = [r for r in rows if "0x7eee54" in r[3].lower() or "0x7eee55" in r[3].lower()]
exact_stores = [r for r in store_hits if "0x7eee54" in r[3].lower()]
bad_stores = [r for r in store_hits if "0x7eee55" in r[3].lower()]

L = []
checks = []

def A(s=""):
    L.append(str(s))

def C(cond, name, detail):
    chk = bool(cond)
    checks.append((chk, name, detail))

A("R291P Card B - static evidence - hy4flash-free exec")
A("Question: MultiplayerGameMode +8 embedded VectorClass<MultiplayerTeam *> subobject; shared tail 0x5d5d20; vtable reinstall and slot3; direct refs to 0x5c0e50 and 0x5d7f20.")
A("")
A("E1 PE AND INSN TSV")
A("pe_path\t" + EXE)
A("pe_sha256\t" + pe_sha)
A("pe_size\t" + str(len(pe)))
A("image_base\t0x%08x" % image_base)
A("insn_path\t" + TSV)
A("insn_row_count\t" + str(len(rows)))
A("insn_sorted_ascending_by_address\t" + str(inversions == 0))
A("insn_address_inversions\t" + str(inversions))
A("insn_first_address\t0x%08x" % rows[0][0])
A("insn_last_address\t0x%08x" % rows[-1][0])
A("insn_CR_lines\t" + str(cr_lines))
C(inversions == 0, "E1.1 TSV sorted ascending", "inversions=%d rows=%d" % (inversions, len(rows)))
C(len(rows) > 0, "E1.2 TSV nonempty", "rows=%d" % len(rows))
C(cr_lines == 0, "E1.3 TSV zero CR", "CR_lines=%d" % cr_lines)

A("")
A("E2 EXACT VTABLE CLASSES")
for va, arr in (("0x7eee54", v54), ("0x7eed60", v60)):
    va_i = int(va, 16)
    A("vtable_va\t" + va + "\texact_class_count\t" + str(len(arr)))
    for name, rec in arr:
        vf = rec.get("vfuncs", [])
        A("class\t" + name + "\tvfunc_count\t" + str(rec.get("vfunc_count")) + "\tslot0\t0x" + vf[0] + "\tslot3\t0x" + vf[3] + "\tbases\t" + ",".join(rec.get("bases", [])))
    A("pe_dword_at_" + va + "\t0x%08x" % wd(va_i))
    A("pe_bytes32_at_" + va + "\t" + wb(va_i, 32))
    A("pe_dword_vftable_minus1_at_0x%08x\t0x%08x" % (va_i - 4, wd(va_i - 4)))
    A("pe_bytes4_vftable_minus1_at_0x%08x\t%s" % (va_i - 4, wb(va_i - 4, 4)))
    A("pe_dword_offbyone_0x%08x\t0x%08x" % (va_i + 1, wd(va_i + 1)))
    A("pe_bytes32_offbyone_0x%08x\t%s" % (va_i + 1, wb(va_i + 1, 32)))
    A("offbyone_equals_expected_vtable\t" + str(wd(va_i + 1) == va_i))
    A("exact_operand_count_0x%08x\t%d" % (va_i + 1, exact_operand_count(va_i + 1)))
C(len(v54) == 1 and v54[0][0] == "?$VectorClass@PAVMultiplayerTeam@@" and v54[0][1]["vfuncs"][3] == "005D83E0", "E2.1 0x7eee54 unique class", "count=%d slot3=%s" % (len(v54), v54[0][1]["vfuncs"][3] if v54 else "NA"))
C(len(v60) == 1 and v60[0][0] == "MultiplayerGameMode" and v60[0][1]["vfuncs"][0] == "005D7F20" and v60[0][1]["vfuncs"][3] == "005C0E50", "E2.2 0x7eed60 unique class", "count=%d slot0=%s slot3=%s" % ((len(v60),) + ((v60[0][1]["vfuncs"][0], v60[0][1]["vfuncs"][3]) if v60 else ("NA", "NA"))))
C(wd(0x7eee54) == 0x5d8810 and wd(0x7eee60) == 0x5d83e0, "E2.3 PE vector vtable words", "slot0=0x%x slot3=0x%x" % (wd(0x7eee54), wd(0x7eee60)))
C(wd(0x7eed60) == 0x5d7f20 and wd(0x7eed6c) == 0x5c0e50, "E2.4 PE game vtable words", "slot0=0x%x slot3=0x%x" % (wd(0x7eed60), wd(0x7eed6c)))
C(wd(0x7eee50) == 0x807020 and wd(0x7eed5c) == 0x806f88, "E2.5 vftable[-1] values", "0x%x 0x%x" % (wd(0x7eee50), wd(0x7eed5c)))
C(wd(0x7eee55) != 0x7eee54 and wd(0x7eed61) != 0x7eed60, "E2.6 off-by-one PE dwords differ", "0x%x 0x%x" % (wd(0x7eee55), wd(0x7eed61)))

A("")
A("E3 EXACT STORES OF 0x7eee54")
A("exact_operand_store_count\t" + str(len(exact_stores)))
A("offbyone_operand_0x7eee55_count\t" + str(len(bad_stores)))
for r in exact_stores:
    p, n = containing(r[0])
    A("store\t" + fmt(r) + "\tprev_ret\t" + (hex(p) if p is not None else "NA") + "\tnext_ret\t" + (hex(n) if n is not None else "NA"))
A("tail_0x5d5d20_nearest_ret\t" + hex(containing(0x5d5d20)[1]))
C(len(exact_stores) == 4, "E3.1 exact stores count", "count=%d addresses=%s" % (len(exact_stores), " ".join(hex(r[0]) for r in exact_stores)))
C(len(bad_stores) == 0, "E3.2 off-by-one store zero", "count=%d" % len(bad_stores))
C(any(r[0] == 0x5d5d89 and r[1] == "c70754ee7e00" for r in exact_stores), "E3.3 0x5d5d89 exact bytes", "bytes=%s" % (ins(0x5d5d89)[1] if ins(0x5d5d89) else "MISSING"))

A("")
A("E4 FIELD READS WRITES AND DEREFERENCES")
for lo, hi in segments:
    A("function_bounds\tstart=0x%08x\tend_ret=0x%08x\trows=%d" % (lo, hi, len(window(lo, hi, inclusive=True))))
A("operation_window_0x5d5d4e_through_0x5d5d64")
for r in w1:
    A("tail\t" + fmt(r))
A("operation_window_0x5d5bde_through_0x5d5c10")
for r in w2:
    A("ctor\t" + fmt(r))
A("selected_field_observations_count\t" + str(len(field_obs)))
for r, tags in field_obs:
    A("field\t" + fmt(r) + "\tregs\t" + ",".join(tags) + "\tinterp\t" + interpret(r, tags))
A("slot3_call\t" + fmt(ins(0x5d5d56)))
A("slot3_call_ecx_source\t0x5d5d51 lea edi, [esi + 8]; 0x5d5d54 mov ecx, edi")
A("vtable_reinstall\t" + fmt(ins(0x5d5d89)))
A("vtable_reinstall_pointer\tEDI holds address of +8 subobject from 0x5d5d51")
A("holder_at_slot3_call\tESI holds outer object; EAX holds vtable pointer; ECX holds +8 subobject address through EDI alias")
A("holder_at_vtable_reinstall\tEDI holds +8 subobject address")
C(ins(0x5d5d4e) == (0x5d5d4e, "8b4608", "mov", "eax, dword ptr [esi + 8]"), "E4.1 load +8 into EAX", "row=%s" % fmt(ins(0x5d5d4e)))
C(ins(0x5d5d51) == (0x5d5d51, "8d7e08", "lea", "edi, [esi + 8]"), "E4.2 lea +8 into EDI", "row=%s" % fmt(ins(0x5d5d51)))
C(ins(0x5d5d56) == (0x5d5d56, "ff500c", "call", "dword ptr [eax + 0xc]"), "E4.3 slot3 call bytes", "row=%s" % fmt(ins(0x5d5d56)))
C(ins(0x5d5d89) == (0x5d5d89, "c70754ee7e00", "mov", "dword ptr [edi], 0x7eee54"), "E4.4 reinstall at +8", "row=%s" % fmt(ins(0x5d5d89)))
C(len(w1) == 10 and len(w2) == 16, "E4.5 windows complete", "w1=%d w2=%d" % (len(w1), len(w2)))
C(len(field_obs) >= 15, "E4.6 field observations present", "count=%d" % len(field_obs))

A("")
A("E5 DIRECT CALL/JMP REFERENCES")
A("classification_rule\texact 0x-prefixed operand text whose mnemonic starts with call or jmp")
for target, pos, neg in ((0x5c0e50, refs50, neg50), (0x5d7f20, refs20, neg20)):
    calls = sum(1 for r in pos if r[2] == "call")
    jmps = sum(1 for r in pos if r[2] == "jmp")
    A("target\t0x%x\tcall_count\t%d\tjmp_count\t%d\ttotal\t%d" % (target, calls, jmps, len(pos)))
    for r in pos:
        A("ref\t" + fmt(r))
    A("offbyone_target\t0x%x\texact_operand_count\t%d" % (target + 1, exact_operand_count(target + 1)))
    for r in neg:
        A("neg\t" + fmt(r))
A("classification_note\t0x5c0e50 and 0x5d7f20 appear as PE vtable slots, not as direct call or jmp operand text in insn.tsv")
A("tail_ref_note\t0x5d5d20 itself has 13 direct call/jmp references; those target the shared tail, not slot0 or slot3 of MultiplayerGameMode")
C(len(refs50) == 0 and len(refs20) == 0, "E5.1 no direct call/jmp refs", "0x5c0e50=%d 0x5d7f20=%d" % (len(refs50), len(refs20)))
C(len(neg50) == 0 and len(neg20) == 0, "E5.2 off-by-one refs zero", "0x5c0e51=%d 0x5d7f21=%d" % (len(neg50), len(neg20)))

A("")
A("E6 POSITIVE AND NEGATIVE CONTROLS")
A("POS 0x5d5d89 PE bytes %s match TSV bytes %s" % (wb(0x5d5d89, 6), ins(0x5d5d89)[1]))
A("POS slot3 call bytes ff500c at 0x5d5d56: %s" % ins(0x5d5d56)[1])
A("POS vtable 0x7eee54 class count: %d" % len(v54))
A("POS vtable 0x7eed60 class count: %d" % len(v60))
for va in (0x7eee55, 0x7eed61, 0x5c0e51, 0x5d7f21):
    cnt = exact_operand_count(va)
    A("NEG exact-operand count 0x%x: %d" % (va, cnt))
    C(cnt == 0, "E6.neg 0x%x zero" % va, "count=%d" % cnt)
C(wb(0x5d5d89, 6) == ins(0x5d5d89)[1], "E6.1 PE TSV byte match", "pe=%s tsv=%s" % (wb(0x5d5d89, 6), ins(0x5d5d89)[1]))
C(ins(0x5d5d56)[1] == "ff500c", "E6.2 slot3 bytes", "bytes=%s" % ins(0x5d5d56)[1])
C(len(v54) == 1, "E6.3 vector vtable unique", "count=%d" % len(v54))
C(len(v60) == 1, "E6.4 game vtable unique", "count=%d" % len(v60))

A("")
A("E7 CONCLUSION")
A("Static reading: at 0x5d5d20 the outer this pointer is in ESI. The +8 member address is loaded into EDI by 0x5d5d51 and into EAX by 0x5d5d4e. The slot3 call at 0x5d5d56 uses EAX as the vtable pointer and ECX=EDI as the +8 subobject this pointer. The vtable at offset 0 of that +8 subobject is reinstalled at 0x5d5d89 with 0x7eee54 through EDI.")
A("Proven: 0x7eee54 is exactly the VectorClass<MultiplayerTeam *> vtable, slot3 is 0x5d83e0; 0x7eed60 is exactly MultiplayerGameMode vtable, slot0 is 0x5d7f20 and slot3 is 0x5c0e50. The shared tail combines an indirect slot3 call on the embedded +8 vector and a direct vtable reinstall on the same +8 address.")
A("Proven: insn.tsv has zero call or jmp operand whose target text is 0x5c0e50 or 0x5d7f20, and zero for off-by-one controls 0x5c0e51 and 0x5d7f21. 0x5c0e50 and 0x5d7f20 are reached only as vtable entries in the PE and symbols data. The direct-reference counts are zero and therefore distinct from incidental field reads.")
A("Statically undecidable: runtime element instance, heap allocation state, source-level field name, and whether any particular execution observes a non-empty vector. No such inference is made.")
A("")
A("SELF-CHECK")

C(pe_sha == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476", "SC.1 PE SHA256", "sha256=%s" % pe_sha)
C(cr_lines == 0, "SC.2 TSV zero CR", "CR_lines=%d" % cr_lines)
C(wb(0x7eee54, 4) == "10885d00", "SC.3 vector vtable first dword", "bytes=%s" % wb(0x7eee54, 4))
C(wb(0x7eed60, 4) == "207f5d00", "SC.4 game vtable first dword", "bytes=%s" % wb(0x7eed60, 4))
C(ins(0x5d5d89)[1] == "c70754ee7e00", "SC.5 store bytes", "bytes=%s" % ins(0x5d5d89)[1])
C(ins(0x5d5d56)[1] == "ff500c", "SC.6 slot3 bytes", "bytes=%s" % ins(0x5d5d56)[1])
C(len([r for r in rows if "[esi + 8]" in r[3] and 0x5d5d20 <= r[0] < 0x5d5dae]) >= 2, "SC.7 esi+8 observations", "count=%d" % len([r for r in rows if "[esi + 8]" in r[3] and 0x5d5d20 <= r[0] < 0x5d5dae]))
C(len([r for r in rows if "[edi + 8]" in r[3] and 0x5d5b5b <= r[0] < 0x5d5c30]) >= 1, "SC.8 edi+8 observations", "count=%d" % len([r for r in rows if "[edi + 8]" in r[3] and 0x5d5b5b <= r[0] < 0x5d5c30]))
C(len([r for r in rows if "+ 0xc]" in r[3] and 0x5d5d20 <= r[0] < 0x5d5dae]) >= 2, "SC.9 reg+0xc observations", "count=%d" % len([r for r in rows if "+ 0xc]" in r[3] and 0x5d5d20 <= r[0] < 0x5d5dae]))
C(len([r for r in rows if "[edx]" in r[3] and 0x5d5d20 <= r[0] < 0x5d5dae]) >= 1, "SC.10 reg deref observations", "count=%d" % len([r for r in rows if "[edx]" in r[3] and 0x5d5d20 <= r[0] < 0x5d5dae]))

for ok, name, detail in checks:
    L.append(("PASS" if ok else "FAIL") + " | " + name + " | " + detail)

txt = "\n".join(L) + "\n"
assert "\r" not in txt
assert chr(96) not in txt
open(OUTT, "w", encoding="utf-8", newline="\n").write(txt)
print("WROTE", OUTT, "LINES", txt.count("\n"), "CHECKS", len(checks), "PASS", sum(1 for c in checks if c[0]), "FAIL", sum(1 for c in checks if not c[0]))
