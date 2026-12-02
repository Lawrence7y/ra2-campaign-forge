#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R291D audit adjudication: recalc auditor's P1/P4/P6 claims. One script, all assertions."""
import struct, hashlib, re
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
ok = []; fail = []
def check(name, cond, detail=""):
    (ok if cond else fail).append(name)
    print(("PASS " if cond else "FAIL ") + name + (" | " + str(detail) if detail else ""))

# --- P1: source-side reads in spans (auditor claimed 11 omitted, 1/1/9) ---
lines = [l.rstrip("\n").split("\t") for l in open(ROOT + "/_r281_lead/insn.tsv", encoding="utf-8", errors="replace")]
A = [int(x[0],16) for x in lines]; M = [x[2] for x in lines]; O = [x[3] for x in lines]
spans = [(0x5d5ac0,0x5d5b17),(0x5d5f30,0x5d5ff8),(0x5d6000,0x5d612f),(0x5d6130,0x5d62bb),(0x5d7590,0x5d7cc8),(0x5d7ce0,0x5d7e49)]
per = {}
for a,m,o in zip(A,M,O):
    if "+ 0x28" not in o: continue
    dest = o.split(",",1)[0].strip()
    if dest.startswith("["): continue
    for s,e in spans:
        if s <= a <= e:
            per.setdefault(hex(s),[]).append(hex(a))
check("P1_span5_9_source_reads", len(per.get("0x5d7590",[])) == 9, per.get("0x5d7590"))
check("P1_span2_1_source_read", len(per.get("0x5d5f30",[])) == 1, per.get("0x5d5f30"))
check("P1_span3_1_source_read", len(per.get("0x5d6000",[])) == 1, per.get("0x5d6000"))
check("P1_span4_1_source_read", len(per.get("0x5d6130",[])) == 1, per.get("0x5d6130"))
check("P1_span1_0_source_reads", "0x5d5ac0" not in per)
check("P1_span6_0_source_reads", "0x5d7ce0" not in per)
# Of the 9 span-5 reads, only 2 are object-field (+0x28 on edx); 7 are stack scratch [esp+0x28].
obj_reads = [a for a,m,o in zip(A,M,O) if 0x5d7590<=a<=0x5d7cc8 and "[edx + 0x28]" in o]
check("P1_span5_object_reads_2", len(obj_reads) == 2, obj_reads)

# --- P2: T4 hardcoded assertion in cardA.py ---
src = open(ROOT + "/_r291/r291d/cardA.py", encoding="utf-8").read()
check("P2_T4_hardcoded_NO", 'pointer_offset_from_0xabfda0=NO' in src)
check("P2_offset_arithmetic", 0xabfdc8 - 0xabfda0 == 0x28)
check("P2_fstp_absolute_not_object", "fstp qword ptr [0xabfdc8]" in open(ROOT + "/_r291/r291d/cardA.txt", encoding="utf-8").read())

# --- P3: object range from ctor writes ---
BIN = ROOT + "/ra2bench/gamemd.exe"
data = open(BIN,"rb").read(); pe = pefile.PE(BIN,fast_load=True); IB = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b"\0").decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def rd(va,n):
    for nm,vs,vsz,ptr,rawsz in secs:
        if vs <= va < vs+vsz:
            off = ptr + (va-vs); return data[off:off+min(n,rawsz-(off-ptr))]
    return b""
ctor_writes = [hex(a) for a,m,o in zip(A,M,O) if 0x5d86d0<=a<=0x5d872a and re.search(r"\[esi \+ 0x\d+\],", o)]
check("P3_ctor_writable_fields", bool(ctor_writes), ctor_writes[:8])
check("P3_plus28_outside_ctor_range", 0xabfdc8 >= 0xabfda0+0x18)  # ctor max +0x14; object 0x18

# --- P6: auditor's claim that 0x806f28 is standard COL with closed chain ---
def colview(va): return [hex(x) for x in struct.unpack("<5I", rd(va,20))]
v28 = colview(0x806f28); vf0 = colview(0x806ef0)
# Standard MSVC x86 COL = sig,offset,cdOffset,pTD,pCHD
check("P6_806f28_sig_NOT_1", v28[1] != "0x1", v28)
check("P6_806f28_pTD_not_first", v28[0] != "0x8307f0", v28)
check("P6_806f28_pTD_at_plusC", v28[3] == "0x8307f0", v28)
check("P6_806ef0_is_standard_COL", vf0[:5] == ["0x8307f0","0x1","0x0","0xffffffff","0x0"], vf0)
# CHD 0x806f18 signature 0, attrs 0, numBases 2; first base 0x806f08 != 0x806ef0
chd = [hex(x) for x in struct.unpack("<8I", rd(0x806f18,32))]
check("P6_CHD_no_link_back_to_806ef0", "0x806ef0" not in chd, chd)
check("P6_no_dword_806ef0_near_806f28", struct.unpack("<I",rd(0x806f28,4))[0] != 0x806ef0)
# scan 0x806e28..0x807028 for dword 0x806ef0 or 0x806f28
window = rd(0x806e28, 0x200)
vals = [struct.unpack_from("<I",window,k)[0] for k in range(0,len(window)-3,4)]
# One ref to 0x806ef0 exists at 0x806f08, but that is a separate base-class descriptor
# referenced by CHD 0x806f18 (numBase=2), not a field inside 0x806f28. Check exactly that.
refs = [0x806e28+k for k in range(0,len(window)-3,4)
        if struct.unpack_from("<I",window,k)[0] == 0x806ef0]
check("P6_806ef0_ref_only_at_806f08_from_CHD", refs == [0x806f08] and 0x806f08 not in range(0x806f28,0x806f3c), (refs, chd))
check("P6_no_vtable_ref_near", 0x7eed20 not in vals and 0x7eed1c not in vals)

print("\nSUMMARY: PASS=%d FAIL=%d" % (len(ok), len(fail)))
if fail: print("FAILED:", fail)
