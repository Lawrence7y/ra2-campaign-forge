# R295 round11 card B: VectorClass sibling vt origin

## SIBLING_VERDICT

**H2** — the three VectorClass sibling vtables (0x7eeb74, 0x7eeb94, 0x7eebb4) are initialized by a **different function family** from the four round10 DynamicVectorClass targets (0x7eeb54, 0x7eeb34, 0x7eeb14, 0x7eea54).

The three canonical round10 write sites (0x5cf94e, 0x5cf967, 0x5cf987) all reside in one constructor at 0x5cf8e0 (prologue sub esp,0x2c). No sibling-vt immediate write occurs in that function. Sibling writes occur in:

- 0x5d0070 — a large destructor/cleanup function writing all three sibling vts with C7 46 xx (displaced), interleaved with element deallocation.
- 0x5d16c0, 0x5d1760, 0x5d1800 — three dedicated 0x52-byte constructors, each push esi; mov esi,ecx; ...; C7 06 <vt>; ...; ret 4.
- 0x6ac8d0 — a shared constructor that writes 0x7eeb74 at 0x6ac8ec and later 0x7eeb54 at 0x6ac92a (showing the two vts can co-occur in a shared family, but this is still a different function from the canonical round10 ctor).
- Additional write families at 0x652bfe, 0x65879e, 0x658d59 (sibling 0x7eeb74) and 0x65295f, 0x656894 (round10 0x7eeb54).

RTTI TypeDescriptor names decisively distinguish the two families: siblings are VectorClass<T> with CHD nbase=1; round10 targets are DynamicVectorClass<T> with CHD nbase=2. Slot sets overlap only where expected (shared base-class method pointers for matching element types), but no write-origin sharing with the canonical round10 constructor exists.

## Evidence table

| vt | COL (vt-4) | TypeDescriptor name | nbase | slot0 | Write sites (instr addr) | Enclosing func | Class |
|---|---|---|---|---|---|---|---|
| 0x7eeb74 | 0x806b88 | .?AV?$VectorClass@VPoint2D@@@@ | 1 | 0x5d16c0 | 0x5d011c; 0x5d16c6; 0x5d1716; 0x652c33; 0x6587d3; 0x658d7c; 0x6ac8ec | 0x5d0070 / 0x5d16c0 / 0x5d1700 / 0x652bfe / 0x65879e / 0x658d59 / 0x6ac8d0 | SIBLING |
| 0x7eeb94 | 0x806be8 | .?AV?$VectorClass@PAVMSTextEntry@@@@ | 1 | 0x5d1760 | 0x5d00f7; 0x5d1766; 0x5d17b6 | 0x5d0070 / 0x5d1760 / 0x5d17a0 | SIBLING |
| 0x7eebb4 | 0x806bb8 | .?AV?$VectorClass@PAVMapSelection@@@@ | 1 | 0x5d1800 | 0x5d00d2; 0x5d1806; 0x5d1856 | 0x5d0070 / 0x5d1800 / 0x5d1840 | SIBLING |
| 0x7eeb54 | 0x806a88 | .?AV?$DynamicVectorClass@VPoint2D@@@@ | 2 | 0x5d1710 | 0x5cf94e (C7 07); 0x6ac92a; 0x652a34; 0x6568f9 | 0x5cf8e0 (canonical) / 0x6ac8d0 / 0x65295f / 0x656894 | ROUND10 |
| 0x7eeb34 | 0x806b58 | .?AV?$DynamicVectorClass@PAVMSTextEntry@@@@ | 2 | 0x5d17b0 | 0x5cf967 (C7 06) | 0x5cf8e0 (canonical) | ROUND10 |
| 0x7eeb14 | 0x806af0 | .?AV?$DynamicVectorClass@PAVMapSelection@@@@ | 2 | 0x5d1850 | 0x5cf987 (C7 45 00) | 0x5cf8e0 (canonical) | ROUND10 |
| 0x7eea54 | 0x806990 | .?AV?$DynamicVectorClass@PAVMSSfxEntry@@@@ | 2 | 0x5d1a30 | 0x5cee30 (noncanonical) | 0x5cedc7 | ROUND10 |
| 0x7eeb04 (fake) | 0x5d1550 (.text) | NONE | NONE | 0x5d1580 | 0 raw immediate hits | N/A | FAIL |
| 0x7eebc4 (fake) | 0x5d0e30 (.text) | NONE | NONE | 0x5d0e60 | 0 raw immediate hits | N/A | FAIL |

## Q1: eight-dword windows and COL/CHD

All three siblings and four round10 targets have valid COL at vt-4: signature=0, offset=0, ctor_disp=0, TD in writable .data, CHD in .rdata with signature=0. CHD num_base_classes is 1 for siblings and 2 for round10, consistent with VectorClass deriving from one base versus DynamicVectorClass deriving from VectorClass plus one more base. First BCD dword equals the TD address in all seven real tables.

The eighth dword (slot7) of each sibling is the COL address of the next sibling:
- 0x7eeb74 slot7 = 0x806be8 = dword[0x7eeb94 - 4]
- 0x7eeb94 slot7 = 0x806bb8 = dword[0x7eebb4 - 4]

Slot-set comparison: each sibling shares 2 method pointers with its same-element-type round10 DynamicVectorClass counterpart (e.g., 0x7eeb74 and 0x7eeb54 both contain 0x5d07f0 and 0x5d05f0), reflecting shared base VectorClass methods. Cross-type comparisons share zero slots. This is consistent with distinct class families.

## Q2: write-site families

Canonical round10 constructor at 0x5cf8e0:
- 0x5cf94e: C7 07 54 EB 7E 00 — mov [edi], 0x7eeb54
- 0x5cf967: C7 06 34 EB 7E 00 — mov [esi], 0x7eeb34
- 0x5cf987: C7 45 00 14 EB 7E 00 — mov [ebp], 0x7eeb14

Sibling constructor at 0x5d0070 (different family):
- 0x5d00d2: C7 46 54 B4 EB 7E 00 — mov [esi+0x54], 0x7eebb4
- 0x5d00f7: C7 46 3C 94 EB 7E 00 — mov [esi+0x3c], 0x7eeb94
- 0x5d011c: C7 46 24 74 EB 7E 00 — mov [esi+0x24], 0x7eeb74

Dedicated sibling constructors at 0x5d16c0 / 0x5d1760 / 0x5d1800 each use C7 06 with push esi; mov esi,ecx; ret 4 framing — different prologue and different function boundaries from the canonical round10 constructor.

Shared constructor 0x6ac8d0 writes 0x7eeb74 at 0x6ac8ec and then 0x7eeb54 at 0x6ac92a within one function. This shows a secondary shared family exists, but it is distinct from the canonical round10 ctor. The card's question specifically asks about the three cited round10 writes at 0x5cf94e/67/87; answer: different family.

## Q3: negative controls

- 0x7eeb04: vt-4 = 0x5d1550 in .text, COL signature = 0xf18b5653 (nonzero), TD unreadable, 0 raw immediate write hits.
- 0x7eebc4: vt-4 = 0x5d0e30 in .text, COL signature = 0xf18b5653 (nonzero), TD unreadable, 0 raw immediate write hits.

Both fail COL-in-rdata, signature, TD prefix, and seven-slot structural checks. Controls OK.

## Reproduce


python3 _r295/round11/b/evidence_b.py > _r295/round11/b/result_b.txt 2>&1


SHA256 of gamemd.exe: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (verified PASS).
SHA256 of evidence_b.py: 9610b159ca56e06579cd6d57f141ec27dd8c3d84e79968e635c533108cb1293c.
SHA256 of result_b.txt: 729bf4e1c2060f952673c1900457d02936cd7e5d21382260aac00c97fdc693bb.
