# R295 Round 10 B: RTTI chain verdict

RTTI_VERDICT=H2

Four real vptr targets (0x7eeb54, 0x7eeb34, 0x7eeb14, 0x7eea54) each have a structurally valid MSVC x86 RTTI CompleteObjectLocator chain: dword at vt-4 points to a COL in .rdata, COL signature is zero, TypeDescriptor is in writable .data with raw backing and its name starts with .?AV, ClassHierarchyDescriptor is in .rdata, and the first BaseClassDescriptor dword equals the TypeDescriptor. The fake control 0x7eeb00 has vt-4 pointing to 0x5d14a0 in .text with a nonzero signature and no resolvable TD/CHD, so it fails.

No COL five-dword field equals the vtable target; the script prints COL_PVF_FIELD=NONE and does not force a pVFTable match for any target. The encoded TD names are reported verbatim without asserting a concrete C++ semantic type.

Evidence: evidence_b.py (single run), result_b.txt (LF only, full stdout ending DONE then RTTI_VERDICT=H2).
