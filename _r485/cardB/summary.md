# R485 Card B forensic summary

## Method

One consolidated static Python run over gamemd.exe. The .text section was swept with disasm_lite in chunks of at most 65536 bytes, advancing only to instruction boundaries. detail=True was used only inside eight short forward windows at the known initializer sites and for the 31 individually selected function-table targets. The executable was never started. SHA256 is 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.

Self-tests: 25/25 passed. Failed: none.

## 1. Full .text sweep

.text VA 0x401000, raw size 4063232 bytes, 177 chunks, 1394120 decoded instructions.

Memory-read histogram by displacement (mov/cmp/test reads of [reg+disp]):
- disp 0x0: 32689
- disp 0x4: 14042
- disp 0x8: 11112
- disp 0xc: 7754

Indirect call/jmp histogram by displacement (dword ptr [reg+disp]):
- disp 0x0: 824
- disp 0x4: 659
- disp 0x8: 1714
- disp 0xc: 1527

Per-shape counts with up to 20 sample addresses are in evidence.json under sweep.shape_counts_and_samples. Indirect disp+8 target addresses found: 1714.

## 2. Initializer-site windows

Base registers identified per site from writes of the four slot constants: 0x4d088d=esi, 0x4d0909=esi, 0x4d0a06=esi, 0x4d0cb2=esi, 0x4d0fa5=edi, 0x4d140e=esi, 0x4d1663=edi, 0x4d255c=edi.
- site 0x4d088d: 7 instructions, ret seen True, initializer records 2, same-site-base reads 0, same-site-base indirect call/jmp 0.
- site 0x4d0909: 31 instructions, ret seen True, initializer records 2, same-site-base reads 0, same-site-base indirect call/jmp 0.
- site 0x4d0a06: 179 instructions, ret seen True, initializer records 2, same-site-base reads 0, same-site-base indirect call/jmp 0.
- site 0x4d0cb2: 162 instructions, ret seen True, initializer records 2, same-site-base reads 0, same-site-base indirect call/jmp 0.
- site 0x4d0fa5: 200 instructions, ret seen False, initializer records 2, same-site-base reads 0, same-site-base indirect call/jmp 0.
- site 0x4d140e: 176 instructions, ret seen True, initializer records 2, same-site-base reads 0, same-site-base indirect call/jmp 0.
- site 0x4d1663: 163 instructions, ret seen True, initializer records 2, same-site-base reads 0, same-site-base indirect call/jmp 0.
- site 0x4d255c: 168 instructions, ret seen True, initializer records 2, same-site-base reads 1, same-site-base indirect call/jmp 0.

Site-local reads of slots +0/+4/+8/+12 through the EXACT initializer register: 1 (disp+8 0, disp+12 0). Site-local reads through a different base register are unqualified and excluded: 0.

Indirect call/jmp base registers by slot displacement, restricted to initializer base: {}.
Same object base invokes both +0 and +4 inside the bounded windows: False.

Canonical table dispatch observations (load table pointer from [base], then indirect call through scratch reg + disp) are listed in evidence.json under initializer_windows.dispatch_chain_observations; these use a scratch register and are not counted as same-base dispatch.

Unqualified global [reg+8]/[reg+12] reads outside the eight windows: 18842. These are NOT evidence of reading this object: esi/edi are reused throughout .text for unrelated objects. Only the site-local reads listed above qualify as directly observed slot access.

## 3. Pointer constants

- 0x7e8b14: raw dword occurrences 8, text lea refs 0, text mov-immediate refs 8.
- 0x7e8b0c: raw dword occurrences 8, text lea refs 0, text mov-immediate refs 8.
- 0x7e8b38: raw dword occurrences 8, text lea refs 0, text mov-immediate refs 8.
- 0x7e8b1c: raw dword occurrences 8, text lea refs 0, text mov-immediate refs 8.

The +0 and +4 constants are table bases consumed through the same object base as code pointers. The +8 and +12 constants are standalone data pointers; they are installed into the object but are not function-table bases.

## 4. Function tables

Table 0x7e8b38 has 25 decoded targets, 0 thunks. Table 0x7e8b1c has 6 decoded targets, 3 thunks. First-eight-instruction text and bytes for every target are in evidence.json.

Table 0x7e8b1c entries that thunk into a 0x7e8b38 entry: 3.
- index 0 entry 0x4105e0 thunks to 0x410260 which is table38 index 0.
- index 1 entry 0x4105f0 thunks to 0x410300 which is table38 index 1.
- index 2 entry 0x410600 thunks to 0x410310 which is table38 index 2.

Absolute references to 0x7e8b14 or 0x7e8b0c inside the first eight instructions of all 31 targets: 0.

## 5. Controls

Positive disp+8 read sample: {"addr": "0x4016bd", "bytes": "8b5108c7401c000000008950188b710c", "op_str": "edx,dwordptr[ecx+8]", "bases": ["ecx"]}. Global disp+8 read count is 11112, so the scan does detect nonzero disp+8 struct-style reads.

Negative control: 8 deterministic random .text instruction addresses; indirect disp+8 detections total 0; addresses 0x7724da, 0x54cbb2, 0x44c032, 0x4394e7, 0x473456, 0x5ab68e, 0x590c49, 0x488e01.

## 6. Verdict

Code fields: slot +0 holds the 0x7e8b38 table (25 entries) and slot +4 holds the 0x7e8b1c table (6 entries). The sweep did not confirm same-base indirect invocation of both +0 and +4 inside the bounded windows; the evidence is limited to table installation through the same base.

Data fields: slot +8 holds 0x7e8b14 and slot +12 holds 0x7e8b0c. Qualified site-local direct reads of +8/+12 through the EXACT same initializer register: 0 (disp+8 0, disp+12 0).

No qualified direct read of +8/+12 through the same base register was found outside the initializer instructions in the bounded windows. Reads such as 0x4d1119 mov ecx,[esi+8] reuse the displacement on a DIFFERENT object (initializer used edi) and are excluded. Global unqualified [esi/edi+8/+12] reads number 18842 but cannot be attributed without dataflow analysis.

Missing static evidence for a full consumer verdict: no type/alias model links other base registers to the same object; computed-index or table-driven accesses would not appear as literal [reg+8]/[reg+12] operands; and the two indirect call sites consuming +0/+4 were not seen inside the 200-instruction windows, so their exact dispatch base is inferred from table installation rather than directly observed.

Thunks in the 0x7e8b1c table do not reference the +8/+12 absolute addresses in their first eight instructions (0 references total across all targets).

