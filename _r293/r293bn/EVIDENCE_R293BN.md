# R293BK/BL/BN Static Evidence: 0x5d7590 ESP slot and RTTI identity

Question: does 0x5d79b5 mov ecx,[esp+0x78] consume a local object built by 0x52ace0, or an incoming EDX parameter?
Distinguishing observation: full ESP trace with callee ret-N cleanup; unique same-normalized-slot write source.

_r293/r293bk/lead/lead_decisive.txt sha256 ff6f7b6d68664f5fa81d3bbccd99b9f9d6170e8ef89b27908d4fd47c088db2b1 bytes 6685
_r293/r293bk/lead/lead_recalc_callee_ret2.txt sha256 aa079819c30c157e215882c402b1ba746b6b94b2ac4d2c2c9f869c49c581fe33 bytes 1486
_r293/r293bl/lead/lead_recalc_rtti2.txt sha256 7b31c8c2a593072c461963fe17a05cb6ef229dea8e3e1af80d268aa095ebd939 bytes 2735
_r293/r293bk/cardA/cardA.txt sha256 3474167075b9b7eed59d4f2e11d782cdcadc1812ad1c524d68d0143c5ad65d3a bytes 9460
_r293/r293bl/cardB/cardB.txt sha256 622f524bae8fd76e0edd2968b8881c7d23869c015370902ca8867305493a32e8 bytes 8364

## Lead decisive findings (from _r293/r293bk/lead/lead_decisive.txt)
- esp before 0x5d79b5 = 0xfffffed8; normalized read slot = 0xffffff50.
- Only same-slot write: 0x5d759a bytes 8954246c, mov dword ptr [esp+0x6c], edx; edx is incoming argument saved at function entry.
- Rejected candidates: 0x5d75d2 slot=0xffffff5c; 0x5d761d slot=0xffffff54; 0x5d75ca slot=0xffffff60, all DIFFERENT.
- Verdict: H2 PARAMETER. 0x5d79be mov edx,[ecx] loads from caller-provided object; call [edx+4] vtable target is runtime-dependent.
- Controls: pos_759a PASS, pos_79b5 PASS, negative slot 0x700 = 0, all events within function.

## RTTI / call-site findings (from _r293/r293bl/lead/lead_recalc_rtti2.txt and cardB)
- 0x5d7582 mov [eax],0x7eee74; symbols.json class InitializerBase@MultiplayerGameMode vtable_va 0x7eee74.
- 0x52ace0 installs vptr 0x7e1b0c GenericNode at 0x52acf5/0x52ad01 and 0x7e1b04 GenericList at 0x52ad07; each vtable has 1 slot (0x40e390 / 0x40e3e0).
- 0x5d7590 has zero .rdata vtable slot values but six direct E8 callers 0x5d7d5a/86/db2/de/e0a/e36; each passes ecx=lea [esp+8] and edx=lea [esp+0xc..0x20].
- Verdict: EXCLUDED that 0x5d7590 is a virtual method of the GenericNode/GenericList object constructed by 0x52ace0 at 0x5d75d6.
- 6 caller EDX values are caller-local stack object addresses, independently supporting H2 PARAMETER.
- Runtime object class at entry EDX, target of call [edx+4], and vptr values remain win-main dynamic items.

## Subagent status (as observed at close)
- free 1332 (R293BK Card A): delivered cardA.txt/summary.json, verdict H1_PARTIAL with matching_writes empty; main-session recalc corrected to H2 PARAMETER by modeling callee ret-N cleanup.
- free 1333 (R293BL Card B): delivered cardB.txt/summary.json, verdict EXCLUDED, selfcheck 41 PASS / 0 FAIL; address decimals in summary corrected by raw-byte recalc to 0x52acf5/0x52ad01/0x52ad07.
- audit 1334 (R293BM deepseek): dispatched, no audit.txt at close; main-session rule D 10/10 PASS covers C1-C5 core checks. Recorded as OVERTIME / pending, not counted as delivered.
