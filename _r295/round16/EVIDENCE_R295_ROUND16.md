# R295 round16 evidence: callerless vt store dispatch reachability and pointer provenance

## Questions and discriminating observations

Q-A1: are the 48 round15 callerless out-of-line vt pointer stores reachable through virtual dispatch, meaning does the semantic entry of a callerless store body appear as a stored function address in the strict 23 COL vt tables. Discriminator: corrected semantic entry from ret byte plus one, then membership in the 161 slot value entries (121 distinct). CALLERLESS_VERDICT=H1 if any member.

Q-A2: do the 37 caller bodies from round15 write table addresses for more than one RTTI element type. Discriminator: map every store reached by a caller body to its table vt and RTTI name. CROSS_TYPE_VERDICT=H1 if any body has at least two distinct names.

Q-B: does any writable data pointer slot hold one of the 23 table base values and does a decoded load from that pointer site lead to a register-indirect slot-target write. PTR_PROVENANCE_VERDICT=H2 if no pointer site or no qualifying chain with controls passing.

## Delivery summary

Free exec #1476 hy4flash-free 16 turns 159 seconds no OVERTIME delivered A with CALLERLESS_VERDICT=H1 and CROSS_TYPE_VERDICT=H1. Free exec #1477 hy4flash-free 19 turns 242 seconds no OVERTIME delivered B with PTR_PROVENANCE_VERDICT=H2. DeepSeek audit #1478 30 turns 229 seconds no OVERTIME, AUDIT_VERDICT PASS, 35 of 35 checks pass. Lead rule-D recompute 38 PASS 0 FAIL after correcting three lead-script implementation errors in the first pass; audit note recompute O1 to O4 all PASS. No invariant file changes during evidence collection. No gamemd.exe launch, no whole-text detail disassembly, no orphan processes.

Artifact sha256:
evidence_a.py 55cd485d37fd745f2487eda442ade47a64e4d7e2c394e9f80968933e1b9433b2
result_a.txt 404654e794e849b6e90665d2dcf6ec647d58bcace22b5c56dc8ca25da1aa78f3
SUMMARY_A.md 25f0e2a8f3948537c3be27fab4d24c4958d51eb165b7b000e775fd2e5debe009
evidence_b.py ec204cc6f6406e422341e0b0a0c4738ee44cca497c562fff92767e20ce23facf
result_b.txt f637b0e97f6c84cd4cfd3233eba585d2edf3ac5eec325ad91616034a6ec7f096
SUMMARY_B.md 3e766a752cae7a620a20a90e019473183d9a613edcf54fe68b517c4075185742
AUDIT.md b90c0f776e5122c01fcd3250fcc27a8102b02d23bf7ce763f6250767a1d399cd
recompute_audit.py 754f1377310f267de8da36f06f97f3a75873dae96a42494ad814248598e79a01
lead_recompute.py 3c0beae7de1402fee839e99c669032dc040896bb10e4dc25dbc2d7369ecaa493
lead_recompute.txt f25cf9f2d9e5dae29a88c6ad7b73cdc49d7d351b038a91a24458d76263fe745e

## Result A1: callerless store bodies are vt slot values

Strict predicate rebuild: 23 tables, 161 slot value entries over t+0..t+6, 121 distinct slot value addresses, 89 stores, 55 store bodies, 48 callerless stores over 32 bodies, 41 caller-having stores over 37 caller bodies. Among 32 callerless store bodies, 22 semantic entries are stored vt slot values and all 22 are at offset 0 of some strict table, that is per-table first-slot function entries. Examples: 0x5cb540 owner 0x7ee814, 0x5ceb60 owner 0x7ee8e8, 0x5cebd0 owner 0x7ee938, 0x5d1a30 owner 0x7eea54. The card-synthetic control value 0x7ee94c is not a slot of 0x7ee938; the forced real slot 0x5cebd0 is the t+0 slot of 0x7ee938. Negative 0x7eeb00 fails RTTI.

Terminology note: card A slot values are function addresses stored in table slots; card B slot addresses are virtual addresses t+0, t+4, ..., t+24. Both sets have 161 entries but their intersection is 0, independently recomputed.

## Result A2: caller bodies write multiple RTTI element types

Among 37 caller bodies, 17 write table addresses for at least two distinct RTTI names. Maximum distinct names is 7. Top caller body 0x4f1cdb to 0x4f1cdb+5185844 covers 6 stores, 5 vt tables and 5 names: .?AV?$DynamicVectorClass@PAVMSSfx@@@@, .?AVMSAnim@@, .?AVMSBinkAnim@@, .?AVMSPCXAnim@@, .?AVMSVQAnim@@. Store to vt mapping was recomputed from the immediate value and COL chain of that exact table.

## Result B: pointer-memory provenance constructively excluded

No dword anywhere in .data or .rdata, aligned or unaligned, equals any of the 23 table bases. Raw LE occurrences of table bases in .text total 89, all in immediate fields, zero in displacement and zero other. Zero loads from pointer sites and zero qualifying chains. Synthetic pointer site holding 0x7ee938 with mov eax,[site] then mov [eax+4],imm recovers exactly one chain. Real control 0x5cbd8d c70638e97e00 writes 0x7ee938 into esi-relative field as a value store, not a pointer-site load. Scope boundary: the scan is exact-immediate provenance; a runtime-computed pointer is outside static evidence and was not claimed.

## Audit and lead recompute

DeepSeek audit independently rebuilt all claims and PASSed 35 checks. Lead rule-D first pass had three implementation mismatches: coverage counted reach pairs instead of store-address sets, semantic-entry correction missed card A NOP advancement placement, and store control read 5 bytes for a 6-byte comparison. After correction lead recompute is 38 PASS 0 FAIL. Audit observations: O1 two 161-entry sets disjoint; O2 seven-slot membership column has no discrimination because all members are offset 0; O3 ret count 31082 versus 31965 including int3 with identical claim counts; O4 exact dword scan does not cover runtime-computed pointers. All four independently reproduced.

## Boundaries

No FACT_INDEX or gate changes. No runtime object identity claim. No dynamic work. All numbers measured from raw PE bytes and read-only corpus. No invariant edits before this evidence file. No meta-audit topics.
