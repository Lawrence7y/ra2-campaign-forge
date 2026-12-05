# R374 lead final verdict (independent recompute, 39/39 PASS)

## Game-code questions
1. Do the 37 R373 unclassified registry-helper calls have a statically decodable argument source?
2. Are the 296 immediate values pushed into the registry genuine function-table entries, or a heterogeneous callback list? Is there vtable/RTTI structure evidence?

## Verdicts
Card A H2: among 41 examined sites (37 R373 unknown + 4 register-derived), 39 have a local
push-immediate, 1 is a global load (the direct 0x7c970c call inside helper 0x7c978a), and
1 has no explicit argument in its own thunk. The four register-derived values all trace to
mov eax,0x7fff. R373's unclassified residue was a backward-window limitation, not proof of
an API-result/data-global source. Lead independently corrected one push-site labeling error
at 0x7b009f (actual push at 0x7b0090 = 0x7b00b0).

Card B H2: the 296 pushes correspond to 280 unique .text VAs. First-instruction classes are
220 mov, 52 ret, 7 push, 1 jmp; 276/280 coincide with an exact instruction start and 4 land
mid-instruction. There are zero E8/E9 direct xrefs to these pushed values, which is expected
because they are passed as push-immediate arguments to the helper at 0x7c978a, not invoked by
direct calls from the registry side. No group of four consecutive .text dword slots with
RTTI-like adjacent fields exists; symbols.json has zero scalar hits and zero vfunc memberships
among the 280 values. The registry is a heterogeneous callback/entry list, not an established
vtable or object-model table. No runtime claim is made.

## Lead recompute
_r374/lead/lead_recompute.py / lead_recompute.txt: 39 rows, 39 PASS, 0 FAIL. Checks include
baseline set hashes, card verdict flags and invariants, site-set and class partitions,
first-instruction and boundary partitions, vtable/RTTI rejection, symbol counts, push-site
count, six binary positive controls (helper body, three argument pushes, two entry bytes),
a byte-resynchronized control for the 0x7b009f argument push, three negative controls and
the one-past-section-end rejection. The lead recompute used detail=False only.

## Card accounting
- Task 2226: HY4-free executor, 80 requested. Artifacts complete; exact harness turn count not
  recoverable from empty wait wrapper output. Delivered verified class partition H2.
- Task 2227: HY4-free executor, 80 requested / 11 actual turns (card-reported). Delivered H2
  for 280 unique registered entry VAs.

## Controls
No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate/FACT_INDEX
edits. The two dispatched sessions produced artifacts; no orphan forensics worker remained at
closeout. The wait_subagents wrapper timed out in background with empty output but no subagent
process remained.
