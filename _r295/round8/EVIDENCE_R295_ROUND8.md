# R295 round8 evidence: 0x889f64 default dword identity and 0x528c00 caller provenance

## Questions and discriminating observations

Q1 (card A): does the dword at 0x889f64, used as the NULL fallback string pointer by 0x7b5440, hold a section VA pointing at a NUL-terminated ASCII string (H1), or is it a non-section value or a loader-zero-filled BSS dword (H2)? Discriminator: VA-to-section mapping including the raw-size boundary, the effective load-time dword, and independent classification of all corpus references.

Q2 (card B): among the 67 direct E8 callers of 0x528c00, is 0x5d76a9 unique in passing an object whose provenance can be traced (H1), or is there a second call site with a distinct arg1 provenance (H2)? Discriminator: complete rel32 caller list, per-caller 40-instruction backward window, and the last write to the push source register.

## Lead recompute: 8/8 PASS

- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, 4825360 bytes. Corpus _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 lines.
- 0x889f64 is in .data virtual range [0x812000, 0xb79be4) but 48996 bytes beyond raw data end 0x87e000. VirtualSize 0x367be4, SizeOfRawData 0x6c000, PointerToRawData 0x412000. The naive file offset 0x489f64 falls inside .rsrc raw data and is NOT the dword at 0x889f64.
- The dword is in the virtual-only BSS tail: effective load-time value 0x00000000 via loader zero-fill. V=0 is not a section VA and cannot be a NUL-terminated ASCII string pointer. Card A H2 confirmed.
- Corpus references to literal 0x889f64: 695 = 631 immediate push + 46 immediate-to-register + 18 bracketed memory. The naive raw-byte scan counted 696 unaligned occurrences; the aligned dword count is 205.
- Direct E8 rel32 callers: 0x528c00 has 67; 0x526d90 has 3. At 0x5d76a9 bytes e85215f5ff with push esi at 0x5d76a1. A distinct caller 0x4f1fe1 also pushes esi (at 0x4f1fde), but its esi last write is mov esi,[esp+0x24] versus mov esi,[esp+0x6c] at the 0x5d76a9 site: 32 distinct provenance groups in total. Card B H2 confirmed.
- 0x528c00 last ret is c21000 at 0x528dbd (ret 0x10). Three calls to 0x7b5440: 0x528c13 (ecx from arg3), 0x528c23 (arg2), 0x528c35 (arg1). Frame simulation: entry esp0; sub esp,0x418 then push ebx/ebp/esi gives esp=esp0-0x424 at 0x528c0b, so [esp+0x430]=esp0+0xc=arg3; after push edi at 0x528c12, esp=esp0-0x428, so [esp+0x430]=arg2 and [esp+0x42c]=arg1. Round7 claim that arg1 reaches 0x7b5440 via 0x528c28/0x528c35 stands; card B summary wording that implies a single arg2 consumer is imprecise but its own caveat states the correct mapping.

## Subagent deliverables

- Free exec card A task 1444, 22 turns, 262 s, no OVERTIME: _r295/round8/a/evidence_a.py, result_a.txt (21111 lines), SUMMARY_A.md. Delivered H2 with 48996-byte BSS tail delta and 695/631/46/18 reference classes.
- Free exec card B task 1445, 25 turns, 326 s, no OVERTIME: _r295/round8/b/evidence_b.py, result_b.txt (3272 lines), SUMMARY_B.md. Delivered H2 with 67 callers, 32 provenance groups, and ret-0x10 mapping evidence.
- DeepSeek cross-family audit task 1446, 21 turns, 466 s, OVERTIME 0.77 min vs 7 min budget (registered): _r295/round8/audit/audit.py, audit.txt, AUDIT.md. P1..P8 8/8 PASS, AUDIT_VERDICT=SUPPORTED. Audit found two card B summary imprecisions (0x528c0b loads arg3 not arg2; arg1 also reaches 0x7b5440 at 0x528c35); lead verified both by frame simulation.
- Rule D lead rerun of audit.py is byte-identical: sha256 0b47f909bfc152099c4055726bb51dc7ce8fffcc1a36877acd9112d02cfe19d6, 8/8 PASS. Lead independent script _r295/round8/lead/lead_recompute.py: 8/8 PASS.

## Verdict

Both questions resolved: the 0x889f64 fallback is a loader-zero-filled BSS dword, not a string pointer (H2); there exists a second independent 0x528c00 caller with distinct arg1 provenance (H2). The three 0x7b5440 call sites and the arg3/arg2/arg1 frame mapping are recorded with bytes. No runtime object identity or concrete type name is promoted. Gate check_disc and FACT_INDEX unchanged. No gamemd.exe launch, no full-text detail disassembly, no OOM, no orphan processes.

DONE
