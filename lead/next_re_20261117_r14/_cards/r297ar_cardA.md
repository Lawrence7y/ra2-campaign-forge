R297AR CARD A STATIC MAIN ATTACK

Role executor. Request 80 turns. Use only read-only PE and corpus analysis on t628. Never launch gamemd.exe, never make dynamic or runtime claims, never write FACT_INDEX or gate files, never edit files outside _r297ar/cardA and the designated card path.

Question to answer: what is the callee at 0x7c978a invoked by E8 at 0x40d19f inside the caller body 0x40d190..0x40d1a5, which is the first-real body of the external caller 0x40d195 of vptr writer 0x5bda40. Is it a type or object construction related routine, or a generic runtime helper.

Distinguishing observations to produce as evidence:
1. Resolve function boundaries of 0x7c978a under two conventions: strict first-real-instruction and nop-inclusive. Report start and end addresses and the raw bytes at the site.
2. Decode all direct E8 and E9 call or jump targets in the 0x7c978a body. For each target report whether it is an import thunk, a named allocator, a vptr writer (0x5bda40, 0x5bdf70, 0x692290) or an ordinary .text address. Use out/reverse/symbols.json for names.
3. Search the caller window around 0x40d19f and report whether ECX is set from static .data 0x87f7e8, whether EAX or EDX carry the call result, and how the result is used in the following instructions.
4. Scan the 0x7c978a body for immediate stores of known vtable literals 0x7e195c, 0x7edfac, 0x7f108c, for writes at offset 0x5518 and for stack or heap allocation patterns (push of size, sub esp, calls to allocators).
5. Cross-reference 0x7c978a across the whole _r281_lead/insn.tsv corpus: count decoded E8 edges into it, list the first 20 caller sites and the function body each belongs to. Report whether 0x40d19f is an ordinary member of that caller set or the only caller.
6. PE byte anchors: report first 16 bytes at 0x40d190, 0x40d19f, 0x7c978a and at the strict body end of 0x7c978a; verify each VA to raw mapping via section table and report PE sha256.

Write one self-contained script _r297ar/cardA/evidence.py that does ONE full streaming TSV pass plus bounded PE reads and emits _r297ar/cardA/result.txt with all evidence, corpus row count, sha256 of TSV and PE, and explicit positive and negative controls. Positive control: decoded E8 at 0x40d19f resolves to 0x7c978a. Negative control: fake site 0x40d1a0 yields zero decoded E8 edges into 0x7c978a. A control failure must be printed as FAIL. Then write _r297ar/cardA/SUMMARY_A.md with a clear H1/H2/H3 verdict where H1 is type or object construction related, H2 is generic helper, H3 is undecidable with current static evidence. All output files must be LF with zero CR bytes and zero backtick characters. Finish your final answer with the verdict, the key numbers and the list of deliverables.
