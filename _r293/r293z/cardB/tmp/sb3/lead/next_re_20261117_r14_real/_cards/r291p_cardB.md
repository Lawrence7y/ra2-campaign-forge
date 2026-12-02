# R291P Card B - hy4flash-free - exec - 80 turns

Static-only task on t628. Do not start gamemd.exe. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Do not use backticks anywhere in scripts or evidence. Write only under /home/t628/projects/ra2-campaign-forge/_r291/r291p/cardB. Use one Python command to emit all evidence, statistics, positive and negative controls, and self-checks in a single pass. Request 80 turns; deliver as soon as reproducible.

Question: MultiplayerGameMode +8 is an embedded VectorClass<MultiplayerTeam *> subobject. Does the shared destructor tail 0x5d5d20 clear that subobject through a slot3 virtual call and reinstall its vtable, and are the observed direct call/jmp references to slot3 0x5c0e50 and slot0 0x5d7f20 distinct from incidental field reads?

Discriminating observations: exact vtable mapping for 0x7eee54, exact-operand stores of 0x7eee54, field read/write addresses for [esi+8] and [edi+8] inside 0x5d5d20 and 0x5d5b5b, dereference fans at [reg+0xc] and [reg], and direct call/jmp references into 0x5c0e50 and 0x5d7f20 with off-by-one negative controls.

Inputs: _r281_lead/insn.tsv, out/reverse/symbols.json, ra2bench/gamemd.exe. Output: cardB.py and cardB.txt.

Deliver all of the following in cardB.txt:

E1 PE SHA256 and insn.tsv row count. State insn.tsv sorted ascending by address.
E2 Exact vtable_va classes for 0x7eee54 and 0x7eed60: class name, vfunc_count, slot0 and slot3 addresses, bases. Verify PE dword bytes at 0x7eee54 and 0x7eed60 and vftable[-1] values. Use exact-operand off-by-one negative controls 0x7eee55 and 0x7eed61.
E3 Every exact-operand store of 0x7eee54 in insn.tsv with address, bytes, mnemonic, operand, and containing function nearest-ret boundaries. Include 0x5d5d89 bytes c70754ee7e00. State exact count and negative controls.
E4 Inside 0x5d5d20 and 0x5d5b5b, every read or write of [esi+8], [edi+8], [esi], [edi], [reg+0xc], and [reg] with address, bytes, mnemonic, operand, and register-dereference interpretation. Show the instruction windows 0x5d5d4e through 0x5d5d64 and 0x5d5bde through 0x5d5c10. State which register holds the +8 subobject address when slot3 is called and when its vtable is reinstalled.
E5 Direct call/jmp references from insn.tsv operand text to 0x5c0e50 and 0x5d7f20, with off-by-one negative controls 0x5c0e51 and 0x5d7f21. Classify each reference as call or jmp and state exact counts.
E6 Positive controls: exact 0x5d5d89 PE bytes match TSV bytes, slot3 call bytes ff500c at 0x5d5d56, vtable 0x7eee54 maps to exactly one class, vtable 0x7eed60 maps to exactly one class. Negative controls: 0x7eee55, 0x7eed61, 0x5c0e51, 0x5d7f21 all zero under exact-operand matching.
E7 Conclusion: state the static reading for +8, what is proven about vtable reinstall and slot3 call, and what remains statically undecidable. Do not infer a runtime element instance, heap allocation, or source-level field name.

Add a SELF-CHECK section with at least 20 PASS or FAIL lines computed from measured data. All files LF only, zero CR, zero backticks.
