R295 ROUND17 CARD A: instruction-level dispatch reachability of callerless first-slot vt entries

Static only. Inputs are ra2bench/gamemd.exe and the read-only corpus _r281_lead/insn.tsv. No gamemd.exe launch. No whole-text capstone detail mode; use the TSV rows and small PE byte reads only.

Game-code question: the 22 callerless out-of-line vt pointer-store bodies from round16 are semantic entries placed at table offset 0 of strict 23 COL vt tables. Are any of those entries actually reachable as a virtual call target through a static register-indirect call site whose register can be tied to a stack slot that receives one of those exact vt table addresses?

Discriminator: H1 requires at least one complete chain consisting of (1) a decoded register-indirect call whose target is a table slot value equal to one of the 22 entries, (2) an object-pointer register with a static dataflow write from a stack slot, and (3) a vt-pointer store writing that same stack slot from an exact strict-table base immediate. H2 holds if the entries only coincide with slot values but no such instruction-level chain can be reconstructed. Weak co-occurrence in the same function without register or stack-slot identity is NOT H1.

Reproduce the strict predicate first from raw bytes: 23 COL tables with RTTI names, 7 slots each, 161 slot value entries, 121 distinct. The 22 callerless first-slot entries and their owner tables must be regenerated, not copied from any report. For each of the 22 entries, search the TSV for register-indirect call instructions with a displacement offset in 0..24 that can target the entry as a slot value, then in a bounded function window around each candidate (ret/int3 boundaries) search for decoded stores of the matching table base immediate to a stack slot and a decoded load of that same stack slot into the call base register. Use PE byte verification on every cited instruction.

One reproducible script must produce all output in a single run. Write it to _r295/round17/cardA/evidence_a.py and its full report to _r295/round17/cardA/result_a.txt plus a short SUMMARY_A.md. The script must print:
1. Input sha256 and strict predicate counts (23 tables, 161 entries, 121 distinct, 89 stores, 55 bodies, 48 callerless stores over 32 bodies, 22 first-slot entries).
2. For every first-slot entry: address, owner table, RTTI name, the store instruction address and bytes that write that entry, and any candidate dispatch call sites with call address, bytes, displacement offset, base register and the function boundary.
3. For each candidate chain: the exact stack-slot write instruction address and bytes, the exact load instruction address and bytes, the call instruction address and bytes, and an explicit H1 or H2 verdict.
4. Positive control: use the known real store at 0x5cbd8d writing 0x7ee938 into a stack slot; show the script can recover that stack-slot write from its bytes. Negative control: use fake table 0x7eeb00 and show zero recovered chains. A synthetic control with a fabricated stack-slot store plus load plus indirect call must produce exactly one recovered chain. Print PASS/FAIL for each control and total.
5. Self-check by reading each cited instruction bytes from the PE using ImageBase 0x400000 and section walk; print consistency count and fail if any mismatch.
6. sha256 of the script, inputs and outputs. All files LF only and contain no backtick characters.

Return a final short report with file paths, sha256 values, main verdict H1 or H2, and the count of fully qualified chains. Do not write to any invariant file. Do not edit FACT_INDEX or gate files. Do not claim runtime object identity.
