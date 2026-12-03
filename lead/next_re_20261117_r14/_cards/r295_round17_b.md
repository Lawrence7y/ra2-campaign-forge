R295 ROUND17 CARD B: shared-constructor test for the 17 cross-type caller bodies

Static only. Inputs are ra2bench/gamemd.exe and the read-only corpus _r281_lead/insn.tsv. No gamemd.exe launch. No whole-text capstone detail mode; use the TSV rows and small PE byte reads only.

Game-code question: round16 found 17 caller bodies whose out-of-line vt pointer stores span more than one RTTI element type. Are these genuine shared constructors that initialize one this object with multiple vt pointers, or are they merely code-sharing or code layout coincidences?

Discriminator: H1 requires that within a single function body at least two distinct RTTI-typed vt stores write to the same this-pointer-derived base register or the same stack-slot object pointer, with a consistent negative stack offset such as [reg-4], [reg+0], or [reg+8] relative to a single captured this. H2 holds if multiple RTTI types occur only through unrelated registers, different stack slots, or calls to separate subconstructors without a common this-pointer dataflow. Multiple types in one body alone is NOT H1.

Reproduce the 17 bodies from raw bytes: rebuild strict 23 COL tables, 161 slot values and their RTTI names, the 89 out-of-line stores and 55 bodies, the 41 caller-having stores over 37 caller bodies, then select the 17 with at least two distinct RTTI names. For each body, decode the function start and ret boundary, trace the this-pointer register through pushes, moves, and lea, and classify every multi-type store as same-this, different-this, or indeterminate. Print the exact instruction address, bytes, store destination operands, table immediate, RTTI name, and the this-source instruction address and bytes for every cited store.

One reproducible script must produce all output in a single run. Write it to _r295/round17/cardB/evidence_b.py and its full report to _r295/round17/cardB/result_b.txt plus a short SUMMARY_B.md. The script must print:
1. Input sha256 and rebuilt predicate counts (23 tables, 161 entries, 121 distinct, 89 stores, 55 bodies, 41 caller stores, 37 caller bodies, 17 cross-type bodies).
2. For each of the 17 bodies: function range, ret count, direct caller count, number of distinct RTTI names, and a table of each store with address, bytes, table immediate, RTTI name, destination operand and this-pointer classification.
3. Aggregate counts: same-this cross-type bodies, different-this bodies, indeterminate bodies, and the maximum distinct-name body. Give overall verdict H1 or H2.
4. Positive control: the known real store at 0x5cbd8d and its this-relative destination must be recovered. Negative control: fake table 0x7eeb00 must produce zero RTTI mappings. A synthetic same-this two-store case must classify H1. Print PASS/FAIL for each control and total.
5. Verify every cited instruction bytes against the PE with ImageBase 0x400000 and section walk; print consistency count and fail if any mismatch.
6. sha256 of the script, inputs and outputs. All files LF only and contain no backtick characters.

Return a final short report with file paths, sha256 values, main verdict H1 or H2, and counts of same-this, different-this and indeterminate cross-type bodies. Do not write to any invariant file. Do not edit FACT_INDEX or gate files. Do not claim runtime object identity.
