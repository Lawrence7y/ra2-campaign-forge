# r329 q1 capacity cmp - executor A summary

Task ID: r329_q1_capacity_cmp
Role: executor
Family: hy4
Provider: magpie-anthropic
Model: work/cn:hy4flash-free

## Question

Within the three strict ret-bounded owner bodies that read count global 0x87cba4 at 0x7d48de, 0x7d4b96 and 0x7d5a32, is the 12-byte stride count compared against object field 0x50 as a capacity bound before any store into the record array?

## Evidence method

One self-contained Python script at _r329/a/evidence.py streams the decoded TSV twice: once globally to capture all ret rows, the three count reads, stride lea pairs, record writes, cmp/test rows, 0x50 rows and negative-token hits; a second bounded pass collects only the three ret-bounded address bands. PE header plus anchor windows are read directly with pefile and raw file seeks. No whole-section detail disassembly and no gamemd.exe launch. All output goes once to _r329/a/result.txt.

## Strict ret-bounded owner windows

- Owner 0x7d48de: prev ret 0x7d482b, next ret 0x7d4974, 105 rows.
- Owner 0x7d4b96: prev ret 0x7d4b91, next ret 0x7d4bce, 25 rows.
- Owner 0x7d5a32: prev ret 0x7d5a2d, next ret 0x7d5a67, 25 rows.

Each window has exactly one ret row inside (the trailing next ret). Attribution is unique.

## Key observations

Owner 0x7d48de:

- 0x7d48de mov ecx, dword ptr [0x87cba4] loads the count.
- 0x7d48e4 mov edx, dword ptr [esi + 0x50] loads the 0x50 field value into edx.
- 0x7d48ea lea ecx, [ecx + ecx*2] and 0x7d48ed lea ecx, [edx + ecx*4] compute the 12-byte stride using edx (the 0x50 field) as the base and ecx as the count multiplier.
- 0x7d48f0 cmp eax, ecx is the only compare combining the count-derived register ecx with another register, but eax is the record pointer from 0x7d48cc mov edi, dword ptr [eax + 8] / loop iteration, not the 0x50 field value. The compare tests the loop cursor against the stride end, not count against capacity.
- Earlier at 0x7d488d cmp dword ptr [esi + 0x50], edi compares the 0x50 field against sentinel 0x87cb20, before the count read, and is not a capacity bound.
- 0x50 rows in this window: 0x7d488d cmp, 0x7d48a0 mov store, 0x7d48b9 push, 0x7d48e4 mov load.
- Record-array writes 0x7d4b2c and 0x7d4b46 are outside this ret window, so no within-owner ordering against a record write exists.

Owner 0x7d4b96:

- 0x7d4b96 count read, 0x7d4ba9 / 0x7d4bac stride lea pair.
- Zero rows with 0x50 in the entire strict ret window.
- cmp/test rows: 0x7d4ba1 [edx+4] vs esi, 0x7d4bb2 eax vs edi, 0x7d4bb6 [eax+4] vs esi, 0x7d4bc1 eax vs ecx, 0x7d4bc5 [eax+4] vs esi. None combines a count-derived register with a 0x50 field value.
- 0x7d4bc1 cmp eax, ecx compares the loop cursor to ecx after the stride lea, again not against a 0x50 field.

Owner 0x7d5a32:

- 0x7d5a32 count read, 0x7d5a44 / 0x7d5a47 stride lea pair.
- Zero rows with 0x50 in the entire strict ret window.
- cmp/test rows: 0x7d5a3d [edx] vs esi, 0x7d5a4d eax vs edi, 0x7d5a51 [eax] vs esi, 0x7d5a5b eax vs ecx, 0x7d5a5f [eax] vs esi. None is a count-vs-0x50 capacity compare.

## Order check summary

All three owners contain the count read and the stride lea pair. Only owner 0x7d48de contains any 0x50 field load inside its strict ret window, and there the 0x50 value feeds the stride lea, not a compare. Owners 0x7d4b96 and 0x7d5a32 contain no 0x50 field value at all inside their strict ret windows. No owner exhibits a decoded cmp or test that combines the count-derived register with a value loaded from an address ending in 0x50 as a capacity bound before a record-array write.

## PE anchor verification

- 0x87cba4 maps to file offset 0x47cba4 in .data, dword 0a000000 (10).
- 0x87cb98 maps to 0x47cb98, dword 03000000 (3); 0x87cb9c maps to 0x47cb9c, dword 07000000 (7).
- All cited decoded rows have PE bytes matching their TSV bytes; full anchor table is in result.txt group 7.

## Controls

All controls pass in result.txt group 8: corpus and PE sha256 match, row count 1392706, parse failures zero, three positive exact count-read rows present, three fake addresses absent, three negative tokens zero hits, output zero CR and zero backticks.

## Verdict

VERDICT = H2

H1 is false as stated: the only owner with a 0x50 field value in its window uses that value in the stride lea, and its count-derived compare is against a loop cursor, not the field. Two owners have no 0x50 field value in their strict ret windows at all. H3 is ruled out because ret boundaries are unique and all cited rows are exact decoded rows.

## Deliverables

- _r329/a/evidence.py
- _r329/a/result.txt
- _r329/a/SUMMARY_A.md (this file)
