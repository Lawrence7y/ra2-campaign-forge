R299 AUDIT - independent recomputation of helper bodies, IAT names and immediate payloads

Independently recompute, in one self contained Python script and one command, all decoded body and import facts for the R299 static questions. Do not rely on either executor result. No prose verdict is needed; emit only numbers and assertions.

Inputs: _r281_lead/insn.tsv streamed once, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows. ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000.

Compute and print:
1. PE import table mapping for IAT slots 0x7e11a4, 0x7e11b0, 0x7e1250 and 0x7e1240, with DLL and imported name. Fake slots 0x7e11a5 and 0x7e11b1 as negative controls.
2. Exact decoded E8 rel32 edges into 0x7cbec1, 0x7cbeca, 0x7cbed3 and 0x7cbe1c, with all source addresses and bytes. Fake targets 0x7cbec2, 0x7cbecb, 0x7cbed4 and 0x7cbe1d included as negative controls.
3. Ret-bounded strict bodies under first-real-instruction convention at 0x7cbec1, 0x7cbeca, 0x7cbed3, 0x7cbe1c and 0x7c970c, with start, end, instruction count, byte count and full instruction rows.
4. Pattern counts inside each strict body in item 3: references to globals 0xb78bc0 and 0xb78bbc with read or write classification, E8 direct call targets decoded from bytes, indirect call slots, rep movsd or rep movsb, vtable literal immediate stores of 0x7e195c, 0x7edfac and 0x7f108c, 0x5518 operand writes and sub esp patterns. Fake globals 0xb78bc1 and 0xb78bbd counted as negative controls.
5. PE byte anchors of 32 bytes at 0x7cbec1, 0x7cbeca, 0x7cbed3, 0x7cbe1c, 0x7cbde4, 0x7cbdf5, 0x815dc0, 0x815dd0, 0x815dd4 and 0x815ddc, via section aware mapping. Print each as raw hex.
6. Printable ASCII substrings of length at least 4 in the four 0x815d immediate windows.
7. Assertions: PE and corpus hashes and row count match; 0x7e11a4 maps to one name and 0x7e11b0 to another, and neither is GetProcAddress; 0x7e1250 maps to GetProcAddress; fake slots and fake targets zero; fake globals zero; E8 at 0x7cbde4 decodes to 0x7cbe1c; all body rows and anchors nonempty; 0x815dd0 window contains an ASCII substring beginning with question mark A V.
8. Hash your result.txt at the end.

Deliverables under lead/next_re_20261117_r14/_r299/audit/: audit_r299.py and audit_out.txt. All files LF, zero CR bytes, zero backticks. Do not change gates, invariants or prior round directories. Requested budget 80 turns; deliver as soon as the reproducible result exists.
