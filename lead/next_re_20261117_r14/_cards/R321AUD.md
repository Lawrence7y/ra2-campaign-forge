# R321 Card AUD: Independent cross-check of R321A and R321B

Task ID: R321AUD
Role: static-auditor
Requested rounds: 80 (deliver as soon as reproducible evidence is obtained)

Question: do cards R321A and R321B correctly conclude H2 for both questions, namely no static indirect dispatch route reaches the 0x87c584 threshold accessors, and the two retry allocator call sites belong to two distinct enclosing routines with independent argument origins?

Discriminating observation: one command must independently recompute from raw bytes, without importing either executor script, all of the following. First, the SHA256 and PE section anchors of gamemd.exe. Second, the exact byte sequences at 0x7cf762, 0x7cf768, 0x7c9442, 0x7c8e1d and 0x7c943a. Third, a raw E8 and E9 rel32 scan of .text to 0x7cf762, 0x7cf768, 0x7c9442, fake 0x7cf769 and fake 0x7c9443, with all matching addresses. Fourth, little-endian dword census for 0x7cf768, 0x7cf762, 0x3cf768, 0x3cf762, 0xf768, 0xf762, 0x87c584 and fake 0x87c585 across .text, .rdata and .data, with per-value hit counts and addresses. Fifth, for the 0xf768 and 0xf762 hits, list the disassembly rows for 20 bytes around each hit and classify whether any is a code-address table feeding an indirect call to the accessor. Sixth, at the two retry call sites, print 30 instructions before each call and identify the enclosing routine by the nearest preceding push ebp and mov ebp,esp prologue, then report all raw E8 and E9 xrefs to each routine entry. Seventh, resolve the raw file offset and dword value of global 0xb782c4. Eighth, state independently whether each card conclusion is AGREE or DISAGREE and list any executor error found.

Target: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe x86 PE, ImageBase 0x400000, .text VA 0x401000 raw 0x1000 virtual size 0x3df38d raw size 0x3e0000. Use pefile for sections and capstone CS_MODE_32.

Use capstone disasm_lite for any scan wider than 64KB. Only open detail=True on a handful of hit windows. Never call md.disasm() on the whole .text with detail=True. All scripts in /home/t628/projects/ra2-campaign-forge/_r321/audit/ and must carry positive and negative controls. All numbers must be measured, never estimated.

Deliverables in _r321/audit/: evidence.py, evidence.json, AUDIT.md, run_output.txt. One command from evidence.py must output every anchor, hash, token row, xref, instruction row and control result. Report the exact invocation and complete output. No backticks in card or report.

Positive controls: known E8 at 0x7c9484 targeting 0x7cfb13, known token bytes a184c58700c3 at 0x7cf762, known E8 at 0x7c944d targeting 0x7c946e. Negative controls: fake target 0x7c9443, fake token 0x87c585, fake accessor 0x7cf769.
