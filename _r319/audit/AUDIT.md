# R319 Independent Audit - Arena threshold and free-list layout

Role: auditor, family hy4, provider magpie-anthropic, model work/cn:hy4flash-free.
Target: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe.
Audit card: /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/R319_AUD.md.
Audit artifacts: /home/t628/projects/ra2-campaign-forge/_r319/audit/ only.

## Verdict

Both claims under audit are confirmed. Every measured check PASSED. Overall verdict: PASS.

Disposition of the two executor products was checked but nothing was trusted; all values below were recomputed from raw bytes and PE structures.

## Exact invocation and reproducibility

Working directory: /home/t628/projects/ra2-campaign-forge/_r319/audit
Command: python3 evidence.py
The script prints every anchor, byte row, token hit, xref, control result and claim verdict in one run, and writes audit_evidence.json plus AUDIT_REPORT.txt. Complete stdout is captured in run_output.txt.

Artifact hashes (sha256):
- evidence.py        3d0fe2efebc6669b6ecc2cabcfa300b5b582b0302951f2029d76c525e1e54cf6
- run_output.txt     bb2e2eb8bc1f93a5104af0d7152186a823e555cd2aaf437065b5289c64a3fe03
- audit_evidence.json 2453bd568c03de0405359ee996a02c49d69af689c38fd1ba4ce38aa8b290b661
- AUDIT_REPORT.txt   071375590c9a12c8f1a5328cc8e8e8c4d80aec4480372a747c3bc684c36ed307

## Claim results

C1 PE anchors PASS. SHA256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, file size 4825360 bytes, ImageBase 0x400000. Section .text VA 0x401000 RVA 0x1000 RAW 0x1000 VSZ 0x3df38d RSZ 0x3e0000; .rdata VA 0x7e1000 RVA 0x3e1000 RAW 0x3e1000 VSZ 0x30074 RSZ 0x31000; .data VA 0x812000 RVA 0x412000 RAW 0x412000 VSZ 0x367be4 RSZ 0x6c000. The audit card itself hashed 8cc5b08a095acc0afd06725ddcca50665d25e071874d888427b9bb054bf14fda.

C2 Getter and setter byte rows PASS. At 0x7cf762 bytes a1 84 c5 87 00, instruction mov eax, dword ptr [0x87c584], followed by c3 ret. At 0x7cf768 bytes 8b 44 24 04, instruction mov eax, dword ptr [esp+4], then cmp eax, 0x3f8, jbe 0x7cf776, xor eax, eax, ret. At 0x7cf776 bytes 6a 01, push 1. At 0x7cf778 bytes a3 84 c5 87 00, mov dword ptr [0x87c584], eax, then pop eax and ret at 0x7cf77d and 0x7cf77e. The setter accepts at most 0x3f8 before forcing the stored value to 1.

C3 Token classification PASS. Raw dword scan for 0x87c584 found exactly 5 hits, all in .text: 0x7c9475 inside cmp esi, dword ptr [0x87c584] (READ, bytes 3b3584c58700); 0x7cf763 inside the getter mov (READ, bytes a184c58700); 0x7cf779 inside the setter store at 0x7cf778 (WRITE, bytes a384c58700); 0x7d0f9c inside cmp esi, dword ptr [0x87c584] (READ, bytes 3b3584c58700); 0x7d339d inside cmp ebx, dword ptr [0x87c584] (READ, bytes 3b1d84c58700). Reads 4, writes 1, only write instruction 0x7cf778. The three hits at 0x7c9475, 0x7d0f9c and 0x7d339d are reads, not writes. No dword slots in .rdata or .data equal 0x7cf762 or 0x7cf768, hence no indirect table entry for either address.

C4 No direct E8/E9 callers PASS. Raw scan over the entire .text raw range found 81715 E8 opcodes and 9139 E9 opcodes; zero E8 and zero E9 rel32 references resolve to 0x7cf762, and zero resolve to 0x7cf768. Combined with C3 and the slot scan, the setter is reached only indirectly, not by a direct rel32 call or jump. No other code body writes 0x87c584 than the instruction at 0x7cf778.

C5 Sub-arena row layout PASS. Window 0x7cfeea through 0x7cff75 inclusive maps to file offset 0x3cfeea, length 140 bytes. Raw hex: 6a3f69c0040200005a8d8430440100008945fc89400889400483c0084a75f48bfb6a04c1e70f03790c6800100000680080000057ff1594127e0085c0750883c8ffe9930000008d97007000003bfa773c8d47108348f8ff8388ec0f0000ff8d88fc0f0000c740fcf00f000089088d88fcefffff894804c780e80f0000f00f000005001000008d48f03bca76c7. Symbolic state: edi = dword [ecx+0xc] + (ebx << 15), i.e. base plus ebx*0x1000; edx = edi + 0x7000; loop entry eax = edi + 0x10; increment add eax, 0x1000 at 0x7cff6a; terminal compare cmp ecx, edx with ecx = eax - 0x10 at 0x7cff72 and jbe 0x7cff3d at 0x7cff74; guard ja 0x7cff76 at 0x7cff38. Iterations 8, row bases relative to edi are 0x0, 0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x6000, 0x7000, stride 0x1000, terminal bound 0x7000. Allocation via IAT call is 0x8000 bytes, matching the ebx << 15 span. Store bytes all match at measured addresses: 0x7cff3d 8348f8ff or [eax-8], -1; 0x7cff41 8388ec0f0000ff or [eax+0xfec], -1; 0x7cff4e c740fcf00f0000 mov [eax-4], 0xff0; 0x7cff55 8908 mov [eax], ecx; 0x7cff5d 894804 mov [eax+4], ecx; 0x7cff60 c780e80f0000f00f0000 mov [eax+0xfe8], 0xff0. Header offset relative to row base is 0xc. Forward link delta is 0x1000 and backward link delta is -0x1000, so the chained writes use the same 0x1000 stride.

C6 IAT resolution PASS. IAT 0x7e1294 has RVA 0x3e1294, file offset 0x3e1294, raw bytes fe 0c 41 00; pefile resolves it to KERNEL32.dll VirtualAlloc. Argument pushes: 0x7cff0b push 4 (PAGE_READWRITE), 0x7cff13 push 0x1000 (MEM_COMMIT), 0x7cff18 push 0x8000 (dwSize), 0x7cff1d push edi (lpAddress).

C7 Controls PASS. Positive known E8 at 0x7cfbdf to 0x7cfe1c found once with rel32 0x238. Positive token at 0x7cf763 found once. Fake token 0x87c585 count 0. Fake address 0x7cf769 count 0. Wrong E8 target 0x7cfe1d count 0. Fake immediate 0x7010 absent from the window bytes and operands. Fake store offset 0xff1 absent from the window bytes and operands. Positive VirtualAlloc import and positive store bytes both pass. All controls pass.

## Executor issues observed, not relied upon

The cardA executor run_output.txt ends in an IndexError: its instruction_rows function calls md_lite.disasm_lite but indexes tuple element 4, which disasm_lite does not return, and no evidence.json was produced in _r319/cardA. The cardB executor AUDIT.md reports the expected conclusions, but its own source hard-codes the store table and derived fields rather than measuring them from decoded instructions; this audit instead derived every delta from the decoded operands and verified each store byte against the raw window.

## Scope and safety

Static analysis only. No gamemd.exe process was started, no injection, no system or service configuration was touched. All writes stayed inside /home/t628/projects/ra2-campaign-forge/_r319/audit/. Nothing was written to R14_COMMON, LEAD_LOCK, LEDGER, STATUS_BOARD or BOARD_ARCHIVE. No backticks appear in this report.
