# R321B Audit: allocator caller chains and argument provenance

## Scope and method

Target: gamemd.exe x86 PE at /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
Image base: 0x400000. Section .text VA 0x401000, raw 0x1000, virtual size 0x3df38d, raw size 0x3e0000.
SHA256 of target: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Target size: 4825360 bytes.

Method: raw E8/E9 displacement byte scan over the whole .text raw range, with per-candidate capstone alignment validation by disassembling from 32 bytes before each candidate and accepting only an instruction that starts exactly at the candidate address and whose mnemonic is call or jmp with the matching opcode. A total of 90848 raw E8/E9 opcodes were inspected. Linear disassembly with bytes was done for both required ranges and for the 80-byte allocator body. detail=True was not used for the wide scan and no whole-.text detail disassembly was performed.

## Exact invocation

cd /home/t628/projects/ra2-campaign-forge/_r321/cardB
python3 evidence.py > run_output.txt 2>&1

The single invocation prints every anchor, hash, token row, xref, instruction row and control result. The complete output is in run_output.txt (3407 lines). Structured results are in evidence.json.

## Deliverable hashes

evidence.py    sha256 6dd577cce9065cdb771180c80e1e7489acafe467972ab681d018072084ad0428
evidence.json  sha256 46519ce34845073305ccf1055d40b04291f84a5701ff48368bca4be51325e4d2
run_output.txt sha256 4372e2c4a477f87bcf8252920e2dd890dcfd712dc8e8565d679377f0cd838fde

## Required observation 1 and 2: call sites, boundaries, enclosing routines

Call site 0x7c8e1d, bytes e820060000, call target 0x7c9442.
Nearest preceding ret: 0x7c8e16. Nearest preceding int3 in disassembly: 0x7c8d1f. Nearest preceding 0xcc run start: 0x7c8d16. Nearest following ret: 0x7c8e24.
Enclosing body: 0x7c8df0 push ebp / mov ebp,esp at 0x7c8df1 ... 0x7c8e17 push 1 / 0x7c8e19 push dword ptr [esp+8] / 0x7c8e1d call / 0x7c8e22 pop ecx / 0x7c8e23 pop ecx / 0x7c8e24 ret.
The enclosing routine entry measured by inbound E8 xrefs is 0x7c8df0 (11 validated E8 calls), not 0x7c8e17. Address 0x7c8e17 is a tail block inside that routine and has 2747 validated E8 xrefs; it is a separate entry point reached by a very large number of callers.

Call site 0x7c943a, bytes e803000000, call target 0x7c9442.
Nearest preceding ret: 0x7c942f. Nearest preceding 0xcc run start: 0x7c937a. Nearest following ret: 0x7c9441.
Enclosing body: 0x7c93e8 push esi ... 0x7c942f ret, then 0x7c9430 push dword ptr [0xb782c4] / 0x7c9436 push dword ptr [esp+8] / 0x7c943a call / 0x7c943f pop ecx / 0x7c9440 pop ecx / 0x7c9441 ret.
The enclosing routine entry measured by inbound E8 xrefs is 0x7c93e8 (141 validated E8 calls), not 0x7c9430. Address 0x7c9430 is a tail block with 48 validated E8 xrefs.

The two allocator call sites are separated by a ret at 0x7c8e24 and by a further routine ending at 0x7c942f. They are not two retry branches in one frame.

## Required observation 3: all raw E8 and E9 xrefs

Target 0x7c9442, allocator: raw matches 2, capstone-validated 2, addresses 0x7c8e1d and 0x7c943a, both E8.
Target 0x7c8df0, enclosing entry for call 1: raw 12, validated 11 addresses: 0x401215, 0x401283, 0x551689, 0x55dc28, 0x5bed82, 0x5c083a, 0x773770, 0x7739d6, 0x773c3e, 0x774ef3, 0x774f02.
Target 0x7c93e8, enclosing entry for call 2: raw 172, validated 141. First 20 addresses: 0x4087d7, 0x409d04, 0x433951, 0x433b6e, 0x434a51, 0x473de0, 0x47aad6, 0x47ad28, 0x47add6, 0x525822, 0x525d93, 0x52602b, 0x5261df, 0x52621e, 0x52638a, 0x5263ae, 0x5263c1, 0x52893d, 0x528951, 0x52aafe. Full list in run_output.txt and evidence.json.
Target 0x7c8e17, tail block 1: raw 2832, validated 2747; full list in evidence.json.
Target 0x7c9430, tail block 2: raw 54, validated 48; full list in evidence.json.
Negative control target 0x7c9443: raw 0, validated 0.
Negative control target 0x7c8d81: raw 0, validated 0.

The xref scan includes both E8 and E9 opcodes; all validated hits listed here are E8. Raw-only matches that failed alignment validation are recorded as counts but not accepted as real xrefs.

## Required observation 4: argument provenance

Call site 0x7c8e1d: the value at esp+8 at the moment of the call comes from the preceding push at 0x7c8e19, which reads dword ptr [esp+8] after 0x7c8e17 pushed immediate 1. Before that push, esp+8 referred to the first caller argument of the enclosing routine entered at 0x7c8df0. There is no store to that stack slot inside the tail block; the value origin is the caller argument of the enclosing routine, forwarded as the immediate-size argument. The 40 preceding instructions are printed in run_output.txt; the relevant token rows are 0x7c8e17 6a01 push 1 and 0x7c8e19 ff742408 push dword ptr [esp+8].

Call site 0x7c943a: the value at esp+8 at the moment of the call comes from the preceding push at 0x7c9436, which reads dword ptr [esp+8] after 0x7c9430 pushed dword ptr [0xb782c4], a global. The global is therefore the first pushed argument and the [esp+8] read obtains the next caller-supplied stack argument of the routine entered at 0x7c93e8. The origin differs from call 1: call 1 pushes an immediate 1, call 2 pushes the value loaded from global 0xb782c4. The 40 preceding instructions are printed in run_output.txt; the relevant token rows are 0x7c9430 ff35c482b700 push dword ptr [0xb782c4] and 0x7c9436 ff742408 push dword ptr [esp+8].

Global 0xb782c4 lies in the virtual .data range beyond file-backed bytes, so its runtime value cannot be measured statically from this file; the push instruction and its displacement are measured directly.

## Required observation 5: allocator body

First 80 bytes at 0x7c9442:
837c2404e07722ff742404e81c00000085c0597516394424087410ff742404e88272000085c05975de33c0c3568b7424083b3584c587005777216a09e87245000056e88a6600006a098bf8e8c4450000

Measured disassembly:
0x7c9442 cmp dword ptr [esp+4], -0x20
0x7c9447 ja 0x7c946b
0x7c9449 push dword ptr [esp+4]
0x7c944d call 0x7c946e
0x7c9452 test eax,eax
0x7c9454 pop ecx
0x7c9455 jne 0x7c946d
0x7c9457 cmp dword ptr [esp+8], eax
0x7c945b je 0x7c946d
0x7c945d push dword ptr [esp+4]
0x7c9461 call 0x7d06e8
0x7c9466 test eax,eax
0x7c9468 pop ecx
0x7c9469 jne 0x7c9449
0x7c946b xor eax,eax
0x7c946d ret

The retry loop is internal to the allocator: the branch at 0x7c9469 returns to 0x7c9449 within the same routine. The two inbound calls are not retry branches of one enclosing frame.

## Required observation 6: controls

POS1 E8 at 0x7c944d bytes e81c000000 measured target 0x7c946e, expected 0x7c946e: PASS.
POS2 E8 at 0x7c9484 bytes e88a660000 measured target 0x7cfb13, expected 0x7cfb13: PASS.
POS3 bytes at 0x7c9442 measured 837c2404e0, expected 837c2404e0: PASS.
POS4 allocator E8 xrefs measured 0x7c8e1d and 0x7c943a, expected the same: PASS.
POS5 distinct enclosing entries measured 0x7c8df0 and 0x7c93e8: PASS.
NEG1 fake allocator target 0x7c9443 measured 0 xrefs: PASS.
NEG2 fake enclosing start 0x7c8d81 measured 0 xrefs: PASS.

All seven controls pass.

## Verdict

H2 is supported. The two E8 calls to 0x7c9442 belong to distinct enclosing routines with independent callers (0x7c8df0 with 11 validated inbound E8 calls and 0x7c93e8 with 141 validated inbound E8 calls, plus distinct tail entries 0x7c8e17 with 2747 and 0x7c9430 with 48). Their argument origins differ: call 1 pushes immediate 1 before forwarding the enclosing caller argument, call 2 pushes a value loaded from global 0xb782c4 before forwarding the enclosing caller argument. H1 is rejected because a ret at 0x7c8e24 and a separate ret at 0x7c942f separate the two call sites, and the enclosing entries have independent xref sets.

## Limits

All numbers were measured from the file with the stated script. The runtime value of global 0xb782c4 is not present in the file-backed image and was not guessed. Raw E8/E9 candidates that fail capstone alignment validation are reported as raw counts only and are not counted as xrefs.
