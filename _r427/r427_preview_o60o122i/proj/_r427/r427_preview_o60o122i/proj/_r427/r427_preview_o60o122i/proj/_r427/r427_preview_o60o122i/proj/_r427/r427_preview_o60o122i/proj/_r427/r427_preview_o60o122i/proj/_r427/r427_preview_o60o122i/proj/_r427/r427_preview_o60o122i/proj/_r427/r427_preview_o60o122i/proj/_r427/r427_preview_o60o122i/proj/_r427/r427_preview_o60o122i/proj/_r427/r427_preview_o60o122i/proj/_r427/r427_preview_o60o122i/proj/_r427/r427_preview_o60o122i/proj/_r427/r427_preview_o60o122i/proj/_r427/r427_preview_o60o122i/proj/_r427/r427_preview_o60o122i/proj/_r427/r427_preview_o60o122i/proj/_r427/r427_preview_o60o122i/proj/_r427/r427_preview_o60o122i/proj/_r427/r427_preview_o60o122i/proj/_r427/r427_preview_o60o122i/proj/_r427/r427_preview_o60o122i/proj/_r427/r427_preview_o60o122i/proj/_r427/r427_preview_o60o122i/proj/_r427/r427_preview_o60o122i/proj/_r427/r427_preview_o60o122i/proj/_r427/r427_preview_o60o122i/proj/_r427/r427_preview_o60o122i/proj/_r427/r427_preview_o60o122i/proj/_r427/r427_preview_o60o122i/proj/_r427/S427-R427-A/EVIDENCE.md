# S427-R427-A 证据文件

- 实际轮次: TBD（主会话从调度结果回填）
- 耗时: TBD（主会话从调度结果回填）
- OVERTIME: TBD（主会话从调度结果回填）
- EXE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476（实测，匹配预期）
- 采集方式: 单个 Python 脚本一次执行完成全部取证；本文件由该次执行一次性生成

```text
=== S427-R427-A SINGLE-SHOT STATIC FORENSICS ===
EXE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
SHA256 measured: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SHA256 expected: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SHA256 MATCH: True

=== SECTION TABLE ===
| Name | VA | VSize | RawSize | RawPtr | Chars |
|---|---|---|---|---|---|
| .text | 0x00401000 | 0x003df38d | 0x003e0000 | 0x00001000 | 0x60000020 |
| .rdata | 0x007e1000 | 0x00030074 | 0x00031000 | 0x003e1000 | 0x40000040 |
| .data | 0x00812000 | 0x00367be4 | 0x0006c000 | 0x00412000 | 0xc0000040 |
| .rsrc | 0x00b7a000 | 0x00018128 | 0x00019000 | 0x0047e000 | 0x40000040 |
| .detour | 0x00b93000 | 0x00002718 | 0x00003000 | 0x00497000 | 0xc0000040 |
ImageBase: 0x00400000
EntryPoint(VAddr): 0x007cd80f

=== 1. 0x47ae10 FUNCTION BODY (lite, entry -> first ret) ===
entry: 0x0047ae10 ; first_ret: 0x0047aeed ; body bytes: 222 ; instructions: 82
| VA | Bytes | Mnemonic | Operands | Mark |
|---|---|---|---|---|
| 0x0047ae10 | 8b442404 | mov | eax, dword ptr [esp + 4] |  |
| 0x0047ae14 | 81ec04010000 | sub | esp, 0x104 |  |
| 0x0047ae1a | 53 | push | ebx |  |
| 0x0047ae1b | 55 | push | ebp |  |
| 0x0047ae1c | 56 | push | esi |  |
| 0x0047ae1d | 57 | push | edi |  |
| 0x0047ae1e | 8bd9 | mov | ebx, ecx |  |
| 0x0047ae20 | 50 | push | eax |  |
| 0x0047ae21 | e85a70fbff | call | 0x431e80 |  |
| 0x0047ae26 | 8a4354 | mov | al, byte ptr [ebx + 0x54] |  |
| 0x0047ae29 | 84c0 | test | al, al |  |
| 0x0047ae2b | 0f85bf000000 | jne | 0x47aef0 |  |
| 0x0047ae31 | a110e48900 | mov | eax, dword ptr [0x89e410] |  |
| 0x0047ae36 | 85c0 | test | eax, eax |  |
| 0x0047ae38 | 0f84b2000000 | je | 0x47aef0 |  |
| 0x0047ae3e | 6a00 | push | 0 |  |
| 0x0047ae40 | 8bcb | mov | ecx, ebx |  |
| 0x0047ae42 | e8c970fbff | call | 0x431f10 |  |
| 0x0047ae47 | 84c0 | test | al, al |  |
| 0x0047ae49 | 0f85a1000000 | jne | 0x47aef0 |  |
| 0x0047ae4f | 8b2d10e48900 | mov | ebp, dword ptr [0x89e410] |  |
| 0x0047ae55 | 85ed | test | ebp, ebp |  |
| 0x0047ae57 | 7474 | je | 0x47aecd |  |
| 0x0047ae59 | 8b7d04 | mov | edi, dword ptr [ebp + 4] |  |
| 0x0047ae5c | 83c9ff | or | ecx, 0xffffffff |  |
| 0x0047ae5f | 33c0 | xor | eax, eax |  |
| 0x0047ae61 | 8d542410 | lea | edx, [esp + 0x10] |  |
| 0x0047ae65 | f2ae | repne scasb | al, byte ptr es:[edi] |  |
| 0x0047ae67 | f7d1 | not | ecx |  |
| 0x0047ae69 | 2bf9 | sub | edi, ecx |  |
| 0x0047ae6b | 8bc1 | mov | eax, ecx |  |
| 0x0047ae6d | 8bf7 | mov | esi, edi |  |
| 0x0047ae6f | 8bfa | mov | edi, edx |  |
| 0x0047ae71 | 8d542410 | lea | edx, [esp + 0x10] |  |
| 0x0047ae75 | c1e902 | shr | ecx, 2 |  |
| 0x0047ae78 | f3a5 | rep movsd | dword ptr es:[edi], dword ptr [esi] |  |
| 0x0047ae7a | 8bc8 | mov | ecx, eax |  |
| 0x0047ae7c | 33c0 | xor | eax, eax |  |
| 0x0047ae7e | 83e103 | and | ecx, 3 |  |
| 0x0047ae81 | f3a4 | rep movsb | byte ptr es:[edi], byte ptr [esi] |  |
| 0x0047ae83 | 8bbc2418010000 | mov | edi, dword ptr [esp + 0x118] |  |
| 0x0047ae8a | 83c9ff | or | ecx, 0xffffffff |  |
| 0x0047ae8d | f2ae | repne scasb | al, byte ptr es:[edi] |  |
| 0x0047ae8f | f7d1 | not | ecx |  |
| 0x0047ae91 | 2bf9 | sub | edi, ecx |  |
| 0x0047ae93 | 8bf7 | mov | esi, edi |  |
| 0x0047ae95 | 8bfa | mov | edi, edx |  |
| 0x0047ae97 | 8bd1 | mov | edx, ecx |  |
| 0x0047ae99 | 83c9ff | or | ecx, 0xffffffff |  |
| 0x0047ae9c | f2ae | repne scasb | al, byte ptr es:[edi] |  |
| 0x0047ae9e | 8bca | mov | ecx, edx |  |
| 0x0047aea0 | 4f | dec | edi |  |
| 0x0047aea1 | c1e902 | shr | ecx, 2 |  |
| 0x0047aea4 | f3a5 | rep movsd | dword ptr es:[edi], dword ptr [esi] |  |
| 0x0047aea6 | 8bca | mov | ecx, edx |  |
| 0x0047aea8 | 8d442410 | lea | eax, [esp + 0x10] |  |
| 0x0047aeac | 83e103 | and | ecx, 3 |  |
| 0x0047aeaf | 50 | push | eax |  |
| 0x0047aeb0 | f3a4 | rep movsb | byte ptr es:[edi], byte ptr [esi] |  |
| 0x0047aeb2 | 8bcb | mov | ecx, ebx |  |
| 0x0047aeb4 | e8c76ffbff | call | 0x431e80 |  |
| 0x0047aeb9 | 6a00 | push | 0 |  |
| 0x0047aebb | 8bcb | mov | ecx, ebx |  |
| 0x0047aebd | e84e70fbff | call | 0x431f10 |  |
| 0x0047aec2 | 84c0 | test | al, al |  |
| 0x0047aec4 | 7516 | jne | 0x47aedc |  |
| 0x0047aec6 | 8b6d00 | mov | ebp, dword ptr [ebp] |  |
| 0x0047aec9 | 85ed | test | ebp, ebp |  |
| 0x0047aecb | 758c | jne | 0x47ae59 |  |
| 0x0047aecd | 8b842418010000 | mov | eax, dword ptr [esp + 0x118] |  |
| 0x0047aed4 | 8bcb | mov | ecx, ebx |  |
| 0x0047aed6 | 50 | push | eax |  |
| 0x0047aed7 | e8a46ffbff | call | 0x431e80 |  |
| 0x0047aedc | 8b13 | mov | edx, dword ptr [ebx] | MOV_EDX_EBX |
| 0x0047aede | 8bcb | mov | ecx, ebx |  |
| 0x0047aee0 | ff5204 | call | dword ptr [edx + 4] | CALL_EDX_PLUS4,CALL_EDX_INDIRECT |
| 0x0047aee3 | 5f | pop | edi |  |
| 0x0047aee4 | 5e | pop | esi |  |
| 0x0047aee5 | 5d | pop | ebp |  |
| 0x0047aee6 | 5b | pop | ebx |  |
| 0x0047aee7 | 81c404010000 | add | esp, 0x104 |  |
| 0x0047aeed | c20400 | ret | 4 |  |

=== 1b. PATTERN CENSUS (function body only) ===
MOV_EDX_EBX: 0x0047aedc
MOV_EDX_EBX_DISP: NOT_FOUND
CALL_EDX_PLUS4: 0x0047aee0
CALL_EDX_INDIRECT: 0x0047aee0
CALL_EAX_INDIRECT: NOT_FOUND
byte-pattern 8B13 mov edx,[ebx] in 0x1000 window: 0x0047aedc
byte-pattern FF5204 call [edx+4] in 0x1000 window: 0x0047aee0
byte-pattern FF5208 call [edx+8] in 0x1000 window: 0x0047af42
byte-pattern FF5040 call [eax+0x40] in 0x1000 window: 0x0047af2a
body E8 direct calls: 0x0047ae21 -> 0x00431e80,0x0047ae42 -> 0x00431f10,0x0047aeb4 -> 0x00431e80,0x0047aebd -> 0x00431f10,0x0047aed7 -> 0x00431e80

=== 2. EBX BACK-TRACE (0x80 bytes before each edx indirect call) ===
edx indirect call sites in function body: 0x0047aee0

-- call site 0x0047aee0 --
lookback window: [0x0047ae60, 0x0047aee0], instructions=50
| VA | Bytes | lite mnemonic | lite operands | detail source |
|---|---|---|---|---|
ebx defining writes in lookback: NOT_FOUND

-- EBX origin chain over entire function body (all writes to ebx) --
| VA | Bytes | Mnemonic | Operands |
|---|---|---|---|
| 0x0047ae1e | 8bd9 | mov | ebx, ecx |
| 0x0047aee6 | 5b | pop | ebx |
earliest ebx write: 0x0047ae1e  mov ebx, ecx
=> ebx is caller-derived (ECX this-pointer) at 0x47ae1e; no static constant/global anchor for ebx value itself in this function.

=== 3. 0x7e1668 TABLE: 20 DWORDS ===
| Index | VA | Content |
|---|---|---|
| 0 | 0x007e1668 | 0x00401950 |
| 1 | 0x007e166c | 0x00401940 |
| 2 | 0x007e1670 | 0x0047ae10 |
| 3 | 0x007e1674 | 0x0065d150 |
| 4 | 0x007e1678 | 0x0065d190 |
| 5 | 0x007e167c | 0x00431f10 |
| 6 | 0x007e1680 | 0x00431f30 |
| 7 | 0x007e1684 | 0x0047aab0 |
| 8 | 0x007e1688 | 0x0047af10 |
| 9 | 0x007e168c | 0x004322a0 |
| 10 | 0x007e1690 | 0x004324b0 |
| 11 | 0x007e1694 | 0x004325a0 |
| 12 | 0x007e1698 | 0x00432050 |
| 13 | 0x007e169c | 0x004325c0 |
| 14 | 0x007e16a0 | 0x0065d1f0 |
| 15 | 0x007e16a4 | 0x0065d240 |
| 16 | 0x007e16a8 | 0x0065ca70 |
| 17 | 0x007e16ac | 0x007fa590 |
| 18 | 0x007e16b0 | 0x004019a0 |
| 19 | 0x007e16b4 | 0x00401940 |
table VA range: [0x007e1668, 0x007e16b4] (inclusive)

E8 scan: coarse bytes.find across .text (4063232 bytes), candidate sites verified with lite disasm only.
E8 call SITES landing on table dwords: 108
DISTINCT E8 TARGETS in table (should be 13 per R426): 13
distinct target set: 0x00431f10,0x00432050,0x004322a0,0x004324b0,0x004325a0,0x004325c0,0x0047aab0,0x0047ae10,0x0047af10,0x0065d150,0x0065d190,0x0065d1f0,0x0065d240
table entries hit by >=1 E8: 0x007e1670(idx 2)=0x0047ae10,0x007e1674(idx 3)=0x0065d150,0x007e1678(idx 4)=0x0065d190,0x007e167c(idx 5)=0x00431f10,0x007e1684(idx 7)=0x0047aab0,0x007e1688(idx 8)=0x0047af10,0x007e168c(idx 9)=0x004322a0,0x007e1690(idx 10)=0x004324b0,0x007e1694(idx 11)=0x004325a0,0x007e1698(idx 12)=0x00432050,0x007e169c(idx 13)=0x004325c0,0x007e16a0(idx 14)=0x0065d1f0,0x007e16a4(idx 15)=0x0065d240
table entries NOT hit by any E8: 0x007e1668(idx 0)=0x00401950,0x007e166c(idx 1)=0x00401940,0x007e1680(idx 6)=0x00431f30,0x007e16a8(idx 16)=0x0065ca70,0x007e16ac(idx 17)=0x007fa590,0x007e16b0(idx 18)=0x004019a0,0x007e16b4(idx 19)=0x00401940

| Call site | E8 target | table index | table VA |
|---|---|---|---|
| 0x00473a1f | 0x0047ae10 | 2 | 0x007e1670 |
| 0x00473a6b | 0x0047ae10 | 2 | 0x007e1670 |
| 0x00473b07 | 0x00432050 | 12 | 0x007e1698 |
| 0x00473b84 | 0x004322a0 | 9 | 0x007e168c |
| 0x00473bf3 | 0x004324b0 | 10 | 0x007e1690 |
| 0x00473c15 | 0x00431f10 | 5 | 0x007e167c |
| 0x00473c48 | 0x004325a0 | 11 | 0x007e1694 |
| 0x00473ca2 | 0x00431f10 | 5 | 0x007e167c |
| 0x00473cfc | 0x004325c0 | 13 | 0x007e169c |
| 0x00473d2d | 0x00431f10 | 5 | 0x007e167c |
| 0x00473e2b | 0x0047aab0 | 7 | 0x007e1684 |
| 0x00473e40 | 0x0047aab0 | 7 | 0x007e1684 |
| 0x00473e5e | 0x0065d1f0 | 14 | 0x007e16a0 |
| 0x00473eb9 | 0x0047ae10 | 2 | 0x007e1670 |
| 0x00473f14 | 0x0065d240 | 15 | 0x007e16a4 |
| 0x00473f71 | 0x0047ae10 | 2 | 0x007e1670 |
| 0x00473fcc | 0x0047ae10 | 2 | 0x007e1670 |
| 0x0047a9e9 | 0x0047ae10 | 2 | 0x007e1670 |
| 0x0047aa1e | 0x0047ae10 | 2 | 0x007e1670 |
| 0x0047ae42 | 0x00431f10 | 5 | 0x007e167c |
| 0x0047aebd | 0x00431f10 | 5 | 0x007e167c |
| 0x0047af15 | 0x004325c0 | 13 | 0x007e169c |
| 0x005bb4ce | 0x0065d190 | 4 | 0x007e1678 |
| 0x005e842a | 0x0065d190 | 4 | 0x007e1678 |
| 0x005fba2d | 0x0065d190 | 4 | 0x007e1678 |
| 0x00694208 | 0x0065d190 | 4 | 0x007e1678 |
| 0x0069472f | 0x0065d190 | 4 | 0x007e1678 |
| 0x00764a3f | 0x00431f10 | 5 | 0x007e167c |
| 0x00764ab7 | 0x004325c0 | 13 | 0x007e169c |
| 0x00764db6 | 0x00431f10 | 5 | 0x007e167c |
| 0x00764e10 | 0x004325c0 | 13 | 0x007e169c |
| 0x00765098 | 0x0047af10 | 8 | 0x007e1688 |
| 0x007650a2 | 0x00431f10 | 5 | 0x007e167c |
| 0x007650af | 0x0065d150 | 3 | 0x007e1674 |
| 0x007650b8 | 0x004325c0 | 13 | 0x007e169c |
| 0x007650c8 | 0x0047af10 | 8 | 0x007e1688 |
| 0x007650e0 | 0x004325c0 | 13 | 0x007e169c |
| 0x0076517e | 0x0047af10 | 8 | 0x007e1688 |
| 0x00765249 | 0x0047af10 | 8 | 0x007e1688 |
| 0x00765253 | 0x00431f10 | 5 | 0x007e167c |
| 0x00765260 | 0x0065d150 | 3 | 0x007e1674 |
| 0x00765269 | 0x004325c0 | 13 | 0x007e169c |
| 0x00765279 | 0x0047af10 | 8 | 0x007e1688 |
| 0x00765291 | 0x004325c0 | 13 | 0x007e169c |
| 0x00765339 | 0x0047af10 | 8 | 0x007e1688 |
| 0x00765498 | 0x0047af10 | 8 | 0x007e1688 |
| 0x007654a2 | 0x00431f10 | 5 | 0x007e167c |
| 0x007654af | 0x0065d150 | 3 | 0x007e1674 |
| 0x007654b8 | 0x004325c0 | 13 | 0x007e169c |
| 0x007654c8 | 0x0047af10 | 8 | 0x007e1688 |
| 0x007654e0 | 0x004325c0 | 13 | 0x007e169c |
| 0x0076553e | 0x0047af10 | 8 | 0x007e1688 |
| 0x00765597 | 0x0047af10 | 8 | 0x007e1688 |
| 0x007655a2 | 0x00431f10 | 5 | 0x007e167c |
| 0x007655af | 0x0065d150 | 3 | 0x007e1674 |
| 0x007655b8 | 0x004325c0 | 13 | 0x007e169c |
| 0x007655c8 | 0x0047af10 | 8 | 0x007e1688 |
| 0x007655e1 | 0x004325c0 | 13 | 0x007e169c |
| 0x0076957a | 0x0047af10 | 8 | 0x007e1688 |
| 0x007695da | 0x004325c0 | 13 | 0x007e169c |
| 0x00769b3b | 0x0047af10 | 8 | 0x007e1688 |
| 0x00769b5f | 0x0047af10 | 8 | 0x007e1688 |
| 0x00778760 | 0x00431f10 | 5 | 0x007e167c |
| 0x0077876d | 0x0065d150 | 3 | 0x007e1674 |
| 0x00778776 | 0x004325c0 | 13 | 0x007e169c |
| 0x00778786 | 0x0047af10 | 8 | 0x007e1688 |
| 0x00778790 | 0x00431f10 | 5 | 0x007e167c |
| 0x00778808 | 0x004325c0 | 13 | 0x007e169c |
| 0x00778a4c | 0x00431f10 | 5 | 0x007e167c |
| 0x00778a5c | 0x0065d150 | 3 | 0x007e1674 |
| 0x00778a68 | 0x004325c0 | 13 | 0x007e169c |
| 0x00778a7b | 0x0047af10 | 8 | 0x007e1688 |
| 0x00778a88 | 0x00431f10 | 5 | 0x007e167c |
| 0x00778b34 | 0x004325c0 | 13 | 0x007e169c |
| 0x0077974c | 0x00431f10 | 5 | 0x007e167c |
| 0x007797e6 | 0x004325c0 | 13 | 0x007e169c |
| 0x0077984f | 0x00431f10 | 5 | 0x007e167c |
| 0x0077985c | 0x0065d150 | 3 | 0x007e1674 |
| 0x00779865 | 0x004325c0 | 13 | 0x007e169c |
| 0x00779875 | 0x0047af10 | 8 | 0x007e1688 |
| 0x007798e2 | 0x00431f10 | 5 | 0x007e167c |
| 0x0077995c | 0x00431f10 | 5 | 0x007e167c |
| 0x007799f6 | 0x004325c0 | 13 | 0x007e169c |
| 0x00779a5f | 0x00431f10 | 5 | 0x007e167c |
| 0x00779a6c | 0x0065d150 | 3 | 0x007e1674 |
| 0x00779a75 | 0x004325c0 | 13 | 0x007e169c |
| 0x00779a85 | 0x0047af10 | 8 | 0x007e1688 |
| 0x00779af2 | 0x00431f10 | 5 | 0x007e167c |
| 0x00779b6f | 0x00431f10 | 5 | 0x007e167c |
| 0x00779bfb | 0x004325c0 | 13 | 0x007e169c |
| 0x00779caf | 0x00431f10 | 5 | 0x007e167c |
| 0x00779cbc | 0x0065d150 | 3 | 0x007e1674 |
| 0x00779cc5 | 0x004325c0 | 13 | 0x007e169c |
| 0x00779cd5 | 0x0047af10 | 8 | 0x007e1688 |
| 0x00779d42 | 0x00431f10 | 5 | 0x007e167c |
| 0x00779def | 0x00431f10 | 5 | 0x007e167c |
| 0x00779e7b | 0x004325c0 | 13 | 0x007e169c |
| 0x00779f2f | 0x00431f10 | 5 | 0x007e167c |
| 0x00779f3c | 0x0065d150 | 3 | 0x007e1674 |
| 0x00779f45 | 0x004325c0 | 13 | 0x007e169c |
| 0x00779f55 | 0x0047af10 | 8 | 0x007e1688 |
| 0x00779fc2 | 0x00431f10 | 5 | 0x007e167c |
| 0x0077a101 | 0x00431f10 | 5 | 0x007e167c |
| 0x0077a10e | 0x0065d150 | 3 | 0x007e1674 |
| 0x0077a117 | 0x004325c0 | 13 | 0x007e169c |
| 0x0077a127 | 0x0047af10 | 8 | 0x007e1688 |
| 0x0077a131 | 0x00431f10 | 5 | 0x007e167c |
| 0x0077a459 | 0x004325c0 | 13 | 0x007e169c |

=== 3b. ARITHMETIC: traced ebx globals vs table range ===
NO_STATIC_GLOBAL_OR_IMMEDIATE_EBX_ANCHOR_IN_LOOKBACK (ebx from ECX arg; no constant in body)
0x7e1668..0x7e16b4 as candidate ebx value? ebx itself is 0x47ae10's caller ECX (object pointer), not a table VA.

=== 4. CONCLUSION TABLE ===
| Hypothesis | Status | Evidence | Still missing |
|---|---|---|---|
| H1 | NOT_SUPPORTED (pattern exists but no ebx table-range anchor) | mov edx,[ebx] at 0x0047aedc; call [edx+4] at 0x0047aee0; ebx origin=ECX arg at 0x47ae1e (no static anchor) | Need runtime ebx/[ebx] values to link to table; no data-equality promotion allowed |
| H2 | RETAINS | ebx originates from caller ECX (object pointer); lookback has no 0x7e1668-series global write to ebx; [ebx+4] is an object vtable-ish slot by byte shape only | Need proven structure layout; static bytes alone cannot name it |
| H3 | RETAINS (partially resolved bytes) | full body disassembled, exact indirect-call bytes located; but target value requires runtime register state | Need cross-function dataflow or dynamic sampling |

NOTE: no symbol/class name inferred; no data-equality promoted to function-pointer semantics.

=== 5. CONTROLS ===
POS 0x0047af2a bytes=ff5040 expected=ff5040 match=True ; detail=call dword ptr [eax + 0x40]
POS 0x0047af42 bytes=ff5208 expected=ff5208 match=True ; detail=call dword ptr [edx + 8]
NEG misaligned anchor 0x0047ae11 : in_stream_instruction_starts=False ; bytes=44240481ec040100 ; note=not an instruction start in the canonical 0x47ae10 stream
NEG misaligned anchor 0x0047af11 : in_stream_instruction_starts=True ; bytes=56578bf1e8a676fb ; note=0x47af11 IS a real instruction start (push esi) in the adjacent 0x47af10 function; it is NOT the 0x47ae10 task anchor and is not used as one.
NEG ret-fill region: no >=8xC3 run found in .text; synthetic C3x16 control edx-indirect count=0 (CONTROL ONLY)

=== RUN META ===
measured_elapsed_seconds=2.895
实际轮次: TBD (主会话回填)
耗时: TBD (主会话回填)
OVERTIME: TBD (主会话回填)
```
