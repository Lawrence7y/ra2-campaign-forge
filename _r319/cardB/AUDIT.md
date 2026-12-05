# R319B AUDIT - Sub-arena free-list layout and strides

Role: static-executor, family hy4. Target: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe.

Conclusion: H1. The initializer at 0x7cfecd reserves 0x8000 bytes (VirtualAlloc at 0x7cff1e), computes a 0x7000 terminal bound relative to edi, and links eight rows at a 0x1000 stride. All measured controls pass; both fake sentinels are absent.

## Exact invocation and environment

Working directory: /home/t628/projects/ra2-campaign-forge/_r319/cardB
Command: python3 evidence.py
Python modules: pefile, capstone (CS_ARCH_X86 / CS_MODE_32, detail=True on the 140-byte window).

## Complete output of python3 evidence.py

=== R319B EVIDENCE ===
SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SIZE: 4825360
IMAGEBASE: 0x400000 OK: True
SEC .text    VA=00401000 VSZ=003df38d RAW=00001000 RSZ=003e0000
SEC .rdata   VA=007e1000 VSZ=00030074 RAW=003e1000 RSZ=00031000
SEC .data    VA=00812000 VSZ=00367be4 RAW=00412000 RSZ=0006c000
SEC .rsrc    VA=00b7a000 VSZ=00018128 RAW=0047e000 RSZ=00019000
SEC .detour  VA=00b93000 VSZ=00002718 RAW=00497000 RSZ=00003000
TEXT_ANCHORS_OK: True
WINDOW 0x7cfeea..0x7cff76 OFFSET=0x3cfeea LEN=140
RAWHEX 6a3f69c0040200005a8d8430440100008945fc89400889400483c0084a75f48bfb6a04c1e70f03790c6800100000680080000057ff1594127e0085c0750883c8ffe9930000008d97007000003bfa773c8d47108348f8ff8388ec0f0000ff8d88fc0f0000c740fcf00f000089088d88fcefffff894804c780e80f0000f00f000005001000008d48f03bca76c7
--- PROLOGUE 0x7cfecd..0x7cfee9 ---
007cfecd  55              push ebp
007cfece  8bec            mov ebp, esp
007cfed0  51              push ecx
007cfed1  8b4d08          mov ecx, dword ptr [ebp+8]
007cfed4  53              push ebx
007cfed5  56              push esi
007cfed6  57              push edi
007cfed7  8b7110          mov esi, dword ptr [ecx+0x10]
007cfeda  8b4108          mov eax, dword ptr [ecx+8]
007cfedd  33db            xor ebx, ebx
007cfedf  85c0            test eax, eax
007cfee1  7c05            jl 0x7cfee8
007cfee3  d1e0            shl eax, 1
007cfee5  43              inc ebx
007cfee6  ebf7            jmp 0x7cfedf
007cfee8  8bc3            mov eax, ebx
--- DISASM 0x7cfeea..0x7cff76 ---
007cfeea  6a3f                  push    0x3f
007cfeec  69c004020000          imul    eax, eax, 0x204
007cfef2  5a                    pop     edx
007cfef3  8d843044010000        lea     eax, [eax + esi + 0x144]
007cfefa  8945fc                mov     dword ptr [ebp - 4], eax
007cfefd  894008                mov     dword ptr [eax + 8], eax
007cff00  894004                mov     dword ptr [eax + 4], eax
007cff03  83c008                add     eax, 8
007cff06  4a                    dec edx
007cff07  75f4                  jne     0x7cfefd
007cff09  8bfb                  mov     edi, ebx
007cff0b  6a04                  push    4
007cff0d  c1e70f                shl     edi, 0xf
007cff10  03790c                add     edi, dword ptr [ecx + 0xc]
007cff13  6800100000            push    0x1000
007cff18  6800800000            push    0x8000
007cff1d  57                    push    edi
007cff1e  ff1594127e00          call    dword ptr [0x7e1294]
007cff24  85c0                  test    eax, eax
007cff26  7508                  jne     0x7cff30
007cff28  83c8ff                or      eax, 0xffffffff
007cff2b  e993000000            jmp     0x7cffc3
007cff30  8d9700700000          lea     edx, [edi + 0x7000]
007cff36  3bfa                  cmp     edi, edx
007cff38  773c                  ja      0x7cff76
007cff3a  8d4710                lea     eax, [edi + 0x10]
007cff3d  8348f8ff              or      dword ptr [eax - 8], 0xffffffff
007cff41  8388ec0f0000ff        or      dword ptr [eax + 0xfec], 0xffffffff
007cff48  8d88fc0f0000          lea     ecx, [eax + 0xffc]
007cff4e  c740fcf00f0000        mov     dword ptr [eax - 4], 0xff0
007cff55  8908                  mov     dword ptr [eax], ecx
007cff57  8d88fcefffff          lea     ecx, [eax - 0x1004]
007cff5d  894804                mov     dword ptr [eax + 4], ecx
007cff60  c780e80f0000f00f0000  mov     dword ptr [eax + 0xfe8], 0xff0
007cff6a  0500100000            add     eax, 0x1000
007cff6f  8d48f0                lea     ecx, [eax - 0x10]
007cff72  3bca                  cmp     ecx, edx
007cff74  76c7                  jbe     0x7cff3d
--- DERIVED ---
initial_ecx: ecx = dword [ebp+8] (sub-arena descriptor)
initial_eax: eax = dword [ecx+8]; iterated with shl eax,1 / inc ebx until negative; then eax = ebx; then eax = ebx*0x204 + esi + 0x144
initial_edx: edx = edi + 0x7000 (terminal bound)
initial_edi: edi = dword [ecx+0xc] + (ebx << 0xf)
ebx_note: ebx = count of doublings of dword [ecx+8] before its sign bit sets: 32 - bit_length(dword [ecx+8]) for positive input
loop_entry: 0x7cff3a
loop_back_target: 0x7cff3d
loop_start_note: 0x7cff3a computes eax = edi+0x10 once; the backward branch targets 0x7cff3d, so the repeated body starts there
loop_increment: add eax, 0x1000 at 0x7cff6a
terminal_compare: cmp ecx, edx / jbe 0x7cff3d at 0x7cff72..0x7cff74; ecx = eax-0x10
iterations: 8
row_bases_relative: ['0x0', '0x1000', '0x2000', '0x3000', '0x4000', '0x5000', '0x6000', '0x7000']
row_stride: 0x1000
terminal_delta: 0x7000
allocation_size: 0x8000
effective_row_base_distance: 0x1000
STORE 0x7cff3d 8348f8ff or dword ptr [eax - 8], 0xffffffff row_base_offset=-0x8 eax_relative=-0x8
STORE 0x7cff41 8388ec0f0000ff or dword ptr [eax + 0xfec], 0xffffffff row_base_offset=+0xffc eax_relative=+0xfec
STORE 0x7cff4e c740fcf00f0000 mov dword ptr [eax - 4], 0xff0 row_base_offset=+0xc eax_relative=-0x4
STORE 0x7cff55 8908 mov dword ptr [eax], ecx row_base_offset=+0x10 eax_relative=+0x0
STORE 0x7cff5d 894804 mov dword ptr [eax + 4], ecx row_base_offset=+0x14 eax_relative=+0x4
STORE 0x7cff60 c780e80f0000f00f0000 mov dword ptr [eax + 0xfe8], 0xff0 row_base_offset=+0xff8 eax_relative=+0xfe8
LINK 0x7cff48 8d88fc0f0000 lea ecx, [eax + 0xffc] => row_base + 0x100c = next_row_base + 0xc
LINK 0x7cff55 8908 mov [eax], ecx => store next_row_base+0xc into row_base+0x10
LINK 0x7cff57 8d88fcefffff lea ecx, [eax - 0x1004] => row_base + 0xc (current row)
LINK 0x7cff5d 894804 mov [eax+4], ecx => store row_base+0xc into row_base+0x14
--- IAT ---
IAT 0x7e1294 RVA 0x3e1294 OFF 0x3e1294 WORD fe0c4100 RESOLVED [{'dll': 'KERNEL32.dll', 'function': 'VirtualAlloc', 'iat': '0x7e1294'}]
PUSH 0x7cff0b 6a04 push 4 arg4=flProtect VALUE 4 = PAGE_READWRITE
PUSH 0x7cff13 6800100000 push 0x1000 arg3=flAllocationType VALUE 0x1000 = MEM_COMMIT
PUSH 0x7cff18 6800800000 push 0x8000 arg2=dwSize VALUE 0x8000
PUSH 0x7cff1d 57 push edi arg1=lpAddress VALUE edi = dword [ecx+0xc] + (ebx << 0xf)
VIRTUALALLOC [{'dll': 'KERNEL32.dll', 'function': 'VirtualAlloc', 'iat': '0x7e1294'}]
--- CONTROLS ---
positive_virtualalloc_import: True
positive_known_row_store_bytes: True
positive_store_addrs_match: True
positive_store_bytes_in_raw: True
negative_no_fake_0x7010: True
negative_no_fake_0xff1: True
fake_0x7010_seen: False
fake_0xff1_seen: False
HYPOTHESIS: H1
JSON_WRITTEN: /home/t628/projects/ra2-campaign-forge/_r319/cardB/evidence.json

## Findings

1. PE anchors: SHA256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, size 4825360, ImageBase 0x400000, .text VA 0x401000 raw 0x1000 virtual 0x3df38d. All match the dispatch card. The 140-byte window 0x7cfeea..0x7cff76 maps to file offset 0x3cfeea inside .text.

2. Symbolic register state: ecx = dword [ebp+8]; esi = dword [ecx+0x10]; eax = dword [ecx+8] then doubled by shl/inc until negative, leaving ebx as the doubling count. At 0x7cff09 edi = ebx, then shl edi,0xf gives ebx*0x1000, then add edi, dword [ecx+0xc]. Thus edi = dword [ecx+0xc] + (ebx << 0xf). At 0x7cff30 edx = edi + 0x7000. The earlier eax path computes ebx*0x204 + esi + 0x144 for the separate 0x3f-element list at 0x7cfefd..0x7cff07.

3. Allocation: the call [0x7e1294] resolves via pefile to KERNEL32.dll VirtualAlloc. Reverse-order stdcall pushes are lpAddress=edi (0x7cff1d), dwSize=0x8000 (0x7cff18), flAllocationType=0x1000 MEM_COMMIT (0x7cff13), flProtect=4 PAGE_READWRITE (0x7cff0b). The reserved region is 0x8000 bytes, so the 0x7000 bound is inside the reservation with 0x1000 bytes to spare.

4. Loop: entry at 0x7cff3a sets eax = edi + 0x10 (row_base + 0x10). The backward branch at 0x7cff74 targets 0x7cff3d, so the repeated body begins at 0x7cff3d. Each pass adds 0x1000 to eax at 0x7cff6a, computes ecx = eax-0x10 (the new row base) at 0x7cff6f, compares ecx to edx at 0x7cff72, and continues while ecx <= edx. Row bases therefore run edi+0x0 through edi+0x7000 inclusive: 8 iterations, stride 0x1000. The guard cmp edi,edx / ja 0x7cff76 at 0x7cff36..0x7cff38 is trivially false since edx=edi+0x7000, so the loop always executes at least once when allocation succeeds.

5. Stores relative to row_base = eax-0x10: [eax-8] = row_base-0x8 set to -1; [eax+0xfec] = row_base+0xffc set to -1; [eax-4] = row_base+0xc set to 0xff0; [eax] = row_base+0x10 receives next_row_base+0xc from lea ecx,[eax+0xffc]; [eax+4] = row_base+0x14 receives current_row_base+0xc from lea ecx,[eax-0x1004]; [eax+0xfe8] = row_base+0xff8 set to 0xff0. The four observed store addresses (eax, eax-8, eax+0xfec, eax+0xfe8) all sit inside a 0x1000-byte row, and the distance between consecutive row bases is exactly 0x1000. The chain writes next-row and current-row pointers with that same 0x1000 spacing, so they are consistent with the stride.

6. Controls: positive VirtualAlloc import resolution True; positive known row-store bytes True (address/bytes match at 0x7cff3d, 0x7cff41, 0x7cff4e, 0x7cff55, 0x7cff5d, 0x7cff60 and byte sequences present in the raw window); negative fake 0x7010 absent; negative fake 0xff1 absent. All controls pass, hypothesis H1.

## Scope

Static analysis only. No gamemd.exe process, no Win32/DirectDraw injection, no writes outside /home/t628/projects/ra2-campaign-forge/_r319/cardB/. No changes to R14_COMMON, LEAD_LOCK, LEDGER, STATUS_BOARD or BOARD_ARCHIVE.
