# S426-R426-A 0x47a9d0 return-value cross-function dataflow slice

- 任务: S426-R426-A (executor / hy4)
- 生成方式: 单一 Python 脚本一次性取证并写出本文件（本脚本 collect.py）
- 实际轮次: 18 (executor session tool calls; final one-shot forensics run included)
- 耗时: final one-shot forensics run 0.696 s (script-measured); full session wall-clock not measured
- 是否 OVERTIME: NO (80-round budget; 18 rounds used)
- 约束: 仅 t628 静态取证；未启动 gamemd.exe；未做运行期推断；未猜测符号/类名。

<pre>
=== [0] IMAGE / SHA256 ===
path: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
size: 4825360 bytes
sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
expected: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SHA_MATCH: True
ImageBase: 0x400000  Entry: 0x3cd80f
=== [0b] SECTION TABLE ===
  .text      VA=0x00401000 VS=0x3df38d RAW=0x1000 RS=0x3e0000
  .rdata     VA=0x007e1000 VS=0x30074 RAW=0x3e1000 RS=0x31000
  .data      VA=0x00812000 VS=0x367be4 RAW=0x412000 RS=0x6c000
  .rsrc      VA=0x00b7a000 VS=0x18128 RAW=0x47e000 RS=0x19000
  .detour    VA=0x00b93000 VS=0x2718 RAW=0x497000 RS=0x3000

=== [1] COARSE E8 DIRECT-CALL SCAN (.text raw, detail=False) ===
E8 opcodes scanned: 81715
->0x47a9d0 direct call sites: N=13
  [00] 0x00764a33  E8=e8985fd1ff  fileoff=0x364a33
  [01] 0x00764daa  E8=e8215cd1ff  fileoff=0x364daa
  [02] 0x00778756  E8=e87522d0ff  fileoff=0x378756
  [03] 0x00778a3d  E8=e88e1fd0ff  fileoff=0x378a3d
  [04] 0x00779740  E8=e88b12d0ff  fileoff=0x379740
  [05] 0x00779843  E8=e88811d0ff  fileoff=0x379843
  [06] 0x00779950  E8=e87b10d0ff  fileoff=0x379950
  [07] 0x00779a53  E8=e8780fd0ff  fileoff=0x379a53
  [08] 0x00779b63  E8=e8680ed0ff  fileoff=0x379b63
  [09] 0x00779ca3  E8=e8280dd0ff  fileoff=0x379ca3
  [10] 0x00779de3  E8=e8e80bd0ff  fileoff=0x379de3
  [11] 0x00779f23  E8=e8a80ad0ff  fileoff=0x379f23
  [12] 0x0077a0f7  E8=e8d408d0ff  fileoff=0x37a0f7
->0x47af10 direct call sites: N=21
  [00] 0x00765098  E8=e8735ed1ff
  [01] 0x007650c8  E8=e8435ed1ff
  [02] 0x0076517e  E8=e88d5dd1ff
  [03] 0x00765249  E8=e8c25cd1ff
  [04] 0x00765279  E8=e8925cd1ff
  [05] 0x00765339  E8=e8d25bd1ff
  [06] 0x00765498  E8=e8735ad1ff
  [07] 0x007654c8  E8=e8435ad1ff
  [08] 0x0076553e  E8=e8cd59d1ff
  [09] 0x00765597  E8=e87459d1ff
  [10] 0x007655c8  E8=e84359d1ff
  [11] 0x0076957a  E8=e89119d1ff
  [12] 0x00769b3b  E8=e8d013d1ff
  [13] 0x00769b5f  E8=e8ac13d1ff
  [14] 0x00778786  E8=e88527d0ff
  [15] 0x00778a7b  E8=e89024d0ff
  [16] 0x00779875  E8=e89616d0ff
  [17] 0x00779a85  E8=e88614d0ff
  [18] 0x00779cd5  E8=e83612d0ff
  [19] 0x00779f55  E8=e8b60fd0ff
  [20] 0x0077a127  E8=e8e40dd0ff

=== [2] PER-SITE 0x180-BYTE LINEAR SLICES (detail=True on hit windows only) ===

--- site 00 call=0x00764a33  slice_insns=55  slice_bytes=216 ---
  0x00764a33: call     0x47a9d0                         | e8985fd1ff
  0x00764a38: xor      ebx, ebx                         | 33db
  0x00764a3a: lea      ecx, [esp + 0x4c]                | 8d4c244c
  0x00764a3e: push     ebx                              | 53
  0x00764a3f: call     0x431f10                         | e8ccd4ccff
  0x00764a44: test     al, al                           | 84c0
  0x00764a46: je       0x764b0b                         | 0f84bf000000
  0x00764a4c: lea      ecx, [esp + 0x1c]                | 8d4c241c
  0x00764a50: mov      dword ptr [esp + 0x10], ebx      | 895c2410
  0x00764a54: mov      dword ptr [esp + 0x14], ebx      | 895c2414
  0x00764a58: call     0x40e320                         | e8c398caff
  0x00764a5d: lea      ecx, [esp + 0x28]                | 8d4c2428
  0x00764a61: call     0x40e320                         | e8ba98caff
  0x00764a66: lea      eax, [esp + 0x28]                | 8d442428
  0x00764a6a: lea      ecx, [esp + 0x1c]                | 8d4c241c
  0x00764a6e: push     eax                              | 50
  0x00764a6f: mov      dword ptr [esp + 0x1c], 0x7e1b04 | c744241c041b7e00
  0x00764a77: call     0x40e340                         | e8c498caff
  0x00764a7c: lea      ecx, [esp + 0x4c]                | 8d4c244c
  0x00764a80: mov      dword ptr [esp + 0x18], 0x7e1afc | c7442418fc1a7e00
  0x00764a88: push     ebx                              | 53
  0x00764a89: push     ecx                              | 51
  0x00764a8a: lea      ecx, [esp + 0x14]                | 8d4c2414
  0x00764a8e: mov      dword ptr [esp + 0x3c], ebx      | 895c243c
  0x00764a92: mov      dword ptr [esp + 0x40], ebx      | 895c2440
  0x00764a96: mov      dword ptr [esp + 0x44], ebx      | 895c2444
  0x00764a9a: mov      byte ptr [esp + 0x48], bl        | 885c2448
  0x00764a9e: mov      dword ptr [esp + 0x4c], ebx      | 895c244c
  0x00764aa2: mov      dword ptr [esp + 0x50], ebx      | 895c2450
  0x00764aa6: mov      dword ptr [esp + 0x14], 0x7ea5f4 | c7442414f4a57e00
  0x00764aae: call     0x525a10                         | e85d0fdcff
  0x00764ab3: lea      ecx, [esp + 0x4c]                | 8d4c244c
  0x00764ab7: call     0x4325c0                         | e804dbccff
  0x00764abc: lea      ecx, [esp + 8]                   | 8d4c2408
  0x00764ac0: push     0x847fd0                         | 68d07f8400
  0x00764ac5: call     0x7b4630                         | e866fb0400
  0x00764aca: lea      edx, [esp + 8]                   | 8d542408
  0x00764ace: lea      ecx, [esp + 0xc]                 | 8d4c240c
  0x00764ad2: push     -1                               | 6aff
  0x00764ad4: push     edx                              | 52
  0x00764ad5: push     esi                              | 56
  0x00764ad6: call     0x5278f0                         | e8152edcff
  0x00764adb: lea      ecx, [esp + 8]                   | 8d4c2408
  0x00764adf: mov      esi, eax                         | 8bf0
  0x00764ae1: call     0x7b46f0                         | e80afc0400
  0x00764ae6: lea      ecx, [esp + 0xc]                 | 8d4c240c
  0x00764aea: call     0x5256f0                         | e8010cdcff
  0x00764aef: lea      ecx, [esp + 0x4c]                | 8d4c244c
  0x00764af3: mov      dword ptr [esp + 0x4c], 0x7e1668 | c744244c68167e00
  0x00764afb: call     0x431b80                         | e880d0ccff
  0x00764b00: mov      eax, esi                         | 8bc6
  0x00764b02: pop      esi                              | 5e
  0x00764b03: pop      ebx                              | 5b
  0x00764b04: add      esp, 0x9c                        | 81c49c000000
  0x00764b0a: ret                                       | c3
  [eax writes] N=2
    W 0x00764a66 (call+0x33) 0x00764a66: lea      eax, [esp + 0x28]                | 8d442428
    W 0x00764b00 (call+0xcd) 0x00764b00: mov      eax, esi                         | 8bc6
  [eax reads] N=3
    R 0x00764a44 (call+0x11) 0x00764a44: test     al, al                           | 84c0
    R 0x00764a6e (call+0x3b) 0x00764a6e: push     eax                              | 50
    R 0x00764adf (call+0xac) 0x00764adf: mov      esi, eax                         | 8bf0
  [E8/FF calls] N=12
    C 0x00764a33 (call+0x0) E8->0x0047a9d0 0x00764a33: call     0x47a9d0                         | e8985fd1ff
    C 0x00764a3f (call+0xc) E8->0x00431f10 0x00764a3f: call     0x431f10                         | e8ccd4ccff
    C 0x00764a58 (call+0x25) E8->0x0040e320 0x00764a58: call     0x40e320                         | e8c398caff
    C 0x00764a61 (call+0x2e) E8->0x0040e320 0x00764a61: call     0x40e320                         | e8ba98caff
    C 0x00764a77 (call+0x44) E8->0x0040e340 0x00764a77: call     0x40e340                         | e8c498caff
    C 0x00764aae (call+0x7b) E8->0x00525a10 0x00764aae: call     0x525a10                         | e85d0fdcff
    C 0x00764ab7 (call+0x84) E8->0x004325c0 0x00764ab7: call     0x4325c0                         | e804dbccff
    C 0x00764ac5 (call+0x92) E8->0x007b4630 0x00764ac5: call     0x7b4630                         | e866fb0400
    C 0x00764ad6 (call+0xa3) E8->0x005278f0 0x00764ad6: call     0x5278f0                         | e8152edcff
    C 0x00764ae1 (call+0xae) E8->0x007b46f0 0x00764ae1: call     0x7b46f0                         | e80afc0400
    C 0x00764aea (call+0xb7) E8->0x005256f0 0x00764aea: call     0x5256f0                         | e8010cdcff
    C 0x00764afb (call+0xc8) E8->0x00431b80 0x00764afb: call     0x431b80                         | e880d0ccff
  [esp explicit net] -24 (static); calls=12; unstatic_adjust=False; stop=ret
  [window call+0x60..0x180] mov ecx,eax=0  mov [esp+X],eax=0  push eax=0
  [first eax read in whole slice] 0x00764a44 distance=0x11
  [first eax read in 0x60..0x180 window] 0x00764adf distance=0xac
  [first eax write in whole slice] 0x00764a66 distance=0x33
  [diag call offsets] +0x0,+0xc,+0x25,+0x2e,+0x44,+0x7b,+0x84,+0x92,+0xa3,+0xae,+0xb7,+0xc8
  [diag eax-write offsets] +0x33,+0xcd
  [first eax write before call+0x60] 0x00764a66 +0x33 0x00764a66: lea      eax, [esp + 0x28]                | 8d442428  unrelated_to_this=True
  [diag eax-write offsets >=0x60] +0xcd:0x764b00
  [H3 flags] jcc=1 indirect_calls=0 branch_merge=True
  [diag H3 jcc] 0x764a46->0x0x764b0b

--- site 01 call=0x00764daa  slice_insns=113  slice_bytes=384 ---
  0x00764daa: call     0x47a9d0                         | e8215cd1ff
  0x00764daf: xor      edi, edi                         | 33ff
  0x00764db1: lea      ecx, [esp + 0x74]                | 8d4c2474
  0x00764db5: push     edi                              | 57
  0x00764db6: call     0x431f10                         | e855d1ccff
  0x00764dbb: test     al, al                           | 84c0
  0x00764dbd: je       0x764f0a                         | 0f8447010000
  0x00764dc3: lea      ecx, [esp + 0x40]                | 8d4c2440
  0x00764dc7: mov      dword ptr [esp + 0x38], edi      | 897c2438
  0x00764dcb: mov      dword ptr [esp + 0x3c], edi      | 897c243c
  0x00764dcf: call     0x52ace0                         | e80c5fdcff
  0x00764dd4: lea      eax, [esp + 0x74]                | 8d442474
  0x00764dd8: push     edi                              | 57
  0x00764dd9: push     eax                              | 50
  0x00764dda: lea      ecx, [esp + 0x3c]                | 8d4c243c
  0x00764dde: mov      dword ptr [esp + 0x48], 0x7e1afc | c7442448fc1a7e00
  0x00764de6: mov      dword ptr [esp + 0x64], edi      | 897c2464
  0x00764dea: mov      dword ptr [esp + 0x68], edi      | 897c2468
  0x00764dee: mov      dword ptr [esp + 0x6c], edi      | 897c246c
  0x00764df2: mov      byte ptr [esp + 0x70], 0         | c644247000
  0x00764df7: mov      dword ptr [esp + 0x74], edi      | 897c2474
  0x00764dfb: mov      dword ptr [esp + 0x78], edi      | 897c2478
  0x00764dff: mov      dword ptr [esp + 0x3c], 0x7ea5f4 | c744243cf4a57e00
  0x00764e07: call     0x525a10                         | e8040cdcff
  0x00764e0c: lea      ecx, [esp + 0x74]                | 8d4c2474
  0x00764e10: call     0x4325c0                         | e8abd7ccff
  0x00764e15: push     0x847fd0                         | 68d07f8400
  0x00764e1a: lea      ecx, [esp + 0x14]                | 8d4c2414
  0x00764e1e: call     0x7b4630                         | e80df80400
  0x00764e23: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x00764e27: push     -1                               | 6aff
  0x00764e29: lea      eax, [esi + 0x48]                | 8d4648
  0x00764e2c: push     ecx                              | 51
  0x00764e2d: push     eax                              | 50
  0x00764e2e: lea      ecx, [esp + 0x40]                | 8d4c2440
  0x00764e32: call     0x5278f0                         | e8b92adcff
  0x00764e37: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x00764e3b: mov      ebp, eax                         | 8be8
  0x00764e3d: call     0x7b46f0                         | e8aef80400
  0x00764e42: xor      edx, edx                         | 33d2
  0x00764e44: cmp      ebp, edi                         | 3bef
  0x00764e46: setl     dl                               | 0f9cc2
  0x00764e49: dec      edx                              | 4a
  0x00764e4a: and      edx, ebp                         | 23d5
  0x00764e4c: mov      dword ptr [esi + 0x30], edx      | 895630
  0x00764e4f: mov      ecx, dword ptr [ebx + 4]         | 8b4b04
  0x00764e52: call     0x76bfa0                         | e849710000
  0x00764e57: cmp      dword ptr [esi + 0x30], eax      | 394630
  0x00764e5a: jne      0x764ef3                         | 0f8593000000
  0x00764e60: lea      ebp, [esi + 0x34]                | 8d6e34
  0x00764e63: mov      ecx, edi                         | 8bcf
  0x00764e65: call     0x7af3d0                         | e866a50400
  0x00764e6a: push     eax                              | 50
  0x00764e6b: lea      eax, [esp + 0x14]                | 8d442414
  0x00764e6f: push     eax                              | 50
  0x00764e70: push     0x8481ac                         | 68ac818400
  0x00764e75: lea      ecx, [esp + 0x20]                | 8d4c2420
  0x00764e79: call     0x7b4630                         | e8b2f70400
  0x00764e7e: mov      ecx, eax                         | 8bc8
  0x00764e80: call     0x7b4ed0                         | e84b000500
  0x00764e85: lea      ecx, [esp + 0x14]                | 8d4c2414
  0x00764e89: call     0x7b46f0                         | e862f80400
  0x00764e8e: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x00764e92: push     0                                | 6a00
  0x00764e94: lea      eax, [esi + 0x48]                | 8d4648
  0x00764e97: push     ecx                              | 51
  0x00764e98: push     eax                              | 50
  0x00764e99: lea      ecx, [esp + 0x40]                | 8d4c2440
  0x00764e9d: call     0x5278f0                         | e84e2adcff
  0x00764ea2: xor      edx, edx                         | 33d2
  0x00764ea4: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x00764ea8: test     eax, eax                         | 85c0
  0x00764eaa: setl     dl                               | 0f9cc2
  0x00764ead: dec      edx                              | 4a
  0x00764eae: and      edx, eax                         | 23d0
  0x00764eb0: mov      dword ptr [ebp], edx             | 895500
  0x00764eb3: call     0x7b46f0                         | e838f80400
  0x00764eb8: inc      edi                              | 47
  0x00764eb9: add      ebp, 4                           | 83c504
  0x00764ebc: cmp      edi, 4                           | 83ff04
  0x00764ebf: jl       0x764e63                         | 7ca2
  0x00764ec1: push     0x84819c                         | 689c818400
  0x00764ec6: lea      ecx, [esp + 0x14]                | 8d4c2414
  0x00764eca: call     0x7b4630                         | e861f70400
  0x00764ecf: mov      eax, dword ptr [esi + 0x44]      | 8b4644
  0x00764ed2: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x00764ed6: push     eax                              | 50
  0x00764ed7: lea      eax, [esi + 0x48]                | 8d4648
  0x00764eda: push     ecx                              | 51
  0x00764edb: push     eax                              | 50
  0x00764edc: lea      ecx, [esp + 0x40]                | 8d4c2440
  0x00764ee0: call     0x5278f0                         | e80b2adcff
  0x00764ee5: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x00764ee9: mov      dword ptr [esi + 0x44], eax      | 894644
  0x00764eec: call     0x7b46f0                         | e8fff70400
  0x00764ef1: jmp      0x764f01                         | eb0e
  0x00764ef3: xor      edx, edx                         | 33d2
  0x00764ef5: mov      dword ptr [esi + 0x34], edx      | 895634
  0x00764ef8: mov      dword ptr [esi + 0x38], edx      | 895638
  0x00764efb: mov      dword ptr [esi + 0x3c], edx      | 89563c
  0x00764efe: mov      dword ptr [esi + 0x40], edx      | 895640
  0x00764f01: lea      ecx, [esp + 0x34]                | 8d4c2434
  0x00764f05: call     0x5256f0                         | e8e607dcff
  0x00764f0a: lea      ecx, [esp + 0x74]                | 8d4c2474
  0x00764f0e: mov      dword ptr [esp + 0x74], 0x7e1668 | c744247468167e00
  0x00764f16: call     0x431b80                         | e865ccccff
  0x00764f1b: mov      eax, esi                         | 8bc6
  0x00764f1d: pop      edi                              | 5f
  0x00764f1e: pop      esi                              | 5e
  0x00764f1f: pop      ebp                              | 5d
  0x00764f20: pop      ebx                              | 5b
  0x00764f21: add      esp, 0xc0                        | 81c4c0000000
  0x00764f27: ret      8                                | c20800
  [eax writes] N=7
    W 0x00764dd4 (call+0x2a) 0x00764dd4: lea      eax, [esp + 0x74]                | 8d442474
    W 0x00764e29 (call+0x7f) 0x00764e29: lea      eax, [esi + 0x48]                | 8d4648
    W 0x00764e6b (call+0xc1) 0x00764e6b: lea      eax, [esp + 0x14]                | 8d442414
    W 0x00764e94 (call+0xea) 0x00764e94: lea      eax, [esi + 0x48]                | 8d4648
    W 0x00764ecf (call+0x125) 0x00764ecf: mov      eax, dword ptr [esi + 0x44]      | 8b4644
    W 0x00764ed7 (call+0x12d) 0x00764ed7: lea      eax, [esi + 0x48]                | 8d4648
    W 0x00764f1b (call+0x171) 0x00764f1b: mov      eax, esi                         | 8bc6
  [eax reads] N=14
    R 0x00764dbb (call+0x11) 0x00764dbb: test     al, al                           | 84c0
    R 0x00764dd9 (call+0x2f) 0x00764dd9: push     eax                              | 50
    R 0x00764e2d (call+0x83) 0x00764e2d: push     eax                              | 50
    R 0x00764e3b (call+0x91) 0x00764e3b: mov      ebp, eax                         | 8be8
    R 0x00764e57 (call+0xad) 0x00764e57: cmp      dword ptr [esi + 0x30], eax      | 394630
    R 0x00764e6a (call+0xc0) 0x00764e6a: push     eax                              | 50
    R 0x00764e6f (call+0xc5) 0x00764e6f: push     eax                              | 50
    R 0x00764e7e (call+0xd4) 0x00764e7e: mov      ecx, eax                         | 8bc8
    R 0x00764e98 (call+0xee) 0x00764e98: push     eax                              | 50
    R 0x00764ea8 (call+0xfe) 0x00764ea8: test     eax, eax                         | 85c0
    R 0x00764eae (call+0x104) 0x00764eae: and      edx, eax                         | 23d0
    R 0x00764ed6 (call+0x12c) 0x00764ed6: push     eax                              | 50
    R 0x00764edb (call+0x131) 0x00764edb: push     eax                              | 50
    R 0x00764ee9 (call+0x13f) 0x00764ee9: mov      dword ptr [esi + 0x44], eax      | 894644
  [E8/FF calls] N=20
    C 0x00764daa (call+0x0) E8->0x0047a9d0 0x00764daa: call     0x47a9d0                         | e8215cd1ff
    C 0x00764db6 (call+0xc) E8->0x00431f10 0x00764db6: call     0x431f10                         | e855d1ccff
    C 0x00764dcf (call+0x25) E8->0x0052ace0 0x00764dcf: call     0x52ace0                         | e80c5fdcff
    C 0x00764e07 (call+0x5d) E8->0x00525a10 0x00764e07: call     0x525a10                         | e8040cdcff
    C 0x00764e10 (call+0x66) E8->0x004325c0 0x00764e10: call     0x4325c0                         | e8abd7ccff
    C 0x00764e1e (call+0x74) E8->0x007b4630 0x00764e1e: call     0x7b4630                         | e80df80400
    C 0x00764e32 (call+0x88) E8->0x005278f0 0x00764e32: call     0x5278f0                         | e8b92adcff
    C 0x00764e3d (call+0x93) E8->0x007b46f0 0x00764e3d: call     0x7b46f0                         | e8aef80400
    C 0x00764e52 (call+0xa8) E8->0x0076bfa0 0x00764e52: call     0x76bfa0                         | e849710000
    C 0x00764e65 (call+0xbb) E8->0x007af3d0 0x00764e65: call     0x7af3d0                         | e866a50400
    C 0x00764e79 (call+0xcf) E8->0x007b4630 0x00764e79: call     0x7b4630                         | e8b2f70400
    C 0x00764e80 (call+0xd6) E8->0x007b4ed0 0x00764e80: call     0x7b4ed0                         | e84b000500
    C 0x00764e89 (call+0xdf) E8->0x007b46f0 0x00764e89: call     0x7b46f0                         | e862f80400
    C 0x00764e9d (call+0xf3) E8->0x005278f0 0x00764e9d: call     0x5278f0                         | e84e2adcff
    C 0x00764eb3 (call+0x109) E8->0x007b46f0 0x00764eb3: call     0x7b46f0                         | e838f80400
    C 0x00764eca (call+0x120) E8->0x007b4630 0x00764eca: call     0x7b4630                         | e861f70400
    C 0x00764ee0 (call+0x136) E8->0x005278f0 0x00764ee0: call     0x5278f0                         | e80b2adcff
    C 0x00764eec (call+0x142) E8->0x007b46f0 0x00764eec: call     0x7b46f0                         | e8fff70400
    C 0x00764f05 (call+0x15b) E8->0x005256f0 0x00764f05: call     0x5256f0                         | e8e607dcff
    C 0x00764f16 (call+0x16c) E8->0x00431b80 0x00764f16: call     0x431b80                         | e865ccccff
  [esp explicit net] -52 (static); calls=20; unstatic_adjust=False; stop=ret
  [window call+0x60..0x180] mov ecx,eax=0  mov [esp+X],eax=0  push eax=6
  [first eax read in whole slice] 0x00764dbb distance=0x11
  [first eax read in 0x60..0x180 window] 0x00764e2d distance=0x83
  [first eax write in whole slice] 0x00764dd4 distance=0x2a
  [diag call offsets] +0x0,+0xc,+0x25,+0x5d,+0x66,+0x74,+0x88,+0x93,+0xa8,+0xbb,+0xcf,+0xd6,+0xdf,+0xf3,+0x109,+0x120,+0x136,+0x142,+0x15b,+0x16c
  [diag eax-write offsets] +0x2a,+0x7f,+0xc1,+0xea,+0x125,+0x12d,+0x171
  [first eax write before call+0x60] 0x00764dd4 +0x2a 0x00764dd4: lea      eax, [esp + 0x74]                | 8d442474  unrelated_to_this=True
  [diag eax-write offsets >=0x60] +0x7f:0x764e29,+0xc1:0x764e6b,+0xea:0x764e94,+0x125:0x764ecf,+0x12d:0x764ed7,+0x171:0x764f1b
  [H3 flags] jcc=3 indirect_calls=0 branch_merge=True
  [diag H3 jcc] 0x764dbd->0x0x764f0a,0x764e5a->0x0x764ef3,0x764ebf->0x0x764e63

--- site 02 call=0x00778756  slice_insns=98  slice_bytes=384 ---
  0x00778756: call     0x47a9d0                         | e87522d0ff
  0x0077875b: lea      ecx, [esp + 0x68]                | 8d4c2468
  0x0077875f: push     ebx                              | 53
  0x00778760: call     0x431f10                         | e8ab97cbff
  0x00778765: test     al, al                           | 84c0
  0x00778767: jne      0x77878b                         | 7522
  0x00778769: lea      ecx, [esp + 0x68]                | 8d4c2468
  0x0077876d: call     0x65d150                         | e8de49eeff
  0x00778772: lea      ecx, [esp + 0x68]                | 8d4c2468
  0x00778776: call     0x4325c0                         | e8459ecbff
  0x0077877b: lea      ecx, [esp + 0x68]                | 8d4c2468
  0x0077877f: push     1                                | 6a01
  0x00778781: push     0x849f8c                         | 688c9f8400
  0x00778786: call     0x47af10                         | e88527d0ff
  0x0077878b: push     ebx                              | 53
  0x0077878c: lea      ecx, [esp + 0x6c]                | 8d4c246c
  0x00778790: call     0x431f10                         | e87b97cbff
  0x00778795: test     al, al                           | 84c0
  0x00778797: je       0x778987                         | 0f84ea010000
  0x0077879d: lea      ecx, [esp + 0x38]                | 8d4c2438
  0x007787a1: mov      dword ptr [esp + 0x2c], ebx      | 895c242c
  0x007787a5: mov      dword ptr [esp + 0x30], ebx      | 895c2430
  0x007787a9: call     0x40e320                         | e8725bc9ff
  0x007787ae: lea      ecx, [esp + 0x44]                | 8d4c2444
  0x007787b2: call     0x40e320                         | e8695bc9ff
  0x007787b7: lea      eax, [esp + 0x44]                | 8d442444
  0x007787bb: lea      ecx, [esp + 0x38]                | 8d4c2438
  0x007787bf: push     eax                              | 50
  0x007787c0: mov      dword ptr [esp + 0x38], 0x7e1b04 | c7442438041b7e00
  0x007787c8: call     0x40e340                         | e8735bc9ff
  0x007787cd: lea      ecx, [esp + 0x68]                | 8d4c2468
  0x007787d1: mov      dword ptr [esp + 0x34], 0x7e1afc | c7442434fc1a7e00
  0x007787d9: push     ebx                              | 53
  0x007787da: push     ecx                              | 51
  0x007787db: lea      ecx, [esp + 0x30]                | 8d4c2430
  0x007787df: mov      dword ptr [esp + 0x58], ebx      | 895c2458
  0x007787e3: mov      dword ptr [esp + 0x5c], ebx      | 895c245c
  0x007787e7: mov      dword ptr [esp + 0x60], ebx      | 895c2460
  0x007787eb: mov      byte ptr [esp + 0x64], bl        | 885c2464
  0x007787ef: mov      dword ptr [esp + 0x68], ebx      | 895c2468
  0x007787f3: mov      dword ptr [esp + 0x6c], ebx      | 895c246c
  0x007787f7: mov      dword ptr [esp + 0x30], 0x7ea5f4 | c7442430f4a57e00
  0x007787ff: call     0x525a10                         | e80cd2daff
  0x00778804: lea      ecx, [esp + 0x68]                | 8d4c2468
  0x00778808: call     0x4325c0                         | e8b39dcbff
  0x0077880d: mov      ecx, 0xb73590                    | b99035b700
  0x00778812: call     0x7b5440                         | e829cc0300
  0x00778817: lea      ecx, [esp + 0x28]                | 8d4c2428
  0x0077881b: push     eax                              | 50
  0x0077881c: call     0x526810                         | e8efdfdaff
  0x00778821: test     eax, eax                         | 85c0
  0x00778823: je       0x77897e                         | 0f8455010000
  0x00778829: push     0x849f84                         | 68849f8400
  0x0077882e: lea      ecx, [esp + 0x14]                | 8d4c2414
  0x00778832: call     0x7b4630                         | e8f9bd0300
  0x00778837: lea      edx, [esp + 0x18]                | 8d542418
  0x0077883b: lea      eax, [esp + 0x18]                | 8d442418
  0x0077883f: push     edx                              | 52
  0x00778840: lea      ecx, [esp + 0x14]                | 8d4c2414
  0x00778844: push     eax                              | 50
  0x00778845: push     ecx                              | 51
  0x00778846: push     0xb73590                         | 689035b700
  0x0077884b: lea      ecx, [esp + 0x38]                | 8d4c2438
  0x0077884f: call     0x528c00                         | e8ac03dbff
  0x00778854: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x00778858: call     0x7b46f0                         | e893be0300
  0x0077885d: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x00778861: push     0x849f7c                         | 687c9f8400
  0x00778866: call     0x7b4630                         | e8c5bd0300
  0x0077886b: lea      edx, [esp + 0x10]                | 8d542410
  0x0077886f: lea      ecx, [esp + 0x28]                | 8d4c2428
  0x00778873: push     ebx                              | 53
  0x00778874: push     edx                              | 52
  0x00778875: push     0xb73590                         | 689035b700
  0x0077887a: call     0x5278f0                         | e871f0daff
  0x0077887f: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x00778883: mov      esi, eax                         | 8bf0
  0x00778885: call     0x7b46f0                         | e866be0300
  0x0077888a: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x0077888e: push     0x824d4c                         | 684c4d8200
  0x00778893: call     0x7b4630                         | e898bd0300
  0x00778898: lea      eax, [esp + 0x10]                | 8d442410
  0x0077889c: lea      ecx, [esp + 0x28]                | 8d4c2428
  0x007788a0: push     -2                               | 6afe
  0x007788a2: push     eax                              | 50
  0x007788a3: push     0xb73590                         | 689035b700
  0x007788a8: call     0x5278f0                         | e843f0daff
  0x007788ad: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x007788b1: mov      edi, eax                         | 8bf8
  0x007788b3: call     0x7b46f0                         | e838be0300
  0x007788b8: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x007788bc: push     0x81b138                         | 6838b18100
  0x007788c1: call     0x7b4630                         | e86abd0300
  0x007788c6: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x007788ca: push     -2                               | 6afe
  0x007788cc: push     ecx                              | 51
  0x007788cd: push     0xb73590                         | 689035b700
  0x007788d2: lea      ecx, [esp + 0x34]                | 8d4c2434
  [eax writes] N=3
    W 0x007787b7 (call+0x61) 0x007787b7: lea      eax, [esp + 0x44]                | 8d442444
    W 0x0077883b (call+0xe5) 0x0077883b: lea      eax, [esp + 0x18]                | 8d442418
    W 0x00778898 (call+0x142) 0x00778898: lea      eax, [esp + 0x10]                | 8d442410
  [eax reads] N=9
    R 0x00778765 (call+0xf) 0x00778765: test     al, al                           | 84c0
    R 0x00778795 (call+0x3f) 0x00778795: test     al, al                           | 84c0
    R 0x007787bf (call+0x69) 0x007787bf: push     eax                              | 50
    R 0x0077881b (call+0xc5) 0x0077881b: push     eax                              | 50
    R 0x00778821 (call+0xcb) 0x00778821: test     eax, eax                         | 85c0
    R 0x00778844 (call+0xee) 0x00778844: push     eax                              | 50
    R 0x00778883 (call+0x12d) 0x00778883: mov      esi, eax                         | 8bf0
    R 0x007788a2 (call+0x14c) 0x007788a2: push     eax                              | 50
    R 0x007788b1 (call+0x15b) 0x007788b1: mov      edi, eax                         | 8bf8
  [E8/FF calls] N=23
    C 0x00778756 (call+0x0) E8->0x0047a9d0 0x00778756: call     0x47a9d0                         | e87522d0ff
    C 0x00778760 (call+0xa) E8->0x00431f10 0x00778760: call     0x431f10                         | e8ab97cbff
    C 0x0077876d (call+0x17) E8->0x0065d150 0x0077876d: call     0x65d150                         | e8de49eeff
    C 0x00778776 (call+0x20) E8->0x004325c0 0x00778776: call     0x4325c0                         | e8459ecbff
    C 0x00778786 (call+0x30) E8->0x0047af10 0x00778786: call     0x47af10                         | e88527d0ff
    C 0x00778790 (call+0x3a) E8->0x00431f10 0x00778790: call     0x431f10                         | e87b97cbff
    C 0x007787a9 (call+0x53) E8->0x0040e320 0x007787a9: call     0x40e320                         | e8725bc9ff
    C 0x007787b2 (call+0x5c) E8->0x0040e320 0x007787b2: call     0x40e320                         | e8695bc9ff
    C 0x007787c8 (call+0x72) E8->0x0040e340 0x007787c8: call     0x40e340                         | e8735bc9ff
    C 0x007787ff (call+0xa9) E8->0x00525a10 0x007787ff: call     0x525a10                         | e80cd2daff
    C 0x00778808 (call+0xb2) E8->0x004325c0 0x00778808: call     0x4325c0                         | e8b39dcbff
    C 0x00778812 (call+0xbc) E8->0x007b5440 0x00778812: call     0x7b5440                         | e829cc0300
    C 0x0077881c (call+0xc6) E8->0x00526810 0x0077881c: call     0x526810                         | e8efdfdaff
    C 0x00778832 (call+0xdc) E8->0x007b4630 0x00778832: call     0x7b4630                         | e8f9bd0300
    C 0x0077884f (call+0xf9) E8->0x00528c00 0x0077884f: call     0x528c00                         | e8ac03dbff
    C 0x00778858 (call+0x102) E8->0x007b46f0 0x00778858: call     0x7b46f0                         | e893be0300
    C 0x00778866 (call+0x110) E8->0x007b4630 0x00778866: call     0x7b4630                         | e8c5bd0300
    C 0x0077887a (call+0x124) E8->0x005278f0 0x0077887a: call     0x5278f0                         | e871f0daff
    C 0x00778885 (call+0x12f) E8->0x007b46f0 0x00778885: call     0x7b46f0                         | e866be0300
    C 0x00778893 (call+0x13d) E8->0x007b4630 0x00778893: call     0x7b4630                         | e898bd0300
    C 0x007788a8 (call+0x152) E8->0x005278f0 0x007788a8: call     0x5278f0                         | e843f0daff
    C 0x007788b3 (call+0x15d) E8->0x007b46f0 0x007788b3: call     0x7b46f0                         | e838be0300
    C 0x007788c1 (call+0x16b) E8->0x007b4630 0x007788c1: call     0x7b4630                         | e86abd0300
  [esp explicit net] -100 (static); calls=23; unstatic_adjust=False; stop=slice_end
  [window call+0x60..0x180] mov ecx,eax=0  mov [esp+X],eax=0  push eax=4
  [first eax read in whole slice] 0x00778765 distance=0xf
  [first eax read in 0x60..0x180 window] 0x007787bf distance=0x69
  [first eax write in whole slice] 0x007787b7 distance=0x61
  [diag call offsets] +0x0,+0xa,+0x17,+0x20,+0x30,+0x3a,+0x53,+0x5c,+0x72,+0xa9,+0xb2,+0xbc,+0xc6,+0xdc,+0xf9,+0x102,+0x110,+0x124,+0x12f,+0x13d,+0x152,+0x15d,+0x16b
  [diag eax-write offsets] +0x61,+0xe5,+0x142
  [first eax write before call+0x60] none  unrelated_to_this=False
  [diag eax-write offsets >=0x60] +0x61:0x7787b7,+0xe5:0x77883b,+0x142:0x778898
  [H3 flags] jcc=3 indirect_calls=0 branch_merge=False
  [diag H3 jcc] 0x778767->0x0x77878b,0x778797->0x0x778987,0x778823->0x0x77897e

--- site 03 call=0x00778a3d  slice_insns=31  slice_bytes=126 ---
  0x00778a3d: call     0x47a9d0                         | e88e1fd0ff
  0x00778a42: xor      edi, edi                         | 33ff
  0x00778a44: lea      ecx, [esp + 0x84]                | 8d8c2484000000
  0x00778a4b: push     edi                              | 57
  0x00778a4c: call     0x431f10                         | e8bf94cbff
  0x00778a51: test     al, al                           | 84c0
  0x00778a53: jne      0x778a80                         | 752b
  0x00778a55: lea      ecx, [esp + 0x84]                | 8d8c2484000000
  0x00778a5c: call     0x65d150                         | e8ef46eeff
  0x00778a61: lea      ecx, [esp + 0x84]                | 8d8c2484000000
  0x00778a68: call     0x4325c0                         | e8539bcbff
  0x00778a6d: lea      ecx, [esp + 0x84]                | 8d8c2484000000
  0x00778a74: push     1                                | 6a01
  0x00778a76: push     0x849f8c                         | 688c9f8400
  0x00778a7b: call     0x47af10                         | e89024d0ff
  0x00778a80: push     edi                              | 57
  0x00778a81: lea      ecx, [esp + 0x88]                | 8d8c2488000000
  0x00778a88: call     0x431f10                         | e88394cbff
  0x00778a8d: test     al, al                           | 84c0
  0x00778a8f: jne      0x778abb                         | 752a
  0x00778a91: mov      ecx, esi                         | 8bce
  0x00778a93: call     0x778710                         | e878fcffff
  0x00778a98: lea      ecx, [esp + 0x84]                | 8d8c2484000000
  0x00778a9f: mov      dword ptr [esp + 0x84], 0x7e1668 | c784248400000068167e00
  0x00778aaa: call     0x431b80                         | e8d190cbff
  0x00778aaf: mov      eax, esi                         | 8bc6
  0x00778ab1: pop      edi                              | 5f
  0x00778ab2: pop      esi                              | 5e
  0x00778ab3: pop      ebx                              | 5b
  0x00778ab4: add      esp, 0xd0                        | 81c4d0000000
  0x00778aba: ret                                       | c3
  [eax writes] N=1
    W 0x00778aaf (call+0x72) 0x00778aaf: mov      eax, esi                         | 8bc6
  [eax reads] N=2
    R 0x00778a51 (call+0x14) 0x00778a51: test     al, al                           | 84c0
    R 0x00778a8d (call+0x50) 0x00778a8d: test     al, al                           | 84c0
  [E8/FF calls] N=8
    C 0x00778a3d (call+0x0) E8->0x0047a9d0 0x00778a3d: call     0x47a9d0                         | e88e1fd0ff
    C 0x00778a4c (call+0xf) E8->0x00431f10 0x00778a4c: call     0x431f10                         | e8bf94cbff
    C 0x00778a5c (call+0x1f) E8->0x0065d150 0x00778a5c: call     0x65d150                         | e8ef46eeff
    C 0x00778a68 (call+0x2b) E8->0x004325c0 0x00778a68: call     0x4325c0                         | e8539bcbff
    C 0x00778a7b (call+0x3e) E8->0x0047af10 0x00778a7b: call     0x47af10                         | e89024d0ff
    C 0x00778a88 (call+0x4b) E8->0x00431f10 0x00778a88: call     0x431f10                         | e88394cbff
    C 0x00778a93 (call+0x56) E8->0x00778710 0x00778a93: call     0x778710                         | e878fcffff
    C 0x00778aaa (call+0x6d) E8->0x00431b80 0x00778aaa: call     0x431b80                         | e8d190cbff
  [esp explicit net] -4 (static); calls=8; unstatic_adjust=False; stop=ret
  [window call+0x60..0x180] mov ecx,eax=0  mov [esp+X],eax=0  push eax=0
  [first eax read in whole slice] 0x00778a51 distance=0x14
  [first eax read in 0x60..0x180 window] none
  [first eax write in whole slice] 0x00778aaf distance=0x72
  [diag call offsets] +0x0,+0xf,+0x1f,+0x2b,+0x3e,+0x4b,+0x56,+0x6d
  [diag eax-write offsets] +0x72
  [first eax write before call+0x60] none  unrelated_to_this=False
  [diag eax-write offsets >=0x60] +0x72:0x778aaf
  [H3 flags] jcc=2 indirect_calls=0 branch_merge=True
  [diag H3 jcc] 0x778a53->0x0x778a80,0x778a8f->0x0x778abb

--- site 04 call=0x00779740  slice_insns=14  slice_bytes=48 ---
  0x00779740: call     0x47a9d0                         | e88b12d0ff
  0x00779745: xor      ebx, ebx                         | 33db
  0x00779747: lea      ecx, [esp + 0x44]                | 8d4c2444
  0x0077974b: push     ebx                              | 53
  0x0077974c: call     0x431f10                         | e8bf87cbff
  0x00779751: test     al, al                           | 84c0
  0x00779753: jne      0x779770                         | 751b
  0x00779755: lea      ecx, [esp + 0x44]                | 8d4c2444
  0x00779759: mov      dword ptr [esp + 0x44], 0x7e1668 | c744244468167e00
  0x00779761: call     0x431b80                         | e81a84cbff
  0x00779766: xor      al, al                           | 32c0
  0x00779768: pop      ebx                              | 5b
  0x00779769: add      esp, 0x98                        | 81c498000000
  0x0077976f: ret                                       | c3
  [eax writes] N=1
    W 0x00779766 (call+0x26) 0x00779766: xor      al, al                           | 32c0
  [eax reads] N=2
    R 0x00779751 (call+0x11) 0x00779751: test     al, al                           | 84c0
    R 0x00779766 (call+0x26) 0x00779766: xor      al, al                           | 32c0
  [E8/FF calls] N=3
    C 0x00779740 (call+0x0) E8->0x0047a9d0 0x00779740: call     0x47a9d0                         | e88b12d0ff
    C 0x0077974c (call+0xc) E8->0x00431f10 0x0077974c: call     0x431f10                         | e8bf87cbff
    C 0x00779761 (call+0x21) E8->0x00431b80 0x00779761: call     0x431b80                         | e81a84cbff
  [esp explicit net] +0 (static); calls=3; unstatic_adjust=False; stop=ret
  [window call+0x60..0x180] mov ecx,eax=0  mov [esp+X],eax=0  push eax=0
  [first eax read in whole slice] 0x00779751 distance=0x11
  [first eax read in 0x60..0x180 window] none
  [first eax write in whole slice] 0x00779766 distance=0x26
  [diag call offsets] +0x0,+0xc,+0x21
  [diag eax-write offsets] +0x26
  [first eax write before call+0x60] 0x00779766 +0x26 0x00779766: xor      al, al                           | 32c0  unrelated_to_this=True
  [diag eax-write offsets >=0x60] 
  [H3 flags] jcc=1 indirect_calls=0 branch_merge=True
  [diag H3 jcc] 0x779753->0x0x779770

--- site 05 call=0x00779843  slice_insns=65  slice_bytes=252 ---
  0x00779843: call     0x47a9d0                         | e88811d0ff
  0x00779848: xor      ebx, ebx                         | 33db
  0x0077984a: lea      ecx, [esp + 0x48]                | 8d4c2448
  0x0077984e: push     ebx                              | 53
  0x0077984f: call     0x431f10                         | e8bc86cbff
  0x00779854: test     al, al                           | 84c0
  0x00779856: jne      0x77987a                         | 7522
  0x00779858: lea      ecx, [esp + 0x48]                | 8d4c2448
  0x0077985c: call     0x65d150                         | e8ef38eeff
  0x00779861: lea      ecx, [esp + 0x48]                | 8d4c2448
  0x00779865: call     0x4325c0                         | e8568dcbff
  0x0077986a: lea      ecx, [esp + 0x48]                | 8d4c2448
  0x0077986e: push     1                                | 6a01
  0x00779870: push     0x849f8c                         | 688c9f8400
  0x00779875: call     0x47af10                         | e89616d0ff
  0x0077987a: mov      eax, 0x7e1b0c                    | b80c1b7e00
  0x0077987f: lea      ecx, [esp + 0x18]                | 8d4c2418
  0x00779883: mov      dword ptr [esp + 0x18], eax      | 89442418
  0x00779887: mov      dword ptr [esp + 0x24], eax      | 89442424
  0x0077988b: lea      eax, [esp + 0x24]                | 8d442424
  0x0077988f: mov      dword ptr [esp + 0xc], ebx       | 895c240c
  0x00779893: push     eax                              | 50
  0x00779894: mov      dword ptr [esp + 0x14], ebx      | 895c2414
  0x00779898: mov      dword ptr [esp + 0x20], ebx      | 895c2420
  0x0077989c: mov      dword ptr [esp + 0x24], ebx      | 895c2424
  0x007798a0: mov      dword ptr [esp + 0x2c], ebx      | 895c242c
  0x007798a4: mov      dword ptr [esp + 0x30], ebx      | 895c2430
  0x007798a8: mov      dword ptr [esp + 0x18], 0x7e1b04 | c7442418041b7e00
  0x007798b0: call     0x40e340                         | e88b4ac9ff
  0x007798b5: lea      ecx, [esp + 0x48]                | 8d4c2448
  0x007798b9: mov      dword ptr [esp + 0x14], 0x7e1afc | c7442414fc1a7e00
  0x007798c1: push     ebx                              | 53
  0x007798c2: mov      dword ptr [esp + 0x34], ebx      | 895c2434
  0x007798c6: mov      dword ptr [esp + 0x38], ebx      | 895c2438
  0x007798ca: mov      dword ptr [esp + 0x3c], ebx      | 895c243c
  0x007798ce: mov      byte ptr [esp + 0x40], bl        | 885c2440
  0x007798d2: mov      dword ptr [esp + 0x44], ebx      | 895c2444
  0x007798d6: mov      dword ptr [esp + 0x48], ebx      | 895c2448
  0x007798da: mov      dword ptr [esp + 0xc], 0x7ea5f4  | c744240cf4a57e00
  0x007798e2: call     0x431f10                         | e82986cbff
  0x007798e7: test     al, al                           | 84c0
  0x007798e9: je       0x77991c                         | 7431
  0x007798eb: lea      ecx, [esp + 0x48]                | 8d4c2448
  0x007798ef: push     ebx                              | 53
  0x007798f0: push     ecx                              | 51
  0x007798f1: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x007798f5: call     0x525a10                         | e816c1daff
  0x007798fa: lea      ecx, [esp + 8]                   | 8d4c2408
  0x007798fe: push     esi                              | 56
  0x007798ff: push     0x84a120                         | 6820a18400
  0x00779904: push     0x84a11c                         | 681ca18400
  0x00779909: call     0x529560                         | e852fcdaff
  0x0077990e: lea      edx, [esp + 0x48]                | 8d542448
  0x00779912: lea      ecx, [esp + 8]                   | 8d4c2408
  0x00779916: push     edx                              | 52
  0x00779917: call     0x526420                         | e804cbdaff
  0x0077991c: lea      ecx, [esp + 8]                   | 8d4c2408
  0x00779920: call     0x5256f0                         | e8cbbddaff
  0x00779925: lea      ecx, [esp + 0x48]                | 8d4c2448
  0x00779929: mov      dword ptr [esp + 0x48], 0x7e1668 | c744244868167e00
  0x00779931: call     0x431b80                         | e84a82cbff
  0x00779936: pop      esi                              | 5e
  0x00779937: pop      ebx                              | 5b
  0x00779938: add      esp, 0x98                        | 81c498000000
  0x0077993e: ret                                       | c3
  [eax writes] N=2
    W 0x0077987a (call+0x37) 0x0077987a: mov      eax, 0x7e1b0c                    | b80c1b7e00
    W 0x0077988b (call+0x48) 0x0077988b: lea      eax, [esp + 0x24]                | 8d442424
  [eax reads] N=5
    R 0x00779854 (call+0x11) 0x00779854: test     al, al                           | 84c0
    R 0x00779883 (call+0x40) 0x00779883: mov      dword ptr [esp + 0x18], eax      | 89442418
    R 0x00779887 (call+0x44) 0x00779887: mov      dword ptr [esp + 0x24], eax      | 89442424
    R 0x00779893 (call+0x50) 0x00779893: push     eax                              | 50
    R 0x007798e7 (call+0xa4) 0x007798e7: test     al, al                           | 84c0
  [E8/FF calls] N=12
    C 0x00779843 (call+0x0) E8->0x0047a9d0 0x00779843: call     0x47a9d0                         | e88811d0ff
    C 0x0077984f (call+0xc) E8->0x00431f10 0x0077984f: call     0x431f10                         | e8bc86cbff
    C 0x0077985c (call+0x19) E8->0x0065d150 0x0077985c: call     0x65d150                         | e8ef38eeff
    C 0x00779865 (call+0x22) E8->0x004325c0 0x00779865: call     0x4325c0                         | e8568dcbff
    C 0x00779875 (call+0x32) E8->0x0047af10 0x00779875: call     0x47af10                         | e89616d0ff
    C 0x007798b0 (call+0x6d) E8->0x0040e340 0x007798b0: call     0x40e340                         | e88b4ac9ff
    C 0x007798e2 (call+0x9f) E8->0x00431f10 0x007798e2: call     0x431f10                         | e82986cbff
    C 0x007798f5 (call+0xb2) E8->0x00525a10 0x007798f5: call     0x525a10                         | e816c1daff
    C 0x00779909 (call+0xc6) E8->0x00529560 0x00779909: call     0x529560                         | e852fcdaff
    C 0x00779917 (call+0xd4) E8->0x00526420 0x00779917: call     0x526420                         | e804cbdaff
    C 0x00779920 (call+0xdd) E8->0x005256f0 0x00779920: call     0x5256f0                         | e8cbbddaff
    C 0x00779931 (call+0xee) E8->0x00431b80 0x00779931: call     0x431b80                         | e84a82cbff
  [esp explicit net] -36 (static); calls=12; unstatic_adjust=False; stop=ret
  [window call+0x60..0x180] mov ecx,eax=0  mov [esp+X],eax=0  push eax=0
  [first eax read in whole slice] 0x00779854 distance=0x11
  [first eax read in 0x60..0x180 window] 0x007798e7 distance=0xa4
  [first eax write in whole slice] 0x0077987a distance=0x37
  [diag call offsets] +0x0,+0xc,+0x19,+0x22,+0x32,+0x6d,+0x9f,+0xb2,+0xc6,+0xd4,+0xdd,+0xee
  [diag eax-write offsets] +0x37,+0x48
  [first eax write before call+0x60] 0x0077987a +0x37 0x0077987a: mov      eax, 0x7e1b0c                    | b80c1b7e00  unrelated_to_this=True
  [diag eax-write offsets >=0x60] 
  [H3 flags] jcc=2 indirect_calls=0 branch_merge=False
  [diag H3 jcc] 0x779856->0x0x77987a,0x7798e9->0x0x77991c

--- site 06 call=0x00779950  slice_insns=14  slice_bytes=48 ---
  0x00779950: call     0x47a9d0                         | e87b10d0ff
  0x00779955: xor      ebx, ebx                         | 33db
  0x00779957: lea      ecx, [esp + 0x44]                | 8d4c2444
  0x0077995b: push     ebx                              | 53
  0x0077995c: call     0x431f10                         | e8af85cbff
  0x00779961: test     al, al                           | 84c0
  0x00779963: jne      0x779980                         | 751b
  0x00779965: lea      ecx, [esp + 0x44]                | 8d4c2444
  0x00779969: mov      dword ptr [esp + 0x44], 0x7e1668 | c744244468167e00
  0x00779971: call     0x431b80                         | e80a82cbff
  0x00779976: xor      al, al                           | 32c0
  0x00779978: pop      ebx                              | 5b
  0x00779979: add      esp, 0x98                        | 81c498000000
  0x0077997f: ret                                       | c3
  [eax writes] N=1
    W 0x00779976 (call+0x26) 0x00779976: xor      al, al                           | 32c0
  [eax reads] N=2
    R 0x00779961 (call+0x11) 0x00779961: test     al, al                           | 84c0
    R 0x00779976 (call+0x26) 0x00779976: xor      al, al                           | 32c0
  [E8/FF calls] N=3
    C 0x00779950 (call+0x0) E8->0x0047a9d0 0x00779950: call     0x47a9d0                         | e87b10d0ff
    C 0x0077995c (call+0xc) E8->0x00431f10 0x0077995c: call     0x431f10                         | e8af85cbff
    C 0x00779971 (call+0x21) E8->0x00431b80 0x00779971: call     0x431b80                         | e80a82cbff
  [esp explicit net] +0 (static); calls=3; unstatic_adjust=False; stop=ret
  [window call+0x60..0x180] mov ecx,eax=0  mov [esp+X],eax=0  push eax=0
  [first eax read in whole slice] 0x00779961 distance=0x11
  [first eax read in 0x60..0x180 window] none
  [first eax write in whole slice] 0x00779976 distance=0x26
  [diag call offsets] +0x0,+0xc,+0x21
  [diag eax-write offsets] +0x26
  [first eax write before call+0x60] 0x00779976 +0x26 0x00779976: xor      al, al                           | 32c0  unrelated_to_this=True
  [diag eax-write offsets >=0x60] 
  [H3 flags] jcc=1 indirect_calls=0 branch_merge=True
  [diag H3 jcc] 0x779963->0x0x779980

--- site 07 call=0x00779a53  slice_insns=65  slice_bytes=252 ---
  0x00779a53: call     0x47a9d0                         | e8780fd0ff
  0x00779a58: xor      ebx, ebx                         | 33db
  0x00779a5a: lea      ecx, [esp + 0x48]                | 8d4c2448
  0x00779a5e: push     ebx                              | 53
  0x00779a5f: call     0x431f10                         | e8ac84cbff
  0x00779a64: test     al, al                           | 84c0
  0x00779a66: jne      0x779a8a                         | 7522
  0x00779a68: lea      ecx, [esp + 0x48]                | 8d4c2448
  0x00779a6c: call     0x65d150                         | e8df36eeff
  0x00779a71: lea      ecx, [esp + 0x48]                | 8d4c2448
  0x00779a75: call     0x4325c0                         | e8468bcbff
  0x00779a7a: lea      ecx, [esp + 0x48]                | 8d4c2448
  0x00779a7e: push     1                                | 6a01
  0x00779a80: push     0x849f8c                         | 688c9f8400
  0x00779a85: call     0x47af10                         | e88614d0ff
  0x00779a8a: mov      eax, 0x7e1b0c                    | b80c1b7e00
  0x00779a8f: lea      ecx, [esp + 0x18]                | 8d4c2418
  0x00779a93: mov      dword ptr [esp + 0x18], eax      | 89442418
  0x00779a97: mov      dword ptr [esp + 0x24], eax      | 89442424
  0x00779a9b: lea      eax, [esp + 0x24]                | 8d442424
  0x00779a9f: mov      dword ptr [esp + 0xc], ebx       | 895c240c
  0x00779aa3: push     eax                              | 50
  0x00779aa4: mov      dword ptr [esp + 0x14], ebx      | 895c2414
  0x00779aa8: mov      dword ptr [esp + 0x20], ebx      | 895c2420
  0x00779aac: mov      dword ptr [esp + 0x24], ebx      | 895c2424
  0x00779ab0: mov      dword ptr [esp + 0x2c], ebx      | 895c242c
  0x00779ab4: mov      dword ptr [esp + 0x30], ebx      | 895c2430
  0x00779ab8: mov      dword ptr [esp + 0x18], 0x7e1b04 | c7442418041b7e00
  0x00779ac0: call     0x40e340                         | e87b48c9ff
  0x00779ac5: lea      ecx, [esp + 0x48]                | 8d4c2448
  0x00779ac9: mov      dword ptr [esp + 0x14], 0x7e1afc | c7442414fc1a7e00
  0x00779ad1: push     ebx                              | 53
  0x00779ad2: mov      dword ptr [esp + 0x34], ebx      | 895c2434
  0x00779ad6: mov      dword ptr [esp + 0x38], ebx      | 895c2438
  0x00779ada: mov      dword ptr [esp + 0x3c], ebx      | 895c243c
  0x00779ade: mov      byte ptr [esp + 0x40], bl        | 885c2440
  0x00779ae2: mov      dword ptr [esp + 0x44], ebx      | 895c2444
  0x00779ae6: mov      dword ptr [esp + 0x48], ebx      | 895c2448
  0x00779aea: mov      dword ptr [esp + 0xc], 0x7ea5f4  | c744240cf4a57e00
  0x00779af2: call     0x431f10                         | e81984cbff
  0x00779af7: test     al, al                           | 84c0
  0x00779af9: je       0x779b2c                         | 7431
  0x00779afb: lea      ecx, [esp + 0x48]                | 8d4c2448
  0x00779aff: push     ebx                              | 53
  0x00779b00: push     ecx                              | 51
  0x00779b01: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x00779b05: call     0x525a10                         | e806bfdaff
  0x00779b0a: lea      ecx, [esp + 8]                   | 8d4c2408
  0x00779b0e: push     esi                              | 56
  0x00779b0f: push     0x84a12c                         | 682ca18400
  0x00779b14: push     0x84a11c                         | 681ca18400
  0x00779b19: call     0x529560                         | e842fadaff
  0x00779b1e: lea      edx, [esp + 0x48]                | 8d542448
  0x00779b22: lea      ecx, [esp + 8]                   | 8d4c2408
  0x00779b26: push     edx                              | 52
  0x00779b27: call     0x526420                         | e8f4c8daff
  0x00779b2c: lea      ecx, [esp + 8]                   | 8d4c2408
  0x00779b30: call     0x5256f0                         | e8bbbbdaff
  0x00779b35: lea      ecx, [esp + 0x48]                | 8d4c2448
  0x00779b39: mov      dword ptr [esp + 0x48], 0x7e1668 | c744244868167e00
  0x00779b41: call     0x431b80                         | e83a80cbff
  0x00779b46: pop      esi                              | 5e
  0x00779b47: pop      ebx                              | 5b
  0x00779b48: add      esp, 0x98                        | 81c498000000
  0x00779b4e: ret                                       | c3
  [eax writes] N=2
    W 0x00779a8a (call+0x37) 0x00779a8a: mov      eax, 0x7e1b0c                    | b80c1b7e00
    W 0x00779a9b (call+0x48) 0x00779a9b: lea      eax, [esp + 0x24]                | 8d442424
  [eax reads] N=5
    R 0x00779a64 (call+0x11) 0x00779a64: test     al, al                           | 84c0
    R 0x00779a93 (call+0x40) 0x00779a93: mov      dword ptr [esp + 0x18], eax      | 89442418
    R 0x00779a97 (call+0x44) 0x00779a97: mov      dword ptr [esp + 0x24], eax      | 89442424
    R 0x00779aa3 (call+0x50) 0x00779aa3: push     eax                              | 50
    R 0x00779af7 (call+0xa4) 0x00779af7: test     al, al                           | 84c0
  [E8/FF calls] N=12
    C 0x00779a53 (call+0x0) E8->0x0047a9d0 0x00779a53: call     0x47a9d0                         | e8780fd0ff
    C 0x00779a5f (call+0xc) E8->0x00431f10 0x00779a5f: call     0x431f10                         | e8ac84cbff
    C 0x00779a6c (call+0x19) E8->0x0065d150 0x00779a6c: call     0x65d150                         | e8df36eeff
    C 0x00779a75 (call+0x22) E8->0x004325c0 0x00779a75: call     0x4325c0                         | e8468bcbff
    C 0x00779a85 (call+0x32) E8->0x0047af10 0x00779a85: call     0x47af10                         | e88614d0ff
    C 0x00779ac0 (call+0x6d) E8->0x0040e340 0x00779ac0: call     0x40e340                         | e87b48c9ff
    C 0x00779af2 (call+0x9f) E8->0x00431f10 0x00779af2: call     0x431f10                         | e81984cbff
    C 0x00779b05 (call+0xb2) E8->0x00525a10 0x00779b05: call     0x525a10                         | e806bfdaff
    C 0x00779b19 (call+0xc6) E8->0x00529560 0x00779b19: call     0x529560                         | e842fadaff
    C 0x00779b27 (call+0xd4) E8->0x00526420 0x00779b27: call     0x526420                         | e8f4c8daff
    C 0x00779b30 (call+0xdd) E8->0x005256f0 0x00779b30: call     0x5256f0                         | e8bbbbdaff
    C 0x00779b41 (call+0xee) E8->0x00431b80 0x00779b41: call     0x431b80                         | e83a80cbff
  [esp explicit net] -36 (static); calls=12; unstatic_adjust=False; stop=ret
  [window call+0x60..0x180] mov ecx,eax=0  mov [esp+X],eax=0  push eax=0
  [first eax read in whole slice] 0x00779a64 distance=0x11
  [first eax read in 0x60..0x180 window] 0x00779af7 distance=0xa4
  [first eax write in whole slice] 0x00779a8a distance=0x37
  [diag call offsets] +0x0,+0xc,+0x19,+0x22,+0x32,+0x6d,+0x9f,+0xb2,+0xc6,+0xd4,+0xdd,+0xee
  [diag eax-write offsets] +0x37,+0x48
  [first eax write before call+0x60] 0x00779a8a +0x37 0x00779a8a: mov      eax, 0x7e1b0c                    | b80c1b7e00  unrelated_to_this=True
  [diag eax-write offsets >=0x60] 
  [H3 flags] jcc=2 indirect_calls=0 branch_merge=False
  [diag H3 jcc] 0x779a66->0x0x779a8a,0x779af9->0x0x779b2c

--- site 08 call=0x00779b63  slice_insns=78  slice_bytes=299 ---
  0x00779b63: call     0x47a9d0                         | e8680ed0ff
  0x00779b68: xor      ebx, ebx                         | 33db
  0x00779b6a: lea      ecx, [esp + 0x54]                | 8d4c2454
  0x00779b6e: push     ebx                              | 53
  0x00779b6f: call     0x431f10                         | e89c83cbff
  0x00779b74: test     al, al                           | 84c0
  0x00779b76: jne      0x779b85                         | 750d
  0x00779b78: push     ebx                              | 53
  0x00779b79: mov      ecx, esi                         | 8bce
  0x00779b7b: call     0x7b4630                         | e8b0aa0300
  0x00779b80: jmp      0x779c72                         | e9ed000000
  0x00779b85: mov      eax, 0x7e1b0c                    | b80c1b7e00
  0x00779b8a: lea      ecx, [esp + 0x24]                | 8d4c2424
  0x00779b8e: mov      dword ptr [esp + 0x24], eax      | 89442424
  0x00779b92: mov      dword ptr [esp + 0x30], eax      | 89442430
  0x00779b96: lea      eax, [esp + 0x30]                | 8d442430
  0x00779b9a: mov      dword ptr [esp + 0x18], ebx      | 895c2418
  0x00779b9e: push     eax                              | 50
  0x00779b9f: mov      dword ptr [esp + 0x20], ebx      | 895c2420
  0x00779ba3: mov      dword ptr [esp + 0x2c], ebx      | 895c242c
  0x00779ba7: mov      dword ptr [esp + 0x30], ebx      | 895c2430
  0x00779bab: mov      dword ptr [esp + 0x38], ebx      | 895c2438
  0x00779baf: mov      dword ptr [esp + 0x3c], ebx      | 895c243c
  0x00779bb3: mov      dword ptr [esp + 0x24], 0x7e1b04 | c7442424041b7e00
  0x00779bbb: call     0x40e340                         | e88047c9ff
  0x00779bc0: lea      ecx, [esp + 0x54]                | 8d4c2454
  0x00779bc4: mov      dword ptr [esp + 0x20], 0x7e1afc | c7442420fc1a7e00
  0x00779bcc: push     ebx                              | 53
  0x00779bcd: push     ecx                              | 51
  0x00779bce: lea      ecx, [esp + 0x1c]                | 8d4c241c
  0x00779bd2: mov      dword ptr [esp + 0x44], ebx      | 895c2444
  0x00779bd6: mov      dword ptr [esp + 0x48], ebx      | 895c2448
  0x00779bda: mov      dword ptr [esp + 0x4c], ebx      | 895c244c
  0x00779bde: mov      byte ptr [esp + 0x50], bl        | 885c2450
  0x00779be2: mov      dword ptr [esp + 0x54], ebx      | 895c2454
  0x00779be6: mov      dword ptr [esp + 0x58], ebx      | 895c2458
  0x00779bea: mov      dword ptr [esp + 0x1c], 0x7ea5f4 | c744241cf4a57e00
  0x00779bf2: call     0x525a10                         | e819bedaff
  0x00779bf7: lea      ecx, [esp + 0x54]                | 8d4c2454
  0x00779bfb: call     0x4325c0                         | e8c089cbff
  0x00779c00: lea      ecx, [esp + 8]                   | 8d4c2408
  0x00779c04: call     0x7b4620                         | e817aa0300
  0x00779c09: lea      ecx, [esp + 0xc]                 | 8d4c240c
  0x00779c0d: push     0x84a120                         | 6820a18400
  0x00779c12: call     0x7b4630                         | e819aa0300
  0x00779c17: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x00779c1b: push     0x84a13c                         | 683ca18400
  0x00779c20: call     0x7b4630                         | e80baa0300
  0x00779c25: lea      edx, [esp + 8]                   | 8d542408
  0x00779c29: lea      eax, [esp + 8]                   | 8d442408
  0x00779c2d: push     edx                              | 52
  0x00779c2e: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x00779c32: push     eax                              | 50
  0x00779c33: lea      edx, [esp + 0x18]                | 8d542418
  0x00779c37: push     ecx                              | 51
  0x00779c38: push     edx                              | 52
  0x00779c39: lea      ecx, [esp + 0x24]                | 8d4c2424
  0x00779c3d: call     0x528c00                         | e8beefdaff
  0x00779c42: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x00779c46: call     0x7b46f0                         | e8a5aa0300
  0x00779c4b: lea      ecx, [esp + 0xc]                 | 8d4c240c
  0x00779c4f: call     0x7b46f0                         | e89caa0300
  0x00779c54: lea      eax, [esp + 8]                   | 8d442408
  0x00779c58: mov      ecx, esi                         | 8bce
  0x00779c5a: push     eax                              | 50
  0x00779c5b: call     0x7b4690                         | e830aa0300
  0x00779c60: lea      ecx, [esp + 8]                   | 8d4c2408
  0x00779c64: call     0x7b46f0                         | e887aa0300
  0x00779c69: lea      ecx, [esp + 0x14]                | 8d4c2414
  0x00779c6d: call     0x5256f0                         | e87ebadaff
  0x00779c72: lea      ecx, [esp + 0x54]                | 8d4c2454
  0x00779c76: mov      dword ptr [esp + 0x54], 0x7e1668 | c744245468167e00
  0x00779c7e: call     0x431b80                         | e8fd7ecbff
  0x00779c83: mov      eax, esi                         | 8bc6
  0x00779c85: pop      esi                              | 5e
  0x00779c86: pop      ebx                              | 5b
  0x00779c87: add      esp, 0xa4                        | 81c4a4000000
  0x00779c8d: ret                                       | c3
  [eax writes] N=5
    W 0x00779b85 (call+0x22) 0x00779b85: mov      eax, 0x7e1b0c                    | b80c1b7e00
    W 0x00779b96 (call+0x33) 0x00779b96: lea      eax, [esp + 0x30]                | 8d442430
    W 0x00779c29 (call+0xc6) 0x00779c29: lea      eax, [esp + 8]                   | 8d442408
    W 0x00779c54 (call+0xf1) 0x00779c54: lea      eax, [esp + 8]                   | 8d442408
    W 0x00779c83 (call+0x120) 0x00779c83: mov      eax, esi                         | 8bc6
  [eax reads] N=6
    R 0x00779b74 (call+0x11) 0x00779b74: test     al, al                           | 84c0
    R 0x00779b8e (call+0x2b) 0x00779b8e: mov      dword ptr [esp + 0x24], eax      | 89442424
    R 0x00779b92 (call+0x2f) 0x00779b92: mov      dword ptr [esp + 0x30], eax      | 89442430
    R 0x00779b9e (call+0x3b) 0x00779b9e: push     eax                              | 50
    R 0x00779c32 (call+0xcf) 0x00779c32: push     eax                              | 50
    R 0x00779c5a (call+0xf7) 0x00779c5a: push     eax                              | 50
  [E8/FF calls] N=16
    C 0x00779b63 (call+0x0) E8->0x0047a9d0 0x00779b63: call     0x47a9d0                         | e8680ed0ff
    C 0x00779b6f (call+0xc) E8->0x00431f10 0x00779b6f: call     0x431f10                         | e89c83cbff
    C 0x00779b7b (call+0x18) E8->0x007b4630 0x00779b7b: call     0x7b4630                         | e8b0aa0300
    C 0x00779bbb (call+0x58) E8->0x0040e340 0x00779bbb: call     0x40e340                         | e88047c9ff
    C 0x00779bf2 (call+0x8f) E8->0x00525a10 0x00779bf2: call     0x525a10                         | e819bedaff
    C 0x00779bfb (call+0x98) E8->0x004325c0 0x00779bfb: call     0x4325c0                         | e8c089cbff
    C 0x00779c04 (call+0xa1) E8->0x007b4620 0x00779c04: call     0x7b4620                         | e817aa0300
    C 0x00779c12 (call+0xaf) E8->0x007b4630 0x00779c12: call     0x7b4630                         | e819aa0300
    C 0x00779c20 (call+0xbd) E8->0x007b4630 0x00779c20: call     0x7b4630                         | e80baa0300
    C 0x00779c3d (call+0xda) E8->0x00528c00 0x00779c3d: call     0x528c00                         | e8beefdaff
    C 0x00779c46 (call+0xe3) E8->0x007b46f0 0x00779c46: call     0x7b46f0                         | e8a5aa0300
    C 0x00779c4f (call+0xec) E8->0x007b46f0 0x00779c4f: call     0x7b46f0                         | e89caa0300
    C 0x00779c5b (call+0xf8) E8->0x007b4690 0x00779c5b: call     0x7b4690                         | e830aa0300
    C 0x00779c64 (call+0x101) E8->0x007b46f0 0x00779c64: call     0x7b46f0                         | e887aa0300
    C 0x00779c6d (call+0x10a) E8->0x005256f0 0x00779c6d: call     0x5256f0                         | e87ebadaff
    C 0x00779c7e (call+0x11b) E8->0x00431b80 0x00779c7e: call     0x431b80                         | e8fd7ecbff
  [esp explicit net] -40 (static); calls=16; unstatic_adjust=False; stop=ret
  [window call+0x60..0x180] mov ecx,eax=0  mov [esp+X],eax=0  push eax=2
  [first eax read in whole slice] 0x00779b74 distance=0x11
  [first eax read in 0x60..0x180 window] 0x00779c32 distance=0xcf
  [first eax write in whole slice] 0x00779b85 distance=0x22
  [diag call offsets] +0x0,+0xc,+0x18,+0x58,+0x8f,+0x98,+0xa1,+0xaf,+0xbd,+0xda,+0xe3,+0xec,+0xf8,+0x101,+0x10a,+0x11b
  [diag eax-write offsets] +0x22,+0x33,+0xc6,+0xf1,+0x120
  [first eax write before call+0x60] 0x00779b85 +0x22 0x00779b85: mov      eax, 0x7e1b0c                    | b80c1b7e00  unrelated_to_this=True
  [diag eax-write offsets >=0x60] +0xc6:0x779c29,+0xf1:0x779c54,+0x120:0x779c83
  [H3 flags] jcc=1 indirect_calls=0 branch_merge=False
  [diag H3 jcc] 0x779b76->0x0x779b85

--- site 09 call=0x00779ca3  slice_insns=77  slice_bytes=298 ---
  0x00779ca3: call     0x47a9d0                         | e8280dd0ff
  0x00779ca8: xor      ebx, ebx                         | 33db
  0x00779caa: lea      ecx, [esp + 0x50]                | 8d4c2450
  0x00779cae: push     ebx                              | 53
  0x00779caf: call     0x431f10                         | e85c82cbff
  0x00779cb4: test     al, al                           | 84c0
  0x00779cb6: jne      0x779cda                         | 7522
  0x00779cb8: lea      ecx, [esp + 0x50]                | 8d4c2450
  0x00779cbc: call     0x65d150                         | e88f34eeff
  0x00779cc1: lea      ecx, [esp + 0x50]                | 8d4c2450
  0x00779cc5: call     0x4325c0                         | e8f688cbff
  0x00779cca: lea      ecx, [esp + 0x50]                | 8d4c2450
  0x00779cce: push     1                                | 6a01
  0x00779cd0: push     0x849f8c                         | 688c9f8400
  0x00779cd5: call     0x47af10                         | e83612d0ff
  0x00779cda: mov      eax, 0x7e1b0c                    | b80c1b7e00
  0x00779cdf: lea      ecx, [esp + 0x20]                | 8d4c2420
  0x00779ce3: mov      dword ptr [esp + 0x20], eax      | 89442420
  0x00779ce7: mov      dword ptr [esp + 0x2c], eax      | 8944242c
  0x00779ceb: lea      eax, [esp + 0x2c]                | 8d44242c
  0x00779cef: mov      dword ptr [esp + 0x14], ebx      | 895c2414
  0x00779cf3: push     eax                              | 50
  0x00779cf4: mov      dword ptr [esp + 0x1c], ebx      | 895c241c
  0x00779cf8: mov      dword ptr [esp + 0x28], ebx      | 895c2428
  0x00779cfc: mov      dword ptr [esp + 0x2c], ebx      | 895c242c
  0x00779d00: mov      dword ptr [esp + 0x34], ebx      | 895c2434
  0x00779d04: mov      dword ptr [esp + 0x38], ebx      | 895c2438
  0x00779d08: mov      dword ptr [esp + 0x20], 0x7e1b04 | c7442420041b7e00
  0x00779d10: call     0x40e340                         | e82b46c9ff
  0x00779d15: lea      ecx, [esp + 0x50]                | 8d4c2450
  0x00779d19: mov      dword ptr [esp + 0x1c], 0x7e1afc | c744241cfc1a7e00
  0x00779d21: push     ebx                              | 53
  0x00779d22: mov      dword ptr [esp + 0x3c], ebx      | 895c243c
  0x00779d26: mov      dword ptr [esp + 0x40], ebx      | 895c2440
  0x00779d2a: mov      dword ptr [esp + 0x44], ebx      | 895c2444
  0x00779d2e: mov      byte ptr [esp + 0x48], bl        | 885c2448
  0x00779d32: mov      dword ptr [esp + 0x4c], ebx      | 895c244c
  0x00779d36: mov      dword ptr [esp + 0x50], ebx      | 895c2450
  0x00779d3a: mov      dword ptr [esp + 0x14], 0x7ea5f4 | c7442414f4a57e00
  0x00779d42: call     0x431f10                         | e8c981cbff
  0x00779d47: test     al, al                           | 84c0
  0x00779d49: je       0x779daa                         | 745f
  0x00779d4b: lea      ecx, [esp + 0x50]                | 8d4c2450
  0x00779d4f: push     ebx                              | 53
  0x00779d50: push     ecx                              | 51
  0x00779d51: lea      ecx, [esp + 0x18]                | 8d4c2418
  0x00779d55: call     0x525a10                         | e8b6bcdaff
  0x00779d5a: lea      ecx, [esp + 8]                   | 8d4c2408
  0x00779d5e: push     0x84a120                         | 6820a18400
  0x00779d63: call     0x7b4630                         | e8c8a80300
  0x00779d68: lea      ecx, [esp + 0xc]                 | 8d4c240c
  0x00779d6c: push     0x84a13c                         | 683ca18400
  0x00779d71: call     0x7b4630                         | e8baa80300
  0x00779d76: lea      edx, [esp + 8]                   | 8d542408
  0x00779d7a: lea      eax, [esp + 0xc]                 | 8d44240c
  0x00779d7e: push     esi                              | 56
  0x00779d7f: push     edx                              | 52
  0x00779d80: push     eax                              | 50
  0x00779d81: lea      ecx, [esp + 0x1c]                | 8d4c241c
  0x00779d85: call     0x5289e0                         | e856ecdaff
  0x00779d8a: lea      ecx, [esp + 0xc]                 | 8d4c240c
  0x00779d8e: call     0x7b46f0                         | e85da90300
  0x00779d93: lea      ecx, [esp + 8]                   | 8d4c2408
  0x00779d97: call     0x7b46f0                         | e854a90300
  0x00779d9c: lea      ecx, [esp + 0x50]                | 8d4c2450
  0x00779da0: push     ecx                              | 51
  0x00779da1: lea      ecx, [esp + 0x14]                | 8d4c2414
  0x00779da5: call     0x526420                         | e876c6daff
  0x00779daa: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x00779dae: call     0x5256f0                         | e83db9daff
  0x00779db3: lea      ecx, [esp + 0x50]                | 8d4c2450
  0x00779db7: mov      dword ptr [esp + 0x50], 0x7e1668 | c744245068167e00
  0x00779dbf: call     0x431b80                         | e8bc7dcbff
  0x00779dc4: pop      esi                              | 5e
  0x00779dc5: pop      ebx                              | 5b
  0x00779dc6: add      esp, 0xa0                        | 81c4a0000000
  0x00779dcc: ret                                       | c3
  [eax writes] N=3
    W 0x00779cda (call+0x37) 0x00779cda: mov      eax, 0x7e1b0c                    | b80c1b7e00
    W 0x00779ceb (call+0x48) 0x00779ceb: lea      eax, [esp + 0x2c]                | 8d44242c
    W 0x00779d7a (call+0xd7) 0x00779d7a: lea      eax, [esp + 0xc]                 | 8d44240c
  [eax reads] N=6
    R 0x00779cb4 (call+0x11) 0x00779cb4: test     al, al                           | 84c0
    R 0x00779ce3 (call+0x40) 0x00779ce3: mov      dword ptr [esp + 0x20], eax      | 89442420
    R 0x00779ce7 (call+0x44) 0x00779ce7: mov      dword ptr [esp + 0x2c], eax      | 8944242c
    R 0x00779cf3 (call+0x50) 0x00779cf3: push     eax                              | 50
    R 0x00779d47 (call+0xa4) 0x00779d47: test     al, al                           | 84c0
    R 0x00779d80 (call+0xdd) 0x00779d80: push     eax                              | 50
  [E8/FF calls] N=16
    C 0x00779ca3 (call+0x0) E8->0x0047a9d0 0x00779ca3: call     0x47a9d0                         | e8280dd0ff
    C 0x00779caf (call+0xc) E8->0x00431f10 0x00779caf: call     0x431f10                         | e85c82cbff
    C 0x00779cbc (call+0x19) E8->0x0065d150 0x00779cbc: call     0x65d150                         | e88f34eeff
    C 0x00779cc5 (call+0x22) E8->0x004325c0 0x00779cc5: call     0x4325c0                         | e8f688cbff
    C 0x00779cd5 (call+0x32) E8->0x0047af10 0x00779cd5: call     0x47af10                         | e83612d0ff
    C 0x00779d10 (call+0x6d) E8->0x0040e340 0x00779d10: call     0x40e340                         | e82b46c9ff
    C 0x00779d42 (call+0x9f) E8->0x00431f10 0x00779d42: call     0x431f10                         | e8c981cbff
    C 0x00779d55 (call+0xb2) E8->0x00525a10 0x00779d55: call     0x525a10                         | e8b6bcdaff
    C 0x00779d63 (call+0xc0) E8->0x007b4630 0x00779d63: call     0x7b4630                         | e8c8a80300
    C 0x00779d71 (call+0xce) E8->0x007b4630 0x00779d71: call     0x7b4630                         | e8baa80300
    C 0x00779d85 (call+0xe2) E8->0x005289e0 0x00779d85: call     0x5289e0                         | e856ecdaff
    C 0x00779d8e (call+0xeb) E8->0x007b46f0 0x00779d8e: call     0x7b46f0                         | e85da90300
    C 0x00779d97 (call+0xf4) E8->0x007b46f0 0x00779d97: call     0x7b46f0                         | e854a90300
    C 0x00779da5 (call+0x102) E8->0x00526420 0x00779da5: call     0x526420                         | e876c6daff
    C 0x00779dae (call+0x10b) E8->0x005256f0 0x00779dae: call     0x5256f0                         | e83db9daff
    C 0x00779dbf (call+0x11c) E8->0x00431b80 0x00779dbf: call     0x431b80                         | e8bc7dcbff
  [esp explicit net] -44 (static); calls=16; unstatic_adjust=False; stop=ret
  [window call+0x60..0x180] mov ecx,eax=0  mov [esp+X],eax=0  push eax=1
  [first eax read in whole slice] 0x00779cb4 distance=0x11
  [first eax read in 0x60..0x180 window] 0x00779d47 distance=0xa4
  [first eax write in whole slice] 0x00779cda distance=0x37
  [diag call offsets] +0x0,+0xc,+0x19,+0x22,+0x32,+0x6d,+0x9f,+0xb2,+0xc0,+0xce,+0xe2,+0xeb,+0xf4,+0x102,+0x10b,+0x11c
  [diag eax-write offsets] +0x37,+0x48,+0xd7
  [first eax write before call+0x60] 0x00779cda +0x37 0x00779cda: mov      eax, 0x7e1b0c                    | b80c1b7e00  unrelated_to_this=True
  [diag eax-write offsets >=0x60] +0xd7:0x779d7a
  [H3 flags] jcc=2 indirect_calls=0 branch_merge=True
  [diag H3 jcc] 0x779cb6->0x0x779cda,0x779d49->0x0x779daa

--- site 10 call=0x00779de3  slice_insns=78  slice_bytes=299 ---
  0x00779de3: call     0x47a9d0                         | e8e80bd0ff
  0x00779de8: xor      ebx, ebx                         | 33db
  0x00779dea: lea      ecx, [esp + 0x54]                | 8d4c2454
  0x00779dee: push     ebx                              | 53
  0x00779def: call     0x431f10                         | e81c81cbff
  0x00779df4: test     al, al                           | 84c0
  0x00779df6: jne      0x779e05                         | 750d
  0x00779df8: push     ebx                              | 53
  0x00779df9: mov      ecx, esi                         | 8bce
  0x00779dfb: call     0x7b4630                         | e830a80300
  0x00779e00: jmp      0x779ef2                         | e9ed000000
  0x00779e05: mov      eax, 0x7e1b0c                    | b80c1b7e00
  0x00779e0a: lea      ecx, [esp + 0x24]                | 8d4c2424
  0x00779e0e: mov      dword ptr [esp + 0x24], eax      | 89442424
  0x00779e12: mov      dword ptr [esp + 0x30], eax      | 89442430
  0x00779e16: lea      eax, [esp + 0x30]                | 8d442430
  0x00779e1a: mov      dword ptr [esp + 0x18], ebx      | 895c2418
  0x00779e1e: push     eax                              | 50
  0x00779e1f: mov      dword ptr [esp + 0x20], ebx      | 895c2420
  0x00779e23: mov      dword ptr [esp + 0x2c], ebx      | 895c242c
  0x00779e27: mov      dword ptr [esp + 0x30], ebx      | 895c2430
  0x00779e2b: mov      dword ptr [esp + 0x38], ebx      | 895c2438
  0x00779e2f: mov      dword ptr [esp + 0x3c], ebx      | 895c243c
  0x00779e33: mov      dword ptr [esp + 0x24], 0x7e1b04 | c7442424041b7e00
  0x00779e3b: call     0x40e340                         | e80045c9ff
  0x00779e40: lea      ecx, [esp + 0x54]                | 8d4c2454
  0x00779e44: mov      dword ptr [esp + 0x20], 0x7e1afc | c7442420fc1a7e00
  0x00779e4c: push     ebx                              | 53
  0x00779e4d: push     ecx                              | 51
  0x00779e4e: lea      ecx, [esp + 0x1c]                | 8d4c241c
  0x00779e52: mov      dword ptr [esp + 0x44], ebx      | 895c2444
  0x00779e56: mov      dword ptr [esp + 0x48], ebx      | 895c2448
  0x00779e5a: mov      dword ptr [esp + 0x4c], ebx      | 895c244c
  0x00779e5e: mov      byte ptr [esp + 0x50], bl        | 885c2450
  0x00779e62: mov      dword ptr [esp + 0x54], ebx      | 895c2454
  0x00779e66: mov      dword ptr [esp + 0x58], ebx      | 895c2458
  0x00779e6a: mov      dword ptr [esp + 0x1c], 0x7ea5f4 | c744241cf4a57e00
  0x00779e72: call     0x525a10                         | e899bbdaff
  0x00779e77: lea      ecx, [esp + 0x54]                | 8d4c2454
  0x00779e7b: call     0x4325c0                         | e84087cbff
  0x00779e80: lea      ecx, [esp + 8]                   | 8d4c2408
  0x00779e84: call     0x7b4620                         | e897a70300
  0x00779e89: lea      ecx, [esp + 0xc]                 | 8d4c240c
  0x00779e8d: push     0x84a14c                         | 684ca18400
  0x00779e92: call     0x7b4630                         | e899a70300
  0x00779e97: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x00779e9b: push     0x84a13c                         | 683ca18400
  0x00779ea0: call     0x7b4630                         | e88ba70300
  0x00779ea5: lea      edx, [esp + 8]                   | 8d542408
  0x00779ea9: lea      eax, [esp + 8]                   | 8d442408
  0x00779ead: push     edx                              | 52
  0x00779eae: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x00779eb2: push     eax                              | 50
  0x00779eb3: lea      edx, [esp + 0x18]                | 8d542418
  0x00779eb7: push     ecx                              | 51
  0x00779eb8: push     edx                              | 52
  0x00779eb9: lea      ecx, [esp + 0x24]                | 8d4c2424
  0x00779ebd: call     0x528c00                         | e83eeddaff
  0x00779ec2: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x00779ec6: call     0x7b46f0                         | e825a80300
  0x00779ecb: lea      ecx, [esp + 0xc]                 | 8d4c240c
  0x00779ecf: call     0x7b46f0                         | e81ca80300
  0x00779ed4: lea      eax, [esp + 8]                   | 8d442408
  0x00779ed8: mov      ecx, esi                         | 8bce
  0x00779eda: push     eax                              | 50
  0x00779edb: call     0x7b4690                         | e8b0a70300
  0x00779ee0: lea      ecx, [esp + 8]                   | 8d4c2408
  0x00779ee4: call     0x7b46f0                         | e807a80300
  0x00779ee9: lea      ecx, [esp + 0x14]                | 8d4c2414
  0x00779eed: call     0x5256f0                         | e8feb7daff
  0x00779ef2: lea      ecx, [esp + 0x54]                | 8d4c2454
  0x00779ef6: mov      dword ptr [esp + 0x54], 0x7e1668 | c744245468167e00
  0x00779efe: call     0x431b80                         | e87d7ccbff
  0x00779f03: mov      eax, esi                         | 8bc6
  0x00779f05: pop      esi                              | 5e
  0x00779f06: pop      ebx                              | 5b
  0x00779f07: add      esp, 0xa4                        | 81c4a4000000
  0x00779f0d: ret                                       | c3
  [eax writes] N=5
    W 0x00779e05 (call+0x22) 0x00779e05: mov      eax, 0x7e1b0c                    | b80c1b7e00
    W 0x00779e16 (call+0x33) 0x00779e16: lea      eax, [esp + 0x30]                | 8d442430
    W 0x00779ea9 (call+0xc6) 0x00779ea9: lea      eax, [esp + 8]                   | 8d442408
    W 0x00779ed4 (call+0xf1) 0x00779ed4: lea      eax, [esp + 8]                   | 8d442408
    W 0x00779f03 (call+0x120) 0x00779f03: mov      eax, esi                         | 8bc6
  [eax reads] N=6
    R 0x00779df4 (call+0x11) 0x00779df4: test     al, al                           | 84c0
    R 0x00779e0e (call+0x2b) 0x00779e0e: mov      dword ptr [esp + 0x24], eax      | 89442424
    R 0x00779e12 (call+0x2f) 0x00779e12: mov      dword ptr [esp + 0x30], eax      | 89442430
    R 0x00779e1e (call+0x3b) 0x00779e1e: push     eax                              | 50
    R 0x00779eb2 (call+0xcf) 0x00779eb2: push     eax                              | 50
    R 0x00779eda (call+0xf7) 0x00779eda: push     eax                              | 50
  [E8/FF calls] N=16
    C 0x00779de3 (call+0x0) E8->0x0047a9d0 0x00779de3: call     0x47a9d0                         | e8e80bd0ff
    C 0x00779def (call+0xc) E8->0x00431f10 0x00779def: call     0x431f10                         | e81c81cbff
    C 0x00779dfb (call+0x18) E8->0x007b4630 0x00779dfb: call     0x7b4630                         | e830a80300
    C 0x00779e3b (call+0x58) E8->0x0040e340 0x00779e3b: call     0x40e340                         | e80045c9ff
    C 0x00779e72 (call+0x8f) E8->0x00525a10 0x00779e72: call     0x525a10                         | e899bbdaff
    C 0x00779e7b (call+0x98) E8->0x004325c0 0x00779e7b: call     0x4325c0                         | e84087cbff
    C 0x00779e84 (call+0xa1) E8->0x007b4620 0x00779e84: call     0x7b4620                         | e897a70300
    C 0x00779e92 (call+0xaf) E8->0x007b4630 0x00779e92: call     0x7b4630                         | e899a70300
    C 0x00779ea0 (call+0xbd) E8->0x007b4630 0x00779ea0: call     0x7b4630                         | e88ba70300
    C 0x00779ebd (call+0xda) E8->0x00528c00 0x00779ebd: call     0x528c00                         | e83eeddaff
    C 0x00779ec6 (call+0xe3) E8->0x007b46f0 0x00779ec6: call     0x7b46f0                         | e825a80300
    C 0x00779ecf (call+0xec) E8->0x007b46f0 0x00779ecf: call     0x7b46f0                         | e81ca80300
    C 0x00779edb (call+0xf8) E8->0x007b4690 0x00779edb: call     0x7b4690                         | e8b0a70300
    C 0x00779ee4 (call+0x101) E8->0x007b46f0 0x00779ee4: call     0x7b46f0                         | e807a80300
    C 0x00779eed (call+0x10a) E8->0x005256f0 0x00779eed: call     0x5256f0                         | e8feb7daff
    C 0x00779efe (call+0x11b) E8->0x00431b80 0x00779efe: call     0x431b80                         | e87d7ccbff
  [esp explicit net] -40 (static); calls=16; unstatic_adjust=False; stop=ret
  [window call+0x60..0x180] mov ecx,eax=0  mov [esp+X],eax=0  push eax=2
  [first eax read in whole slice] 0x00779df4 distance=0x11
  [first eax read in 0x60..0x180 window] 0x00779eb2 distance=0xcf
  [first eax write in whole slice] 0x00779e05 distance=0x22
  [diag call offsets] +0x0,+0xc,+0x18,+0x58,+0x8f,+0x98,+0xa1,+0xaf,+0xbd,+0xda,+0xe3,+0xec,+0xf8,+0x101,+0x10a,+0x11b
  [diag eax-write offsets] +0x22,+0x33,+0xc6,+0xf1,+0x120
  [first eax write before call+0x60] 0x00779e05 +0x22 0x00779e05: mov      eax, 0x7e1b0c                    | b80c1b7e00  unrelated_to_this=True
  [diag eax-write offsets >=0x60] +0xc6:0x779ea9,+0xf1:0x779ed4,+0x120:0x779f03
  [H3 flags] jcc=1 indirect_calls=0 branch_merge=False
  [diag H3 jcc] 0x779df6->0x0x779e05

--- site 11 call=0x00779f23  slice_insns=77  slice_bytes=298 ---
  0x00779f23: call     0x47a9d0                         | e8a80ad0ff
  0x00779f28: xor      ebx, ebx                         | 33db
  0x00779f2a: lea      ecx, [esp + 0x50]                | 8d4c2450
  0x00779f2e: push     ebx                              | 53
  0x00779f2f: call     0x431f10                         | e8dc7fcbff
  0x00779f34: test     al, al                           | 84c0
  0x00779f36: jne      0x779f5a                         | 7522
  0x00779f38: lea      ecx, [esp + 0x50]                | 8d4c2450
  0x00779f3c: call     0x65d150                         | e80f32eeff
  0x00779f41: lea      ecx, [esp + 0x50]                | 8d4c2450
  0x00779f45: call     0x4325c0                         | e87686cbff
  0x00779f4a: lea      ecx, [esp + 0x50]                | 8d4c2450
  0x00779f4e: push     1                                | 6a01
  0x00779f50: push     0x849f8c                         | 688c9f8400
  0x00779f55: call     0x47af10                         | e8b60fd0ff
  0x00779f5a: mov      eax, 0x7e1b0c                    | b80c1b7e00
  0x00779f5f: lea      ecx, [esp + 0x20]                | 8d4c2420
  0x00779f63: mov      dword ptr [esp + 0x20], eax      | 89442420
  0x00779f67: mov      dword ptr [esp + 0x2c], eax      | 8944242c
  0x00779f6b: lea      eax, [esp + 0x2c]                | 8d44242c
  0x00779f6f: mov      dword ptr [esp + 0x14], ebx      | 895c2414
  0x00779f73: push     eax                              | 50
  0x00779f74: mov      dword ptr [esp + 0x1c], ebx      | 895c241c
  0x00779f78: mov      dword ptr [esp + 0x28], ebx      | 895c2428
  0x00779f7c: mov      dword ptr [esp + 0x2c], ebx      | 895c242c
  0x00779f80: mov      dword ptr [esp + 0x34], ebx      | 895c2434
  0x00779f84: mov      dword ptr [esp + 0x38], ebx      | 895c2438
  0x00779f88: mov      dword ptr [esp + 0x20], 0x7e1b04 | c7442420041b7e00
  0x00779f90: call     0x40e340                         | e8ab43c9ff
  0x00779f95: lea      ecx, [esp + 0x50]                | 8d4c2450
  0x00779f99: mov      dword ptr [esp + 0x1c], 0x7e1afc | c744241cfc1a7e00
  0x00779fa1: push     ebx                              | 53
  0x00779fa2: mov      dword ptr [esp + 0x3c], ebx      | 895c243c
  0x00779fa6: mov      dword ptr [esp + 0x40], ebx      | 895c2440
  0x00779faa: mov      dword ptr [esp + 0x44], ebx      | 895c2444
  0x00779fae: mov      byte ptr [esp + 0x48], bl        | 885c2448
  0x00779fb2: mov      dword ptr [esp + 0x4c], ebx      | 895c244c
  0x00779fb6: mov      dword ptr [esp + 0x50], ebx      | 895c2450
  0x00779fba: mov      dword ptr [esp + 0x14], 0x7ea5f4 | c7442414f4a57e00
  0x00779fc2: call     0x431f10                         | e8497fcbff
  0x00779fc7: test     al, al                           | 84c0
  0x00779fc9: je       0x77a02a                         | 745f
  0x00779fcb: lea      ecx, [esp + 0x50]                | 8d4c2450
  0x00779fcf: push     ebx                              | 53
  0x00779fd0: push     ecx                              | 51
  0x00779fd1: lea      ecx, [esp + 0x18]                | 8d4c2418
  0x00779fd5: call     0x525a10                         | e836badaff
  0x00779fda: lea      ecx, [esp + 8]                   | 8d4c2408
  0x00779fde: push     0x84a14c                         | 684ca18400
  0x00779fe3: call     0x7b4630                         | e848a60300
  0x00779fe8: lea      ecx, [esp + 0xc]                 | 8d4c240c
  0x00779fec: push     0x84a13c                         | 683ca18400
  0x00779ff1: call     0x7b4630                         | e83aa60300
  0x00779ff6: lea      edx, [esp + 8]                   | 8d542408
  0x00779ffa: lea      eax, [esp + 0xc]                 | 8d44240c
  0x00779ffe: push     esi                              | 56
  0x00779fff: push     edx                              | 52
  0x0077a000: push     eax                              | 50
  0x0077a001: lea      ecx, [esp + 0x1c]                | 8d4c241c
  0x0077a005: call     0x5289e0                         | e8d6e9daff
  0x0077a00a: lea      ecx, [esp + 0xc]                 | 8d4c240c
  0x0077a00e: call     0x7b46f0                         | e8dda60300
  0x0077a013: lea      ecx, [esp + 8]                   | 8d4c2408
  0x0077a017: call     0x7b46f0                         | e8d4a60300
  0x0077a01c: lea      ecx, [esp + 0x50]                | 8d4c2450
  0x0077a020: push     ecx                              | 51
  0x0077a021: lea      ecx, [esp + 0x14]                | 8d4c2414
  0x0077a025: call     0x526420                         | e8f6c3daff
  0x0077a02a: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x0077a02e: call     0x5256f0                         | e8bdb6daff
  0x0077a033: lea      ecx, [esp + 0x50]                | 8d4c2450
  0x0077a037: mov      dword ptr [esp + 0x50], 0x7e1668 | c744245068167e00
  0x0077a03f: call     0x431b80                         | e83c7bcbff
  0x0077a044: pop      esi                              | 5e
  0x0077a045: pop      ebx                              | 5b
  0x0077a046: add      esp, 0xa0                        | 81c4a0000000
  0x0077a04c: ret                                       | c3
  [eax writes] N=3
    W 0x00779f5a (call+0x37) 0x00779f5a: mov      eax, 0x7e1b0c                    | b80c1b7e00
    W 0x00779f6b (call+0x48) 0x00779f6b: lea      eax, [esp + 0x2c]                | 8d44242c
    W 0x00779ffa (call+0xd7) 0x00779ffa: lea      eax, [esp + 0xc]                 | 8d44240c
  [eax reads] N=6
    R 0x00779f34 (call+0x11) 0x00779f34: test     al, al                           | 84c0
    R 0x00779f63 (call+0x40) 0x00779f63: mov      dword ptr [esp + 0x20], eax      | 89442420
    R 0x00779f67 (call+0x44) 0x00779f67: mov      dword ptr [esp + 0x2c], eax      | 8944242c
    R 0x00779f73 (call+0x50) 0x00779f73: push     eax                              | 50
    R 0x00779fc7 (call+0xa4) 0x00779fc7: test     al, al                           | 84c0
    R 0x0077a000 (call+0xdd) 0x0077a000: push     eax                              | 50
  [E8/FF calls] N=16
    C 0x00779f23 (call+0x0) E8->0x0047a9d0 0x00779f23: call     0x47a9d0                         | e8a80ad0ff
    C 0x00779f2f (call+0xc) E8->0x00431f10 0x00779f2f: call     0x431f10                         | e8dc7fcbff
    C 0x00779f3c (call+0x19) E8->0x0065d150 0x00779f3c: call     0x65d150                         | e80f32eeff
    C 0x00779f45 (call+0x22) E8->0x004325c0 0x00779f45: call     0x4325c0                         | e87686cbff
    C 0x00779f55 (call+0x32) E8->0x0047af10 0x00779f55: call     0x47af10                         | e8b60fd0ff
    C 0x00779f90 (call+0x6d) E8->0x0040e340 0x00779f90: call     0x40e340                         | e8ab43c9ff
    C 0x00779fc2 (call+0x9f) E8->0x00431f10 0x00779fc2: call     0x431f10                         | e8497fcbff
    C 0x00779fd5 (call+0xb2) E8->0x00525a10 0x00779fd5: call     0x525a10                         | e836badaff
    C 0x00779fe3 (call+0xc0) E8->0x007b4630 0x00779fe3: call     0x7b4630                         | e848a60300
    C 0x00779ff1 (call+0xce) E8->0x007b4630 0x00779ff1: call     0x7b4630                         | e83aa60300
    C 0x0077a005 (call+0xe2) E8->0x005289e0 0x0077a005: call     0x5289e0                         | e8d6e9daff
    C 0x0077a00e (call+0xeb) E8->0x007b46f0 0x0077a00e: call     0x7b46f0                         | e8dda60300
    C 0x0077a017 (call+0xf4) E8->0x007b46f0 0x0077a017: call     0x7b46f0                         | e8d4a60300
    C 0x0077a025 (call+0x102) E8->0x00526420 0x0077a025: call     0x526420                         | e8f6c3daff
    C 0x0077a02e (call+0x10b) E8->0x005256f0 0x0077a02e: call     0x5256f0                         | e8bdb6daff
    C 0x0077a03f (call+0x11c) E8->0x00431b80 0x0077a03f: call     0x431b80                         | e83c7bcbff
  [esp explicit net] -44 (static); calls=16; unstatic_adjust=False; stop=ret
  [window call+0x60..0x180] mov ecx,eax=0  mov [esp+X],eax=0  push eax=1
  [first eax read in whole slice] 0x00779f34 distance=0x11
  [first eax read in 0x60..0x180 window] 0x00779fc7 distance=0xa4
  [first eax write in whole slice] 0x00779f5a distance=0x37
  [diag call offsets] +0x0,+0xc,+0x19,+0x22,+0x32,+0x6d,+0x9f,+0xb2,+0xc0,+0xce,+0xe2,+0xeb,+0xf4,+0x102,+0x10b,+0x11c
  [diag eax-write offsets] +0x37,+0x48,+0xd7
  [first eax write before call+0x60] 0x00779f5a +0x37 0x00779f5a: mov      eax, 0x7e1b0c                    | b80c1b7e00  unrelated_to_this=True
  [diag eax-write offsets >=0x60] +0xd7:0x779ffa
  [H3 flags] jcc=2 indirect_calls=0 branch_merge=True
  [diag H3 jcc] 0x779f36->0x0x779f5a,0x779fc9->0x0x77a02a

--- site 12 call=0x0077a0f7  slice_insns=102  slice_bytes=380 ---
  0x0077a0f7: call     0x47a9d0                         | e8d408d0ff
  0x0077a0fc: push     ebx                              | 53
  0x0077a0fd: lea      ecx, [esp + 0x60]                | 8d4c2460
  0x0077a101: call     0x431f10                         | e80a7ecbff
  0x0077a106: test     al, al                           | 84c0
  0x0077a108: jne      0x77a12c                         | 7522
  0x0077a10a: lea      ecx, [esp + 0x5c]                | 8d4c245c
  0x0077a10e: call     0x65d150                         | e83d30eeff
  0x0077a113: lea      ecx, [esp + 0x5c]                | 8d4c245c
  0x0077a117: call     0x4325c0                         | e8a484cbff
  0x0077a11c: push     1                                | 6a01
  0x0077a11e: push     0x849f8c                         | 688c9f8400
  0x0077a123: lea      ecx, [esp + 0x64]                | 8d4c2464
  0x0077a127: call     0x47af10                         | e8e40dd0ff
  0x0077a12c: push     ebx                              | 53
  0x0077a12d: lea      ecx, [esp + 0x60]                | 8d4c2460
  0x0077a131: call     0x431f10                         | e8da7dcbff
  0x0077a136: test     al, al                           | 84c0
  0x0077a138: je       0x77a473                         | 0f8435030000
  0x0077a13e: mov      eax, 0x7e1b0c                    | b80c1b7e00
  0x0077a143: lea      ecx, [esp + 0x24]                | 8d4c2424
  0x0077a147: mov      dword ptr [esp + 0x24], eax      | 89442424
  0x0077a14b: mov      dword ptr [esp + 0x30], eax      | 89442430
  0x0077a14f: lea      eax, [esp + 0x30]                | 8d442430
  0x0077a153: mov      dword ptr [esp + 0x18], ebx      | 895c2418
  0x0077a157: push     eax                              | 50
  0x0077a158: mov      dword ptr [esp + 0x20], ebx      | 895c2420
  0x0077a15c: mov      dword ptr [esp + 0x2c], ebx      | 895c242c
  0x0077a160: mov      dword ptr [esp + 0x30], ebx      | 895c2430
  0x0077a164: mov      dword ptr [esp + 0x38], ebx      | 895c2438
  0x0077a168: mov      dword ptr [esp + 0x3c], ebx      | 895c243c
  0x0077a16c: mov      dword ptr [esp + 0x24], 0x7e1b04 | c7442424041b7e00
  0x0077a174: call     0x40e340                         | e8c741c9ff
  0x0077a179: lea      ecx, [esp + 0x5c]                | 8d4c245c
  0x0077a17d: push     ebx                              | 53
  0x0077a17e: push     ecx                              | 51
  0x0077a17f: lea      ecx, [esp + 0x1c]                | 8d4c241c
  0x0077a183: mov      dword ptr [esp + 0x28], 0x7e1afc | c7442428fc1a7e00
  0x0077a18b: mov      dword ptr [esp + 0x44], ebx      | 895c2444
  0x0077a18f: mov      dword ptr [esp + 0x48], ebx      | 895c2448
  0x0077a193: mov      dword ptr [esp + 0x4c], ebx      | 895c244c
  0x0077a197: mov      byte ptr [esp + 0x50], bl        | 885c2450
  0x0077a19b: mov      dword ptr [esp + 0x54], ebx      | 895c2454
  0x0077a19f: mov      dword ptr [esp + 0x58], ebx      | 895c2458
  0x0077a1a3: mov      dword ptr [esp + 0x1c], 0x7ea5f4 | c744241cf4a57e00
  0x0077a1ab: call     0x525a10                         | e860b8daff
  0x0077a1b0: push     0x849f84                         | 68849f8400
  0x0077a1b5: lea      ecx, [esp + 0xc]                 | 8d4c240c
  0x0077a1b9: call     0x7b4630                         | e872a40300
  0x0077a1be: lea      edx, [esi + 0xc]                 | 8d560c
  0x0077a1c1: lea      eax, [esp + 8]                   | 8d442408
  0x0077a1c5: push     edx                              | 52
  0x0077a1c6: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x0077a1ca: push     eax                              | 50
  0x0077a1cb: push     ecx                              | 51
  0x0077a1cc: lea      ecx, [esp + 0x20]                | 8d4c2420
  0x0077a1d0: call     0x5289e0                         | e80be8daff
  0x0077a1d5: lea      ecx, [esp + 8]                   | 8d4c2408
  0x0077a1d9: call     0x7b46f0                         | e812a50300
  0x0077a1de: push     0x849f7c                         | 687c9f8400
  0x0077a1e3: lea      ecx, [esp + 0xc]                 | 8d4c240c
  0x0077a1e7: call     0x7b4630                         | e844a40300
  0x0077a1ec: mov      edx, dword ptr [esi + 0x10]      | 8b5610
  0x0077a1ef: push     ebx                              | 53
  0x0077a1f0: lea      eax, [esp + 0xc]                 | 8d44240c
  0x0077a1f4: push     edx                              | 52
  0x0077a1f5: lea      ecx, [esp + 0x14]                | 8d4c2414
  0x0077a1f9: push     eax                              | 50
  0x0077a1fa: push     ecx                              | 51
  0x0077a1fb: lea      ecx, [esp + 0x24]                | 8d4c2424
  0x0077a1ff: call     0x527640                         | e83cd4daff
  0x0077a204: lea      ecx, [esp + 8]                   | 8d4c2408
  0x0077a208: call     0x7b46f0                         | e8e3a40300
  0x0077a20d: push     0x849fcc                         | 68cc9f8400
  0x0077a212: lea      ecx, [esp + 0xc]                 | 8d4c240c
  0x0077a216: call     0x7b4630                         | e815a40300
  0x0077a21b: mov      dl, byte ptr [esi + 0x14]        | 8a5614
  0x0077a21e: lea      eax, [esp + 8]                   | 8d442408
  0x0077a222: push     edx                              | 52
  0x0077a223: lea      ecx, [esp + 0x10]                | 8d4c2410
  0x0077a227: push     eax                              | 50
  0x0077a228: push     ecx                              | 51
  0x0077a229: lea      ecx, [esp + 0x20]                | 8d4c2420
  0x0077a22d: call     0x5295a0                         | e86ef3daff
  0x0077a232: lea      ecx, [esp + 8]                   | 8d4c2408
  0x0077a236: call     0x7b46f0                         | e8b5a40300
  0x0077a23b: push     0x824d4c                         | 684c4d8200
  0x0077a240: lea      ecx, [esp + 0xc]                 | 8d4c240c
  0x0077a244: call     0x7b4630                         | e8e7a30300
  0x0077a249: mov      edx, dword ptr [esi + 0x1c]      | 8b561c
  0x0077a24c: push     ebx                              | 53
  0x0077a24d: lea      eax, [esp + 0xc]                 | 8d44240c
  0x0077a251: push     edx                              | 52
  0x0077a252: lea      ecx, [esp + 0x14]                | 8d4c2414
  0x0077a256: push     eax                              | 50
  0x0077a257: push     ecx                              | 51
  0x0077a258: lea      ecx, [esp + 0x24]                | 8d4c2424
  0x0077a25c: call     0x527640                         | e8dfd3daff
  0x0077a261: lea      ecx, [esp + 8]                   | 8d4c2408
  0x0077a265: call     0x7b46f0                         | e886a40300
  0x0077a26a: push     0x81b138                         | 6838b18100
  0x0077a26f: lea      ecx, [esp + 0xc]                 | 8d4c240c
  [eax writes] N=6
    W 0x0077a13e (call+0x47) 0x0077a13e: mov      eax, 0x7e1b0c                    | b80c1b7e00
    W 0x0077a14f (call+0x58) 0x0077a14f: lea      eax, [esp + 0x30]                | 8d442430
    W 0x0077a1c1 (call+0xca) 0x0077a1c1: lea      eax, [esp + 8]                   | 8d442408
    W 0x0077a1f0 (call+0xf9) 0x0077a1f0: lea      eax, [esp + 0xc]                 | 8d44240c
    W 0x0077a21e (call+0x127) 0x0077a21e: lea      eax, [esp + 8]                   | 8d442408
    W 0x0077a24d (call+0x156) 0x0077a24d: lea      eax, [esp + 0xc]                 | 8d44240c
  [eax reads] N=9
    R 0x0077a106 (call+0xf) 0x0077a106: test     al, al                           | 84c0
    R 0x0077a136 (call+0x3f) 0x0077a136: test     al, al                           | 84c0
    R 0x0077a147 (call+0x50) 0x0077a147: mov      dword ptr [esp + 0x24], eax      | 89442424
    R 0x0077a14b (call+0x54) 0x0077a14b: mov      dword ptr [esp + 0x30], eax      | 89442430
    R 0x0077a157 (call+0x60) 0x0077a157: push     eax                              | 50
    R 0x0077a1ca (call+0xd3) 0x0077a1ca: push     eax                              | 50
    R 0x0077a1f9 (call+0x102) 0x0077a1f9: push     eax                              | 50
    R 0x0077a227 (call+0x130) 0x0077a227: push     eax                              | 50
    R 0x0077a256 (call+0x15f) 0x0077a256: push     eax                              | 50
  [E8/FF calls] N=20
    C 0x0077a0f7 (call+0x0) E8->0x0047a9d0 0x0077a0f7: call     0x47a9d0                         | e8d408d0ff
    C 0x0077a101 (call+0xa) E8->0x00431f10 0x0077a101: call     0x431f10                         | e80a7ecbff
    C 0x0077a10e (call+0x17) E8->0x0065d150 0x0077a10e: call     0x65d150                         | e83d30eeff
    C 0x0077a117 (call+0x20) E8->0x004325c0 0x0077a117: call     0x4325c0                         | e8a484cbff
    C 0x0077a127 (call+0x30) E8->0x0047af10 0x0077a127: call     0x47af10                         | e8e40dd0ff
    C 0x0077a131 (call+0x3a) E8->0x00431f10 0x0077a131: call     0x431f10                         | e8da7dcbff
    C 0x0077a174 (call+0x7d) E8->0x0040e340 0x0077a174: call     0x40e340                         | e8c741c9ff
    C 0x0077a1ab (call+0xb4) E8->0x00525a10 0x0077a1ab: call     0x525a10                         | e860b8daff
    C 0x0077a1b9 (call+0xc2) E8->0x007b4630 0x0077a1b9: call     0x7b4630                         | e872a40300
    C 0x0077a1d0 (call+0xd9) E8->0x005289e0 0x0077a1d0: call     0x5289e0                         | e80be8daff
    C 0x0077a1d9 (call+0xe2) E8->0x007b46f0 0x0077a1d9: call     0x7b46f0                         | e812a50300
    C 0x0077a1e7 (call+0xf0) E8->0x007b4630 0x0077a1e7: call     0x7b4630                         | e844a40300
    C 0x0077a1ff (call+0x108) E8->0x00527640 0x0077a1ff: call     0x527640                         | e83cd4daff
    C 0x0077a208 (call+0x111) E8->0x007b46f0 0x0077a208: call     0x7b46f0                         | e8e3a40300
    C 0x0077a216 (call+0x11f) E8->0x007b4630 0x0077a216: call     0x7b4630                         | e815a40300
    C 0x0077a22d (call+0x136) E8->0x005295a0 0x0077a22d: call     0x5295a0                         | e86ef3daff
    C 0x0077a236 (call+0x13f) E8->0x007b46f0 0x0077a236: call     0x7b46f0                         | e8b5a40300
    C 0x0077a244 (call+0x14d) E8->0x007b4630 0x0077a244: call     0x7b4630                         | e8e7a30300
    C 0x0077a25c (call+0x165) E8->0x00527640 0x0077a25c: call     0x527640                         | e8dfd3daff
    C 0x0077a265 (call+0x16e) E8->0x007b46f0 0x0077a265: call     0x7b46f0                         | e886a40300
  [esp explicit net] -104 (static); calls=20; unstatic_adjust=False; stop=slice_end
  [window call+0x60..0x180] mov ecx,eax=0  mov [esp+X],eax=0  push eax=5
  [first eax read in whole slice] 0x0077a106 distance=0xf
  [first eax read in 0x60..0x180 window] 0x0077a157 distance=0x60
  [first eax write in whole slice] 0x0077a13e distance=0x47
  [diag call offsets] +0x0,+0xa,+0x17,+0x20,+0x30,+0x3a,+0x7d,+0xb4,+0xc2,+0xd9,+0xe2,+0xf0,+0x108,+0x111,+0x11f,+0x136,+0x13f,+0x14d,+0x165,+0x16e
  [diag eax-write offsets] +0x47,+0x58,+0xca,+0xf9,+0x127,+0x156
  [first eax write before call+0x60] 0x0077a13e +0x47 0x0077a13e: mov      eax, 0x7e1b0c                    | b80c1b7e00  unrelated_to_this=True
  [diag eax-write offsets >=0x60] +0xca:0x77a1c1,+0xf9:0x77a1f0,+0x127:0x77a21e,+0x156:0x77a24d
  [H3 flags] jcc=2 indirect_calls=0 branch_merge=False
  [diag H3 jcc] 0x77a108->0x0x77a12c,0x77a138->0x0x77a473

=== [3] CANDIDATE POINTER-SLOT TRACE (0x100 bytes -> nearest E8 -> AF10 ecx load) ===

--- candidate site=0x00764daa cand=0x00764e2d tag=push eax ---
  candidate_off=+0x83 eax_reachability=OVERWRITTEN by 0x00764e29: lea      eax, [esi + 0x48]                | 8d4648
  slice_insns=80 nearest_E8=0x00764e32->0x005278f0 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

--- candidate site=0x00764daa cand=0x00764e6a tag=push eax ---
  candidate_off=+0xc0 eax_reachability=OVERWRITTEN by 0x00764e29: lea      eax, [esi + 0x48]                | 8d4648
  slice_insns=61 nearest_E8=0x00764e79->0x007b4630 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

--- candidate site=0x00764daa cand=0x00764e6f tag=push eax ---
  candidate_off=+0xc5 eax_reachability=OVERWRITTEN by 0x00764e6b: lea      eax, [esp + 0x14]                | 8d442414
  slice_insns=59 nearest_E8=0x00764e79->0x007b4630 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

--- candidate site=0x00764daa cand=0x00764e98 tag=push eax ---
  candidate_off=+0xee eax_reachability=OVERWRITTEN by 0x00764e94: lea      eax, [esi + 0x48]                | 8d4648
  slice_insns=47 nearest_E8=0x00764e9d->0x005278f0 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

--- candidate site=0x00764daa cand=0x00764ed6 tag=push eax ---
  candidate_off=+0x12c eax_reachability=OVERWRITTEN by 0x00764ecf: mov      eax, dword ptr [esi + 0x44]      | 8b4644
  slice_insns=27 nearest_E8=0x00764ee0->0x005278f0 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

--- candidate site=0x00764daa cand=0x00764edb tag=push eax ---
  candidate_off=+0x131 eax_reachability=OVERWRITTEN by 0x00764ed7: lea      eax, [esi + 0x48]                | 8d4648
  slice_insns=24 nearest_E8=0x00764ee0->0x005278f0 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

--- candidate site=0x00778756 cand=0x007787bf tag=push eax ---
  candidate_off=+0x69 eax_reachability=OVERWRITTEN by 0x007787b7: lea      eax, [esp + 0x44]                | 8d442444
  slice_insns=64 nearest_E8=0x007787c8->0x0040e340 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

--- candidate site=0x00778756 cand=0x0077881b tag=push eax ---
  candidate_off=+0xc5 eax_reachability=OVERWRITTEN by 0x007787b7: lea      eax, [esp + 0x44]                | 8d442444
  slice_insns=68 nearest_E8=0x0077881c->0x00526810 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

--- candidate site=0x00778756 cand=0x00778844 tag=push eax ---
  candidate_off=+0xee eax_reachability=OVERWRITTEN by 0x0077883b: lea      eax, [esp + 0x18]                | 8d442418
  slice_insns=66 nearest_E8=0x0077884f->0x00528c00 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

--- candidate site=0x00778756 cand=0x007788a2 tag=push eax ---
  candidate_off=+0x14c eax_reachability=OVERWRITTEN by 0x00778898: lea      eax, [esp + 0x10]                | 8d442410
  slice_insns=70 nearest_E8=0x007788a8->0x005278f0 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

--- candidate site=0x00779b63 cand=0x00779c32 tag=push eax ---
  candidate_off=+0xcf eax_reachability=OVERWRITTEN by 0x00779c29: lea      eax, [esp + 8]                   | 8d442408
  slice_insns=26 nearest_E8=0x00779c3d->0x00528c00 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

--- candidate site=0x00779b63 cand=0x00779c5a tag=push eax ---
  candidate_off=+0xf7 eax_reachability=OVERWRITTEN by 0x00779c54: lea      eax, [esp + 8]                   | 8d442408
  slice_insns=14 nearest_E8=0x00779c5b->0x007b4690 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

--- candidate site=0x00779ca3 cand=0x00779d80 tag=push eax ---
  candidate_off=+0xdd eax_reachability=OVERWRITTEN by 0x00779d7a: lea      eax, [esp + 0xc]                 | 8d44240c
  slice_insns=20 nearest_E8=0x00779d85->0x005289e0 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

--- candidate site=0x00779de3 cand=0x00779eb2 tag=push eax ---
  candidate_off=+0xcf eax_reachability=OVERWRITTEN by 0x00779ea9: lea      eax, [esp + 8]                   | 8d442408
  slice_insns=26 nearest_E8=0x00779ebd->0x00528c00 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

--- candidate site=0x00779de3 cand=0x00779eda tag=push eax ---
  candidate_off=+0xf7 eax_reachability=OVERWRITTEN by 0x00779ed4: lea      eax, [esp + 8]                   | 8d442408
  slice_insns=14 nearest_E8=0x00779edb->0x007b4690 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

--- candidate site=0x00779f23 cand=0x0077a000 tag=push eax ---
  candidate_off=+0xdd eax_reachability=OVERWRITTEN by 0x00779ffa: lea      eax, [esp + 0xc]                 | 8d44240c
  slice_insns=20 nearest_E8=0x0077a005->0x005289e0 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

--- candidate site=0x0077a0f7 cand=0x0077a157 tag=push eax ---
  candidate_off=+0x60 eax_reachability=OVERWRITTEN by 0x0077a14f: lea      eax, [esp + 0x30]                | 8d442430
  slice_insns=70 nearest_E8=0x0077a174->0x0040e340 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

--- candidate site=0x0077a0f7 cand=0x0077a1ca tag=push eax ---
  candidate_off=+0xd3 eax_reachability=OVERWRITTEN by 0x0077a1c1: lea      eax, [esp + 8]                   | 8d442408
  slice_insns=75 nearest_E8=0x0077a1d0->0x005289e0 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

--- candidate site=0x0077a0f7 cand=0x0077a1f9 tag=push eax ---
  candidate_off=+0x102 eax_reachability=OVERWRITTEN by 0x0077a1f0: lea      eax, [esp + 0xc]                 | 8d44240c
  slice_insns=75 nearest_E8=0x0077a1ff->0x00527640 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

--- candidate site=0x0077a0f7 cand=0x0077a227 tag=push eax ---
  candidate_off=+0x130 eax_reachability=OVERWRITTEN by 0x0077a21e: lea      eax, [esp + 8]                   | 8d442408
  slice_insns=76 nearest_E8=0x0077a22d->0x005295a0 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

--- candidate site=0x0077a0f7 cand=0x0077a256 tag=push eax ---
  candidate_off=+0x15f eax_reachability=OVERWRITTEN by 0x0077a24d: lea      eax, [esp + 0xc]                 | 8d44240c
  slice_insns=76 nearest_E8=0x0077a25c->0x00527640 AF10_calls=0 ecx_loads=none candidate_slot=push-slot(esp-4, not statically equatable)
  AF10_this_slot_consumption: none

total candidates: 21

=== [4] CONCLUSION TABLE (per site) ===
site        | H1 definitional-use+AF10 | H2 eax dropped/overwritten | H3 undecidable | primary
0x00764a33 | NO                        | YES                         | YES            | H2
0x00764daa | NO                        | NO                          | YES            | H3
0x00778756 | NO                        | NO                          | YES            | H3
0x00778a3d | NO                        | NO                          | YES            | H3
0x00779740 | NO                        | YES                         | YES            | H2
0x00779843 | NO                        | YES                         | NO             | H2
0x00779950 | NO                        | YES                         | YES            | H2
0x00779a53 | NO                        | YES                         | NO             | H2
0x00779b63 | NO                        | NO                          | YES            | H3
0x00779ca3 | NO                        | NO                          | YES            | H3
0x00779de3 | NO                        | NO                          | YES            | H3
0x00779f23 | NO                        | NO                          | YES            | H3
0x0077a0f7 | NO                        | NO                          | YES            | H3
aggregate primary: H1=0 H2=5 H3=8 (total=13)
aggregate consumption counts (sum over 13): mov ecx,eax=0 mov [esp+X],eax=0 push eax=21
aggregate: first eax read in slice present at 13/13 sites; in 0x60..0x180 window at 10/13 sites
no forced closure: unresolved indirect/branch merges are reported as H3, not guessed.

=== [5] POSITIVE / NEGATIVE CONTROLS ===
POS 0x47a9e9 call bytes: e822040000 (expect e822040000 -> 0x0047ae10)
POS 0x47a9ee mov eax,esi bytes: 8bc6 (expect 8bc6) MATCH=True
    POS decode 0x0047a9e7 jle 0x47a9e9
    POS decode 0x0047a9e9 call 0x47ae10
    POS decode 0x0047a9ee mov eax, esi
    POS decode 0x0047a9f0 pop esi
NEG wrong anchor 0x47a9d1 first insn: mov esi, ecx | bytes=8bf1 ; is_call=False
NEG E8 call sites starting exactly at 0x47a9d1: 0 (expect 0) MATCH=True
NEG nop region 0x47a9f4..0x47a9ff bytes=909090909090909090909090 insns=12 eax_reads=0 (expect 0) MATCH=True
    NOP decode 0x0047a9f4: nop                                       | 90
    NOP decode 0x0047a9f5: nop                                       | 90
    NOP decode 0x0047a9f6: nop                                       | 90

elapsed_seconds: 0.696
actual_rounds: 18
duration: final one-shot run 0.696 s
OVERTIME: NO
</pre>
