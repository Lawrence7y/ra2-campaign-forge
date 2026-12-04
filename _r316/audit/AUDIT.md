R316 INDEPENDENT AUDIT

Method: one Python script, one invocation. The TSV was streamed once
with bounded memory; pefile was used only for header/section mapping
and bounded 16-byte reads. Executor result.txt files were read as
inputs; every number below was recomputed from the TSV and the PE.

1. CORPUS INTEGRITY
  insn.tsv expected=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e observed=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e match=True
  gamemd.exe expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 observed=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 match=True
  symbols.json expected=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 observed=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 match=True
  physical TSV rows=1392706 malformed=0 blank=0 address_order_violations=0
  image_base=0x400000 sections=.text 0x401000 raw_ptr=0x1000 raw_size=0x3e0000, .rdata 0x7e1000 raw_ptr=0x3e1000 raw_size=0x31000, .data 0x812000 raw_ptr=0x412000 raw_size=0x6c000, .rsrc 0xb7a000 raw_ptr=0x47e000 raw_size=0x19000, .detour 0xb93000 raw_ptr=0x497000 raw_size=0x3000

2. RECOMPUTED COUNTS
  exact_token 0x87cba4 hits=3 rows=0x7d48de,0x7d4b96,0x7d5a32
  exact_token 0x87cba0 hits=2 rows=0x7d4892,0x7d48a9
  exact_token 0x87cb20 hits=3 rows=0x7d13fc,0x7d14ed,0x7d4888
  exact_token 0x87cb98 hits=4 rows=0x7d4b0f,0x7d4b31,0x7d5952,0x7d5976
  exact_token 0x87cb9c hits=4 rows=0x7d4b15,0x7d4b37,0x7d5958,0x7d597c
  exact_token 0x7c9430 hits=54 rows=0x4086cf,0x4086ef,0x409d13,0x409d60,0x433ae7,0x434713,0x4c17f8,0x759590,0x75a308,0x777e55,0x7be5eb,0x7c97a1,0x7cc700,0x7cc795,0x7cc8b6,0x7cd4b3,0x7cda10,0x7cdd9a,0x7cde8a,0x7d0f55,0x7d2bcf,0x7d2e0b,0x7d3172,0x7d3206,0x7d3eff,0x7d464a,0x7d4898,0x7d4e98,0x7d52dd,0x7d5419,0x7d5811,0x7d5afa,0x7d5b2f,0x7d5bcf,0x7d5e62,0x7d5ec9,0x7d6769,0x7d6795,0x7d67ba,0x7d6af0,0x7d6afb,0x7d6b08,0x7d6b11,0x7d771b,0x7d946b,0x7daa43,0x7daa5e,0x7dab12,0x7dabd8,0x7daf87,0x7dafb2,0x7dd098,0x7dddb5,0x7dde27
  exact_token 0x7d0a20 hits=11 rows=0x7c9549,0x7c9660,0x7cc8da,0x7cdddb,0x7cde0c,0x7ce014,0x7ce02c,0x7d0fcf,0x7d1013,0x7d48b1,0x7d5edc
  exact_token 0x7d140b hits=18 rows=0x7c9cce,0x7cb49d,0x7cb4aa,0x7cb915,0x7cd4a5,0x7d168e,0x7d1697,0x7d4881,0x7d4a6e,0x7d4bcf,0x7d4bd8,0x7d52c3,0x7d5802,0x7d58f6,0x7dc1ec,0x7dc1fd,0x7dc223,0x7dc22e
  exact_token 0x7d4b92 hits=2 rows=0x7d48bd,0x7d4a7b
  exact_token 0x7d4a10 hits=1 rows=0x7dc703
  exact_token 0x7d4a0e hits=0 rows=none
  exact_token 0x7d4a11 hits=0 rows=none
  exact_token 0xb782dc hits=6 rows=0x7d4991,0x7d4997,0x7d49c2,0x7d49c8,0x7d4a8b,0x7d4a91
  exact_token 0xb782e0 hits=6 rows=0x7d4975,0x7d497b,0x7d49d1,0x7d49d7,0x7d4a54,0x7d4a5a
  exact_token 0xb782e4 hits=4 rows=0x7d493e,0x7d4944,0x7d4a47,0x7d4a4d
  exact_token 0xb782e8 hits=4 rows=0x7d4983,0x7d4989,0x7d4a61,0x7d4a67
  direct_call_xref 0x7c9430 count=54 rows=0x4086cf,0x4086ef,0x409d13,0x409d60,0x433ae7,0x434713,0x4c17f8,0x759590,0x75a308,0x777e55,0x7be5eb,0x7c97a1,0x7cc700,0x7cc795,0x7cc8b6,0x7cd4b3,0x7cda10,0x7cdd9a,0x7cde8a,0x7d0f55,0x7d2bcf,0x7d2e0b,0x7d3172,0x7d3206,0x7d3eff,0x7d464a,0x7d4898,0x7d4e98,0x7d52dd,0x7d5419,0x7d5811,0x7d5afa,0x7d5b2f,0x7d5bcf,0x7d5e62,0x7d5ec9,0x7d6769,0x7d6795,0x7d67ba,0x7d6af0,0x7d6afb,0x7d6b08,0x7d6b11,0x7d771b,0x7d946b,0x7daa43,0x7daa5e,0x7dab12,0x7dabd8,0x7daf87,0x7dafb2,0x7dd098,0x7dddb5,0x7dde27
  direct_call_xref 0x7d4a10 count=1 rows=0x7dc703
  direct_call_xref 0x7d4a0e count=0 rows=none
  direct_call_xref 0x7d4a11 count=0 rows=none
  direct_call_xref 0x7d48df count=0 rows=none
  direct_call_xref 0x7d140b count=18 rows=0x7c9cce,0x7cb49d,0x7cb4aa,0x7cb915,0x7cd4a5,0x7d168e,0x7d1697,0x7d4881,0x7d4a6e,0x7d4bcf,0x7d4bd8,0x7d52c3,0x7d5802,0x7d58f6,0x7dc1ec,0x7dc1fd,0x7dc223,0x7dc22e
  direct_call_xref 0x7d4b92 count=2 rows=0x7d48bd,0x7d4a7b
  direct_call_xref 0x7cd9f5 count=55 rows=0x7c8a99,0x7c8d90,0x7c93f3,0x7c947e,0x7c9812,0x7cb033,0x7cb267,0x7cb416,0x7cb435,0x7cbb90,0x7cbc14,0x7cbec3,0x7cc2d3,0x7cc46e,0x7cca63,0x7cd465,0x7cd4e4,0x7cd710,0x7cda26,0x7cdb37,0x7d06c1,0x7d0f82,0x7d1080,0x7d16c0,0x7d2daf,0x7d33a5,0x7d3407,0x7d348d,0x7d38ad,0x7d39c5,0x7d48fe,0x7d49b5,0x7d4a9f,0x7d4ceb,0x7d4d10,0x7d4d35,0x7d4fae,0x7d573f,0x7d5797,0x7d77a4,0x7d93ac,0x7d93e4,0x7d96d5,0x7d9da6,0x7dc397,0x7dd01f,0x7dd16d,0x7dd1da,0x7dd1f6,0x7dd31b,0x7dd3f5,0x7ddd36,0x7ddf09,0x7de051,0x7de15f
  direct_call_xref 0x7cda56 count=71 rows=0x7c8aaf,0x7c8de1,0x7c940d,0x7c9419,0x7c948d,0x7c982f,0x7cb050,0x7cb2ed,0x7cb468,0x7cb487,0x7cbbd1,0x7cbc26,0x7cbecc,0x7cc2f6,0x7cc491,0x7ccb08,0x7cd4d2,0x7cd5a7,0x7cd770,0x7cda44,0x7cdc93,0x7cdd43,0x7d06d7,0x7d1026,0x7d1030,0x7d109d,0x7d10a7,0x7d16d8,0x7d16f8,0x7d2e62,0x7d33b4,0x7d3477,0x7d3622,0x7d3914,0x7d39e2,0x7d495c,0x7d49a4,0x7d49e4,0x7d49f6,0x7d4a02,0x7d4ab8,0x7d4ad0,0x7d4b50,0x7d4d07,0x7d4d1c,0x7d4d66,0x7d4eb5,0x7d4fa0,0x7d4fc0,0x7d5785,0x7d57f3,0x7d77c3,0x7d93ff,0x7d94b5,0x7d96f0,0x7d9dc9,0x7dc3dc,0x7dc3e8,0x7dc3f5,0x7dd041,0x7dd0d9,0x7dd1ba,0x7dd1e8,0x7dd204,0x7dd329,0x7dd407,0x7ddd58,0x7dddf4,0x7ddf5b,0x7de069,0x7de171
  direct_call_xref 0x7cbded count=3 rows=0x7cd912,0x7d4ad8,0x7dc70c
  direct_call_xref 0x7d0a20 count=11 rows=0x7c9549,0x7c9660,0x7cc8da,0x7cdddb,0x7cde0c,0x7ce014,0x7ce02c,0x7d0fcf,0x7d1013,0x7d48b1,0x7d5edc
  direct_jmp_xref 0x7d4a10 count=0 rows=none
  direct_jmp_xref 0x7d4a0e count=0 rows=none
  direct_jmp_xref 0x7d4a11 count=0 rows=none
  direct_jmp_xref 0x7d48df count=0 rows=none
  strict_body 0x7d482c rows=105 first=0x7d482c last=0x7d4974 closed=True
  strict_body 0x7d4a10 rows=138 first=0x7d4a10 last=0x7d4b91 closed=True
  strict_body 0x7d4b92 rows=25 first=0x7d4b92 last=0x7d4bce closed=True
  strict_body 0x7d5a2e rows=25 first=0x7d5a2e last=0x7d5a67 closed=True

3. DECODED WINDOWS (ALL ROWS WITH BYTES)
  WINDOW W1_copy_append 0x7d4880..0x7d48f0 rows=34
    0x7d4881  call  0x7d140b  bytes=e885cbffff  start=0x7d482c  line=1375334
    0x7d4886  mov  esi, eax  bytes=8bf0  start=0x7d482c  line=1375335
    0x7d4888  mov  edi, 0x87cb20  bytes=bf20cb8700  start=0x7d482c  line=1375336
    0x7d488d  cmp  dword ptr [esi + 0x50], edi  bytes=397e50  start=0x7d482c  line=1375337
    0x7d4890  jne  0x7d48b9  bytes=7527  start=0x7d482c  line=1375338
    0x7d4892  push  dword ptr [0x87cba0]  bytes=ff35a0cb8700  start=0x7d482c  line=1375339
    0x7d4898  call  0x7c9430  bytes=e8934bffff  start=0x7d482c  line=1375340
    0x7d489d  test  eax, eax  bytes=85c0  start=0x7d482c  line=1375341
    0x7d489f  pop  ecx  bytes=59  start=0x7d482c  line=1375342
    0x7d48a0  mov  dword ptr [esi + 0x50], eax  bytes=894650  start=0x7d482c  line=1375343
    0x7d48a3  je  0x7d4962  bytes=0f84b9000000  start=0x7d482c  line=1375344
    0x7d48a9  push  dword ptr [0x87cba0]  bytes=ff35a0cb8700  start=0x7d482c  line=1375345
    0x7d48af  push  edi  bytes=57  start=0x7d482c  line=1375346
    0x7d48b0  push  eax  bytes=50  start=0x7d482c  line=1375347
    0x7d48b1  call  0x7d0a20  bytes=e86ac1ffff  start=0x7d482c  line=1375348
    0x7d48b6  add  esp, 0xc  bytes=83c40c  start=0x7d482c  line=1375349
    0x7d48b9  push  dword ptr [esi + 0x50]  bytes=ff7650  start=0x7d482c  line=1375350
    0x7d48bc  push  ebx  bytes=53  start=0x7d482c  line=1375351
    0x7d48bd  call  0x7d4b92  bytes=e8d0020000  start=0x7d482c  line=1375352
    0x7d48c2  pop  ecx  bytes=59  start=0x7d482c  line=1375353
    0x7d48c3  test  eax, eax  bytes=85c0  start=0x7d482c  line=1375354
    0x7d48c5  pop  ecx  bytes=59  start=0x7d482c  line=1375355
    0x7d48c6  je  0x7d4962  bytes=0f8496000000  start=0x7d482c  line=1375356
    0x7d48cc  mov  edi, dword ptr [eax + 8]  bytes=8b7808  start=0x7d482c  line=1375357
    0x7d48cf  cmp  dword ptr [eax + 4], ebx  bytes=395804  start=0x7d482c  line=1375358
    0x7d48d2  jne  0x7d49aa  bytes=0f85d2000000  start=0x7d482c  line=1375359
    0x7d48d8  mov  ecx, dword ptr [ebp + 0xc]  bytes=8b4d0c  start=0x7d482c  line=1375360
    0x7d48db  mov  dword ptr [eax + 8], ecx  bytes=894808  start=0x7d482c  line=1375361
    0x7d48de  mov  ecx, dword ptr [0x87cba4]  bytes=8b0da4cb8700  start=0x7d482c  line=1375362
    0x7d48e4  mov  edx, dword ptr [esi + 0x50]  bytes=8b5650  start=0x7d482c  line=1375363
    0x7d48e7  add  eax, 0xc  bytes=83c00c  start=0x7d482c  line=1375364
    0x7d48ea  lea  ecx, [ecx + ecx*2]  bytes=8d0c49  start=0x7d482c  line=1375365
    0x7d48ed  lea  ecx, [edx + ecx*4]  bytes=8d0c8a  start=0x7d482c  line=1375366
    0x7d48f0  cmp  eax, ecx  bytes=3bc1  start=0x7d482c  line=1375367
  WINDOW W2_zero_loop 0x7d4b10..0x7d4b50 rows=21
    0x7d4b15  mov  eax, dword ptr [0x87cb9c]  bytes=a19ccb8700  start=0x7d4a0e  line=1375560
    0x7d4b1a  add  eax, ecx  bytes=03c1  start=0x7d4a0e  line=1375561
    0x7d4b1c  cmp  ecx, eax  bytes=3bc8  start=0x7d4a0e  line=1375562
    0x7d4b1e  jge  0x7d4b48  bytes=7d28  start=0x7d4a0e  line=1375563
    0x7d4b20  lea  eax, [ecx + ecx*2]  bytes=8d0449  start=0x7d4a0e  line=1375564
    0x7d4b23  shl  eax, 2  bytes=c1e002  start=0x7d4a0e  line=1375565
    0x7d4b26  mov  edx, dword ptr [esi + 0x50]  bytes=8b5650  start=0x7d4a0e  line=1375566
    0x7d4b29  add  eax, 0xc  bytes=83c00c  start=0x7d4a0e  line=1375567
    0x7d4b2c  and  dword ptr [edx + eax - 4], 0  bytes=836402fc00  start=0x7d4a0e  line=1375568
    0x7d4b31  mov  edx, dword ptr [0x87cb98]  bytes=8b1598cb8700  start=0x7d4a0e  line=1375569
    0x7d4b37  mov  edi, dword ptr [0x87cb9c]  bytes=8b3d9ccb8700  start=0x7d4a0e  line=1375570
    0x7d4b3d  inc  ecx  bytes=41  start=0x7d4a0e  line=1375571
    0x7d4b3e  add  edi, edx  bytes=03fa  start=0x7d4a0e  line=1375572
    0x7d4b40  cmp  ecx, edi  bytes=3bcf  start=0x7d4a0e  line=1375573
    0x7d4b42  jl  0x7d4b26  bytes=7ce2  start=0x7d4a0e  line=1375574
    0x7d4b44  jmp  0x7d4b48  bytes=eb02  start=0x7d4a0e  line=1375575
    0x7d4b46  mov  dword ptr [edi], ecx  bytes=890f  start=0x7d4a0e  line=1375576
    0x7d4b48  cmp  dword ptr [ebp - 4], 0  bytes=837dfc00  start=0x7d4a0e  line=1375577
    0x7d4b4c  je  0x7d4b56  bytes=7408  start=0x7d4a0e  line=1375578
    0x7d4b4e  push  1  bytes=6a01  start=0x7d4a0e  line=1375579
    0x7d4b50  call  0x7cda56  bytes=e8018fffff  start=0x7d4a0e  line=1375580
  WINDOW W3_dispatch_head 0x7d4a10..0x7d4a70 rows=36
    0x7d4a10  push  ebp  bytes=55  start=0x7d4a0e  line=1375471
    0x7d4a11  mov  ebp, esp  bytes=8bec  start=0x7d4a0e  line=1375472
    0x7d4a13  sub  esp, 0xc  bytes=83ec0c  start=0x7d4a0e  line=1375473
    0x7d4a16  mov  eax, dword ptr [ebp + 8]  bytes=8b4508  start=0x7d4a0e  line=1375474
    0x7d4a19  and  dword ptr [ebp - 4], 0  bytes=8365fc00  start=0x7d4a0e  line=1375475
    0x7d4a1d  dec  eax  bytes=48  start=0x7d4a0e  line=1375476
    0x7d4a1e  push  ebx  bytes=53  start=0x7d4a0e  line=1375477
    0x7d4a1f  push  esi  bytes=56  start=0x7d4a0e  line=1375478
    0x7d4a20  dec  eax  bytes=48  start=0x7d4a0e  line=1375479
    0x7d4a21  push  edi  bytes=57  start=0x7d4a0e  line=1375480
    0x7d4a22  je  0x7d4a8b  bytes=7467  start=0x7d4a0e  line=1375481
    0x7d4a24  dec  eax  bytes=48  start=0x7d4a0e  line=1375482
    0x7d4a25  dec  eax  bytes=48  start=0x7d4a0e  line=1375483
    0x7d4a26  je  0x7d4a6e  bytes=7446  start=0x7d4a0e  line=1375484
    0x7d4a28  sub  eax, 4  bytes=83e804  start=0x7d4a0e  line=1375485
    0x7d4a2b  je  0x7d4a6e  bytes=7441  start=0x7d4a0e  line=1375486
    0x7d4a2d  sub  eax, 3  bytes=83e803  start=0x7d4a0e  line=1375487
    0x7d4a30  je  0x7d4a6e  bytes=743c  start=0x7d4a0e  line=1375488
    0x7d4a32  sub  eax, 4  bytes=83e804  start=0x7d4a0e  line=1375489
    0x7d4a35  je  0x7d4a61  bytes=742a  start=0x7d4a0e  line=1375490
    0x7d4a37  sub  eax, 6  bytes=83e806  start=0x7d4a0e  line=1375491
    0x7d4a3a  je  0x7d4a54  bytes=7418  start=0x7d4a0e  line=1375492
    0x7d4a3c  dec  eax  bytes=48  start=0x7d4a0e  line=1375493
    0x7d4a3d  je  0x7d4a47  bytes=7408  start=0x7d4a0e  line=1375494
    0x7d4a3f  or  eax, 0xffffffff  bytes=83c8ff  start=0x7d4a0e  line=1375495
    0x7d4a42  jmp  0x7d4b8d  bytes=e946010000  start=0x7d4a0e  line=1375496
    0x7d4a47  mov  ebx, dword ptr [0xb782e4]  bytes=8b1de482b700  start=0x7d4a0e  line=1375497
    0x7d4a4d  mov  edi, 0xb782e4  bytes=bfe482b700  start=0x7d4a0e  line=1375498
    0x7d4a52  jmp  0x7d4a96  bytes=eb42  start=0x7d4a0e  line=1375499
    0x7d4a54  mov  ebx, dword ptr [0xb782e0]  bytes=8b1de082b700  start=0x7d4a0e  line=1375500
    0x7d4a5a  mov  edi, 0xb782e0  bytes=bfe082b700  start=0x7d4a0e  line=1375501
    0x7d4a5f  jmp  0x7d4a96  bytes=eb35  start=0x7d4a0e  line=1375502
    0x7d4a61  mov  ebx, dword ptr [0xb782e8]  bytes=8b1de882b700  start=0x7d4a0e  line=1375503
    0x7d4a67  mov  edi, 0xb782e8  bytes=bfe882b700  start=0x7d4a0e  line=1375504
    0x7d4a6c  jmp  0x7d4a96  bytes=eb28  start=0x7d4a0e  line=1375505
    0x7d4a6e  call  0x7d140b  bytes=e898c9ffff  start=0x7d4a0e  line=1375506

4. PE ANCHORS (BOUNDED 16-BYTE READS)
  0x7d48de section=.text file_offset=0x3d48de bss=False bytes16=8b0da4cb87008b565083c00c8d0c498d tsv=8b0da4cb8700 published_prefix_match=True
  0x7d48e1 section=.text file_offset=0x3d48e1 bss=False bytes16=cb87008b565083c00c8d0c498d0c8a3b tsv=no_decoded_row published_prefix_match=True
  0x7d48e4 section=.text file_offset=0x3d48e4 bss=False bytes16=8b565083c00c8d0c498d0c8a3bc10f83 tsv=8b5650 published_prefix_match=None
  0x7d48e7 section=.text file_offset=0x3d48e7 bss=False bytes16=83c00c8d0c498d0c8a3bc10f83b20000 tsv=83c00c published_prefix_match=True
  0x7d4b20 section=.text file_offset=0x3d4b20 bss=False bytes16=8d0449c1e0028b565083c00c836402fc tsv=8d0449 published_prefix_match=True
  0x7d4b42 section=.text file_offset=0x3d4b42 bss=False bytes16=7ce2eb02890f837dfc0074086a01e801 tsv=7ce2 published_prefix_match=True
  0x7d4888 section=.text file_offset=0x3d4888 bss=False bytes16=bf20cb8700397e507527ff35a0cb8700 tsv=bf20cb8700 published_prefix_match=True
  0x7d48b0 section=.text file_offset=0x3d48b0 bss=False bytes16=50e86ac1ffff83c40cff765053e8d002 tsv=50 published_prefix_match=True
  0x87cba4 section=.data file_offset=0x47cba4 bss=False bytes16=0a00000002000000ec9b7f0008000000 tsv=no_decoded_row published_prefix_match=True
  0x87cb20 section=.data file_offset=0x47cb20 bss=False bytes16=050000c00b000000000000001d0000c0 tsv=no_decoded_row published_prefix_match=True
  0x7d4a10 section=.text file_offset=0x3d4a10 bss=False bytes16=558bec83ec0c8b45088365fc00485356 tsv=55 published_prefix_match=True
  0x7d4a0e section=.text file_offset=0x3d4a0e bss=False bytes16=0400558bec83ec0c8b45088365fc0048 tsv=no_decoded_row published_prefix_match=True
  0x7d4a16 section=.text file_offset=0x3d4a16 bss=False bytes16=8b45088365fc00485356485774674848 tsv=8b4508 published_prefix_match=True
  0xb782dc section=.data file_offset=0x7782dc bss=True bytes16=NOT_ON_DISK tsv=no_decoded_row published_prefix_match=None
  0xb782e0 section=.data file_offset=0x7782e0 bss=True bytes16=NOT_ON_DISK tsv=no_decoded_row published_prefix_match=None
  0xb782e4 section=.data file_offset=0x7782e4 bss=True bytes16=NOT_ON_DISK tsv=no_decoded_row published_prefix_match=None
  0xb782e8 section=.data file_offset=0x7782e8 bss=True bytes16=NOT_ON_DISK tsv=no_decoded_row published_prefix_match=None

5. CONTROLS
  POS-A1 PASS :: body 0x7d482c row 0x7d48e7 eax, 0xc bytes=83c00c advances a table pointer by 0xc; store-to-0x87cba4 rows in 0x7d48de..0x7d48e7: 0
      0x7d48e7  add  eax, 0xc  bytes=83c00c  start=0x7d482c  line=1375364
  POS-A2 PASS :: body 0x7d4a10 zero-store row 0x7d4b2c dword ptr [edx + eax - 4], 0 bytes=836402fc00; bound rows 0x7d4b0f,0x7d4b15; count token from 0x87cba4 in loop/bound: no
      0x7d4b2c  and  dword ptr [edx + eax - 4], 0  bytes=836402fc00  start=0x7d4a0e  line=1375568
      0x7d4b0f  mov  ecx, dword ptr [0x87cb98]  bytes=8b0d98cb8700  start=0x7d4a0e  line=1375559
      0x7d4b15  mov  eax, dword ptr [0x87cb9c]  bytes=a19ccb8700  start=0x7d4a0e  line=1375560
  NEG-A1 PASS :: fake 0x7d48df decoded rows=0, rows with exact operand 0x87cba4=0
  NEG-A2 PASS :: 0x7d482c strict body rows in 0x7d4b20..0x7d4b42 = 0
  POS-B1 PASS :: exact-token hits: 0xb782dc=6, 0xb782e0=6, 0xb782e4=4, 0xb782e8=4
  POS-B2 FAIL :: cmp with [ebp + 8] before first global row 0x7d4a47: 0; selector decoded at 0x7d4a16 eax, dword ptr [ebp + 8] bytes=8b4508 then dec/sub+je; ebp8 operand rows in body: 9
  NEG-B1 FAIL :: call/jmp rows with operand exactly 0x7d4a10 or 0x7d4a0e = 1; 0x7dc703 0x7d4a10 bytes=e80883ffff line=1387131
      0x7dc703  call  0x7d4a10  bytes=e80883ffff  start=0x7dc6fa  line=1387131
  NEG-B2 PASS :: fake 0x7d4a11 rows with operand exactly 0x7d4a11=0; decoded row at address 0x7d4a11 exists (ebp, esp) but is not an operand reference

6. CORE VERDICTS
  Q1 H2 :: link1_store=False link1_stride=True link1=False link2_zero_store=True link2_count_from_0x87cba4=False link2=False
  Q2 H1 :: caller_found=True entry_rows=1 globals=0xb782dc=6,0xb782e0=6,0xb782e4=4,0xb782e8=4
      entry 0x7dc703  call  0x7d4a10  bytes=e80883ffff  start=0x7dc6fa  line=1387131

7. REFUTATIONS OF EXECUTOR CLAIMS
  NONE: every compared numeric claim, control, verdict and PE anchor matched.

8. INTERPRETATION NOTES
  POS-A1 is a disjunction. It passes on the 0xc pointer-advance row
  0x7d48e7; the store-to-0x87cba4 disjunct is absent (0 rows).
  POS-A2 checks only count-dependent zero writes and their bound;
  the bound comes from 0x87cb98/0x87cb9c, not from 0x87cba4.
  POS-B2 fails under the literal cmp predicate; the selector is decoded
  by mov eax,[ebp+8] plus dec/sub and je, with no cmp mnemonic.
  NEG-B1 fails because one direct call to 0x7d4a10 exists at 0x7dc703;
  this is why the R315 no-caller fact is superseded for Q2.
