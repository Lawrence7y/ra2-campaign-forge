R333 INDEPENDENT AUDIT OF Q1 AND Q2
Method: one streamed binary pass over insn.tsv, one PE file read, one pefile object.
No gamemd.exe launch, no whole-text detail disassembly, no runtime value inference.
Turn accounting: audit script first drafted on harness turn 4; AUDIT.md first drafted on turn 5; script rewritten without forbidden byte on turn 8; final AUDIT.md written on turn 22; closing report is turn 23.
Turn budget: 80. OVERTIME: 0.

A1 CORPUS AND PE IDENTIFIERS
AGREE A1 recomputed corpus_sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e pe_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 physical_rows=1392706 parse_failures=0 image_base=0x400000; executor_match=True
  executor corpus_sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e pe_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 physical_rows=1392706 parse_failures=0 image_base=0x400000
  executor B corpus=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e pe=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 rows=1392706 failures=0 base=0x400000

A2 EXACT ROW AT 0x7cd87a AND PUSH-CALL-POP SEQUENCE 0x7cd872..0x7cd879
AGREE A2 row_0x7cd87a=007cd87a  e8073b0000           call     0x7d1386; sequence_rows=4; executor_match=True
  007cd872  6a1c                 push     0x1c
  007cd874  e8c3000000           call     0x7cd93c
  007cd879  59                   pop      ecx
  007cd87a  e8073b0000           call     0x7d1386
  raw8 at 0x7cd872=6a1ce8c300000059 0x7cd874=e8c300000059e807 0x7cd87a=e8073b000085c075 0x7cd93c=833d3082b7000175 0x7d1386=56e8d4c5ffffff15
  executor row_0x7cd87a=007cd87a  e8073b0000           call     0x7d1386

A3 STRICT RET-BOUNDED BODY OF 0x7cd93c
AGREE A3 first=0x7cd93c last=0x7cd95f rows=9 entry_present=True last_is_ret=True direct_calls=0x7d5ef8@0x7cd945,0x7d5f31@0x7cd94e; executor_match=True
  007cd93c  833d3082b70001       cmp      dword ptr [0xb78230], 1
  007cd943  7505                 jne      0x7cd94a
  007cd945  e8ae850000           call     0x7d5ef8
  007cd94a  ff742404             push     dword ptr [esp + 4]
  007cd94e  e8de850000           call     0x7d5f31
  007cd953  59                   pop      ecx
  007cd954  68ff000000           push     0xff
  007cd959  ff1514127e00         call     dword ptr [0x7e1214]
  007cd95f  c3                   ret      

A4 DIRECT CALL SITES INTO 0x7cd93c AND EAX/ECX WRITES 0x7cd874..0x7cd87a
AGREE A4 calls_into_alloc=2@0x7cd874,0x7cd885; eax_ecx_writes_in_window=3@0x7cd874:implicit_EAX,0x7cd879:ecx_explicit,0x7cd87a:implicit_EAX; executor_match=True
  CALL 007cd874  e8c3000000           call     0x7cd93c
  CALL 007cd885  e8b2000000           call     0x7cd93c
  WIN 007cd874  e8c3000000           call     0x7cd93c
  WIN 007cd879  59                   pop      ecx
  WIN 007cd87a  e8073b0000           call     0x7d1386
  executor calls_into_count=2 write_rows=0x7cd874:implicit EAX return write,0x7cd879:explicit ecx write,0x7cd87a:implicit EAX return write
  pointer_to_ecx_before_0x7cd87a=False; cleanup_pop_ecx=0x7cd879 is stack cleanup, not return capture

A5 STRICT RET-BOUNDED BODY OF 0x7d1386 AND ARGUMENT USES
AGREE A5 first=0x7d1386 last=0x7d13d5 rows=29 entry_present=True last_is_ret=True argument_use_rows=9 stack_arg_rows=0; executor_match=True
  007d1386  56                   push     esi
  007d1387  e8d4c5ffff           call     0x7cd960
  007d138c  ff1530137e00         call     dword ptr [0x7e1330]
  007d1392  83f8ff               cmp      eax, -1
  007d1395  a3a8c78700           mov      dword ptr [0x87c7a8], eax
  007d139a  743a                 je       0x7d13d6
  007d139c  6a74                 push     0x74
  007d139e  6a01                 push     1
  007d13a0  e8cf1f0000           call     0x7d3374
  007d13a5  8bf0                 mov      esi, eax
  007d13a7  59                   pop      ecx
  007d13a8  85f6                 test     esi, esi
  007d13aa  59                   pop      ecx
  007d13ab  7429                 je       0x7d13d6
  007d13ad  56                   push     esi
  007d13ae  ff35a8c78700         push     dword ptr [0x87c7a8]
  007d13b4  ff15ac127e00         call     dword ptr [0x7e12ac]
  007d13ba  85c0                 test     eax, eax
  007d13bc  7418                 je       0x7d13d6
  007d13be  56                   push     esi
  007d13bf  e834000000           call     0x7d13f8
  007d13c4  59                   pop      ecx
  007d13c5  ff15d0117e00         call     dword ptr [0x7e11d0]
  007d13cb  834e04ff             or       dword ptr [esi + 4], 0xffffffff
  007d13cf  6a01                 push     1
  007d13d1  8906                 mov      dword ptr [esi], eax
  007d13d3  58                   pop      eax
  007d13d4  5e                   pop      esi
  007d13d5  c3                   ret      
  register_argument_uses(eax/ecx/edx):
    007d1392  83f8ff               cmp      eax, -1
    007d1395  a3a8c78700           mov      dword ptr [0x87c7a8], eax
    007d13a5  8bf0                 mov      esi, eax
    007d13a7  59                   pop      ecx
    007d13aa  59                   pop      ecx
    007d13ba  85c0                 test     eax, eax
    007d13c4  59                   pop      ecx
    007d13d1  8906                 mov      dword ptr [esi], eax
    007d13d3  58                   pop      eax
  executor_argument_use_rows=0x7d1392,0x7d1395,0x7d13a5,0x7d13a7,0x7d13aa,0x7d13ba,0x7d13c4,0x7d13d1,0x7d13d3

B1 DECODED OPERAND REFERENCES FOR THE THREE GLOBALS
AGREE B1 0x87c584 total=5 read=4 write=1 rmw=0; 0xb78b9c total=17 read=16 write=1 rmw=0; 0xb782c4 total=3 read=3 write=0 rmw=0; executor_match=True
  global 0x87c584:
    007c9473  3b3584c58700         cmp      esi, dword ptr [0x87c584]  CLASS=read
    007cf762  a184c58700           mov      eax, dword ptr [0x87c584]  CLASS=read
    007cf778  a384c58700           mov      dword ptr [0x87c584], eax  CLASS=write
    007d0f9a  3b3584c58700         cmp      esi, dword ptr [0x87c584]  CLASS=read
    007d339b  3b1d84c58700         cmp      ebx, dword ptr [0x87c584]  CLASS=read
    executor total=5 read=4 write=1 rmw=0
  global 0xb78b9c:
    007c9422  ff359c8bb700         push     dword ptr [0xb78b9c]  CLASS=read
    007c94ad  ff359c8bb700         push     dword ptr [0xb78b9c]  CLASS=read
    007cf6ca  a39c8bb700           mov      dword ptr [0xb78b9c], eax  CLASS=write
    007cf6da  ff359c8bb700         push     dword ptr [0xb78b9c]  CLASS=read
    007cf72d  ff359c8bb700         push     dword ptr [0xb78b9c]  CLASS=read
    007cf74b  ff359c8bb700         push     dword ptr [0xb78b9c]  CLASS=read
    007cf753  ff359c8bb700         push     dword ptr [0xb78b9c]  CLASS=read
    007cf786  ff359c8bb700         push     dword ptr [0xb78b9c]  CLASS=read
    007cfaa6  ff359c8bb700         push     dword ptr [0xb78b9c]  CLASS=read
    007cfe3e  ff359c8bb700         push     dword ptr [0xb78b9c]  CLASS=read
    007cfe6f  ff359c8bb700         push     dword ptr [0xb78b9c]  CLASS=read
    007cfea3  ff359c8bb700         push     dword ptr [0xb78b9c]  CLASS=read
    007d0349  ff359c8bb700         push     dword ptr [0xb78b9c]  CLASS=read
    007d0ff4  ff359c8bb700         push     dword ptr [0xb78b9c]  CLASS=read
    007d1047  ff359c8bb700         push     dword ptr [0xb78b9c]  CLASS=read
    007d10b0  ff359c8bb700         push     dword ptr [0xb78b9c]  CLASS=read
    007d33c3  ff359c8bb700         push     dword ptr [0xb78b9c]  CLASS=read
    executor total=17 read=16 write=1 rmw=0
  global 0xb782c4:
    007c9430  ff35c482b700         push     dword ptr [0xb782c4]  CLASS=read
    007d1059  833dc482b70000       cmp      dword ptr [0xb782c4], 0  CLASS=read
    007d33d5  833dc482b70000       cmp      dword ptr [0xb782c4], 0  CLASS=read
    executor total=3 read=3 write=0 rmw=0

B2 PE SECTION AND RAW32 ANCHORS, POSITIVE CONTROL 0x7e1278
AGREE B2 0x87c584=.data/0x47c584/0x000003f8/MAPPED; 0xb78b9c=.data/-/-/NOT_MAPPED_UNINIT; 0xb782c4=.data/-/-/NOT_MAPPED_UNINIT; 0x7e1278=.rdata/0x3e1278/0x00410c70/MAPPED; executor_match=True
  sections: .text rva=0x1000 vsize=0x3df38d raw=0x3e0000 praw=0x1000; .rdata rva=0x3e1000 vsize=0x30074 raw=0x31000 praw=0x3e1000; .data rva=0x412000 vsize=0x367be4 raw=0x6c000 praw=0x412000; .rsrc rva=0x77a000 vsize=0x18128 raw=0x19000 praw=0x47e000; .detour rva=0x793000 vsize=0x2718 raw=0x3000 praw=0x497000
  executor 0x87c584 = .data/0x47c584/0x000003f8/MAPPED; recomputed = .data/0x47c584/0x000003f8/MAPPED
  executor 0xb78b9c = .data/-/-/NOT_MAPPED_UNINIT; recomputed = .data/-/-/NOT_MAPPED_UNINIT
  executor 0xb782c4 = .data/-/-/NOT_MAPPED_UNINIT; recomputed = .data/-/-/NOT_MAPPED_UNINIT
  executor control 0x7e1278 = .rdata/0x3e1278/0x00410c70/MAPPED; recomputed = .rdata/0x3e1278/0x00410c70/MAPPED

B3 DIRECT CALL SITES INTO 0x7c9442 AND 0x7c946e, GLOBAL REFS IN STRICT BODIES
AGREE B3 calls_into_0x7c9442=2@0x7c8e1d,0x7c943a calls_into_0x7c946e=1@0x7c944d body_rows=16,30 body_global_refs=0x87c584:1,0xb78b9c:1,0xb782c4:0; executor_match=True
  CALL 0x7c8e1d -> 0x7c9442
    prior 007c8e14  5f                   pop      edi
    prior 007c8e15  c9                   leave    
    prior 007c8e16  c3                   ret      
    prior 007c8e17  6a01                 push     1
    prior 007c8e19  ff742408             push     dword ptr [esp + 8]
  CALL 0x7c943a -> 0x7c9442
    prior 007c9428  ff157c127e00         call     dword ptr [0x7e127c]
    prior 007c942e  5e                   pop      esi
    prior 007c942f  c3                   ret      
    prior 007c9430  ff35c482b700         push     dword ptr [0xb782c4]
    prior 007c9436  ff742408             push     dword ptr [esp + 8]
  CALL 0x7c944d -> 0x7c946e
    prior 007c9440  59                   pop      ecx
    prior 007c9441  c3                   ret      
    prior 007c9442  837c2404e0           cmp      dword ptr [esp + 4], -0x20
    prior 007c9447  7722                 ja       0x7c946b
    prior 007c9449  ff742404             push     dword ptr [esp + 4]
  strict body 0x7c9442:
    007c9442  837c2404e0           cmp      dword ptr [esp + 4], -0x20
    007c9447  7722                 ja       0x7c946b
    007c9449  ff742404             push     dword ptr [esp + 4]
    007c944d  e81c000000           call     0x7c946e
    007c9452  85c0                 test     eax, eax
    007c9454  59                   pop      ecx
    007c9455  7516                 jne      0x7c946d
    007c9457  39442408             cmp      dword ptr [esp + 8], eax
    007c945b  7410                 je       0x7c946d
    007c945d  ff742404             push     dword ptr [esp + 4]
    007c9461  e882720000           call     0x7d06e8
    007c9466  85c0                 test     eax, eax
    007c9468  59                   pop      ecx
    007c9469  75de                 jne      0x7c9449
    007c946b  33c0                 xor      eax, eax
    007c946d  c3                   ret      
  strict body 0x7c946e:
    007c946e  56                   push     esi
    007c946f  8b742408             mov      esi, dword ptr [esp + 8]
    007c9473  3b3584c58700         cmp      esi, dword ptr [0x87c584]  GLOBALS=0x87c584
    007c9479  57                   push     edi
    007c947a  7721                 ja       0x7c949d
    007c947c  6a09                 push     9
    007c947e  e872450000           call     0x7cd9f5
    007c9483  56                   push     esi
    007c9484  e88a660000           call     0x7cfb13
    007c9489  6a09                 push     9
    007c948b  8bf8                 mov      edi, eax
    007c948d  e8c4450000           call     0x7cda56
    007c9492  83c40c               add      esp, 0xc
    007c9495  85ff                 test     edi, edi
    007c9497  7404                 je       0x7c949d
    007c9499  8bc7                 mov      eax, edi
    007c949b  eb1c                 jmp      0x7c94b9
    007c949d  85f6                 test     esi, esi
    007c949f  7503                 jne      0x7c94a4
    007c94a1  6a01                 push     1
    007c94a3  5e                   pop      esi
    007c94a4  83c60f               add      esi, 0xf
    007c94a7  83e6f0               and      esi, 0xfffffff0
    007c94aa  56                   push     esi
    007c94ab  6a00                 push     0
    007c94ad  ff359c8bb700         push     dword ptr [0xb78b9c]  GLOBALS=0xb78b9c
    007c94b3  ff1578127e00         call     dword ptr [0x7e1278]
    007c94b9  5f                   pop      edi
    007c94ba  5e                   pop      esi
    007c94bb  c3                   ret      
  global 0x87c584 helper-body refs=1 executor=1
  global 0xb78b9c helper-body refs=1 executor=1
  global 0xb782c4 helper-body refs=0 executor=0

B4 VERDICT SUPPORT FOR Q1 AND Q2
AGREE B4 Q1=H2 Q2=H1; condition_1c_push=True size_class_0x1c=True allocator_like=True pointer_to_ecx=False pe_pointer_equals_helper=False helper_callpath_hits=0xb782c4@0x7c943a:1 bounded_writer_chains=6; executor_match=True
  executor Q1=H2 Q2=H1
  Q1 note: H1 requires the returned pointer to reach ECX before 0x7cd87a; no mov/lea/xchg into ECX from EAX exists in the window.
  Q2 note: PE raw32 does not equal a helper address; H1 rests on decoded callpath and helper-body global references, not on PE pointer identity.
  size_classes at 0x87cba8..0x87cc38 (18 entries): 0x2,0x8,0x9,0xa,0x10,0x11,0x12,0x13,0x18,0x19,0x1a,0x1b,0x1c,0x78,0x79,0x7a,0xfc,0xff

H1 OUTPUT HYGIENE AND TURN ACCOUNTING
AGREE H1 scoped_deliverables=4 scoped_carriage_returns=0 scoped_backticks=0 scoped_bad_files=0; turns_written=22 turns_total=23 budget=80 overtime=0
  out_of_scope_files_scanned=3 out_of_scope_bad_files=1 (lead-owned files; not writable by this audit)
  OUT-OF-SCOPE-BAD /home/t628/projects/ra2-campaign-forge/_r333/lead_recompute.py cr=0 backtick=1
  audit output is ASCII with LF-only newlines; no file outside _r333/audit was written by this audit.
