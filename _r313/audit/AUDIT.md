# R313 AUDIT: memcpy callee and private-table origin claims

Static only. One Python script, one invocation, one bounded streaming pass over the decoded TSV. Executor counts were not trusted.

## CORPUS INTEGRITY
Physical decoded row count including first data row: 1392706
insn.tsv sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e expected=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e MATCH
gamemd.exe sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 MATCH
symbols.json sha256=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 expected=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 MATCH
ImageBase=0x400000

## PREDICATES RECOMPUTED FROM THE TSV (one streaming pass)
Strict function body: rows from the named start through the first ret inclusive.
Direct call xref: mnemonic call with operand exactly the target hex address.
Enclosing function start: nearest earlier ret row plus one, else 0x401000.
Copy loop: rep movsd row with shr/sub/and setup rows in the same strict body.

Strict body 0x7d0a20: first_ret=0x7d0b7e rows=121
Prologue [ebp+8]=1 [ebp+0xc]=1 [ebp+0x10]=1
shr ecx, 2 at 0x7d0a48=1
rep movsd rows in strict body=4
  0x7d0a53 f3a5 rep movsd dword ptr es:[edi], dword ptr [esi]
  0x7d0ab0 f3a5 rep movsd dword ptr es:[edi], dword ptr [esi]
  0x7d0ad6 f3a5 rep movsd dword ptr es:[edi], dword ptr [esi]
  0x7d0af0 f3a5 rep movsd dword ptr es:[edi], dword ptr [esi]
Byte-tail mov rows in 0x7d0a5c..0x7d0b00=12 last_observed=0x7d0aa2
Direct call xrefs to 0x7d0a20=11
  call_site=0x7c9549 enclosing_start=0x7c94eb
  call_site=0x7c9660 enclosing_start=0x7c9602
  call_site=0x7cc8da enclosing_start=0x7cc7e7
  call_site=0x7cdddb enclosing_start=0x7cdd5a
  call_site=0x7cde0c enclosing_start=0x7cdd5a
  call_site=0x7ce014 enclosing_start=0x7cdf2e
  call_site=0x7ce02c enclosing_start=0x7cdf2e
  call_site=0x7d0fcf enclosing_start=0x7d0f45
  call_site=0x7d1013 enclosing_start=0x7d0f45
  call_site=0x7d48b1 enclosing_start=0x7d482c
  call_site=0x7d5edc enclosing_start=0x7d5dc6
Other direct call xref outside 0x7d482c=YES

Push window 0x7d48a0..0x7d48b9 rows=8
  0x7d48a0 894650 mov dword ptr [esi + 0x50], eax
  0x7d48a3 0f84b9000000 je 0x7d4962
  0x7d48a9 ff35a0cb8700 push dword ptr [0x87cba0]
  0x7d48af 57 push edi
  0x7d48b0 50 push eax
  0x7d48b1 e86ac1ffff call 0x7d0a20
  0x7d48b6 83c40c add esp, 0xc
  0x7d48b9 ff7650 push dword ptr [esi + 0x50]
Dataflow rows at 0x7d4881/0x7d4886/0x7d48a0:
  0x7d4881 e885cbffff call 0x7d140b
  0x7d4886 8bf0 mov esi, eax
  0x7d48a0 894650 mov dword ptr [esi + 0x50], eax
Allocator call at 0x7d4898=1 allocator call xrefs=54
Allocator argument push at 0x7d4892=0x7d4892 ff35a0cb8700 push dword ptr [0x87cba0]

Strict body 0x7d140b: first_ret=0x7d1471 rows=38
Calls in strict body=8
  0x7d140d ff1500127e00 call dword ptr [0x7e1200]
  0x7d141b ff15b8127e00 call dword ptr [0x7e12b8]
  0x7d142b e8441f0000 call 0x7d3374
  0x7d143f ff15ac127e00 call dword ptr [0x7e12ac]
  0x7d144a e8a9ffffff call 0x7d13f8
  0x7d1450 ff15d0117e00 call dword ptr [0x7e11d0]
  0x7d1460 e8b2c4ffff call 0x7cd917
  0x7d1467 ff15b4127e00 call dword ptr [0x7e12b4]
Allocation calls in strict body=0
Memory-destination mov stores in strict body=1
  0x7d145a 8906 mov dword ptr [esi], eax
Field +0x50 writes in strict body=0
eax return row at 0x7d146d=1
0x87c7a8 rows in strict body=2 push rows=2
  0x7d1413 ff35a8c78700 push dword ptr [0x87c7a8]
  0x7d1439 ff35a8c78700 push dword ptr [0x87c7a8]
0x87c7a8 exact-token rows corpus-wide=8
  0x7d1395 a3a8c78700 mov dword ptr [0x87c7a8], eax
  0x7d13ae ff35a8c78700 push dword ptr [0x87c7a8]
  0x7d13df a1a8c78700 mov eax, dword ptr [0x87c7a8]
  0x7d13f0 830da8c78700ff or dword ptr [0x87c7a8], 0xffffffff
  0x7d1413 ff35a8c78700 push dword ptr [0x87c7a8]
  0x7d1439 ff35a8c78700 push dword ptr [0x87c7a8]
  0x7d1472 a1a8c78700 mov eax, dword ptr [0x87c7a8]
  0x7d1504 ff35a8c78700 push dword ptr [0x87c7a8]
0x87c7a8 writer rows corpus-wide=1
  0x7d1395 a3a8c78700 mov dword ptr [0x87c7a8], eax
0x7d140b direct call xrefs=18
  call_site=0x7c9cce enclosing_start=0x7c9cc2
  call_site=0x7cb49d enclosing_start=0x7cb49d
  call_site=0x7cb4aa enclosing_start=0x7cb4aa
  call_site=0x7cb915 enclosing_start=0x7cb911
  call_site=0x7cd4a5 enclosing_start=0x7cd460
  call_site=0x7d168e enclosing_start=0x7d168e
  call_site=0x7d1697 enclosing_start=0x7d1697
  call_site=0x7d4881 enclosing_start=0x7d482c
  call_site=0x7d4a6e enclosing_start=0x7d4a0e
  call_site=0x7d4bcf enclosing_start=0x7d4bcf
  call_site=0x7d4bd8 enclosing_start=0x7d4bd8
  call_site=0x7d52c3 enclosing_start=0x7d52b8
  call_site=0x7d5802 enclosing_start=0x7d57fe
  call_site=0x7d58f6 enclosing_start=0x7d58f0
  call_site=0x7dc1ec enclosing_start=0x7dc1c2
  call_site=0x7dc1fd enclosing_start=0x7dc1c2
  call_site=0x7dc223 enclosing_start=0x7dc20e
  call_site=0x7dc22e enclosing_start=0x7dc20e
Allocator strict body 0x7c9430: first_ret=0x7c9441 rows=6 calls=1 ret_rows=1

## PE BYTE ANCHORS (8 bytes at each named address, 1 at interior control)
0x7d0a20 section=.text n=8 tsv=558bec57568b750c pe=558bec57568b750c PASS
0x7d0a53 section=.text n=8 tsv=f3a5ff2495680b7d pe=f3a5ff2495680b7d PASS
0x7d48a0 section=.text n=8 tsv=8946500f84b90000 pe=8946500f84b90000 PASS
0x7d48af section=.text n=8 tsv=5750e86ac1ffff83 pe=5750e86ac1ffff83 PASS
0x7d48b0 section=.text n=8 tsv=50e86ac1ffff83c4 pe=50e86ac1ffff83c4 PASS
0x7d48b1 section=.text n=8 tsv=e86ac1ffff83c40c pe=e86ac1ffff83c40c PASS
0x7d140b section=.text n=8 tsv=5657ff1500127e00 pe=5657ff1500127e00 PASS
0x7d1413 section=.text n=8 tsv=ff35a8c787008bf8 pe=ff35a8c787008bf8 PASS
0x7d143f section=.text n=8 tsv=ff15ac127e0085c0 pe=ff15ac127e0085c0 PASS
0x7d1467 section=.text n=8 tsv=ff15b4127e008bc6 pe=ff15b4127e008bc6 PASS
0x7d1472 section=.text n=8 tsv=a1a8c7870083f8ff pe=a1a8c7870083f8ff PASS
0x7d4881 section=.text n=8 tsv=e885cbffff8bf0bf pe=e885cbffff8bf0bf PASS
0x7d4886 section=.text n=8 tsv=8bf0bf20cb870039 pe=8bf0bf20cb870039 PASS
0x7d0a52 section=.text n=1 tsv=29 pe=29 PASS
anchor_failures=0

## POSITIVE AND NEGATIVE CONTROLS
POS-A1 rep movsd at 0x7d0a53 with PE bytes f3a5: PASS
POS-A2 call row 0x7d48b1 -> 0x7d0a20: PASS
POS-B1 push of 0x87c7a8 at 0x7d1413: FAIL
POS-B2 call row 0x7d4881 -> 0x7d140b: PASS
POS-B3 store row 0x7d48a0 mov [esi+0x50], eax: PASS
NEG-A fake target 0x7d0a21 direct call xrefs=0 expected 0: PASS
NEG-A2 interior byte 0x7d0a52 is not f3a5: PASS
NEG-B fake token 0x87c7a9 exact operand hits=0 expected 0: PASS
NEG-B2 fake target 0x7d140c direct call xrefs=0 expected 0: PASS

## CLAIM VERDICTS
A1: PASS
Measured: rows=121 first_ret=0x7d0b7e ebp_reads=1/1/1 shr48=1 rep_movsd=4 byte_tail_mov=12 tail_last=0x7d0aa2. The strict body reads all three stack arguments, converts byte count with shr ecx,2 at 0x7d0a48, bulk-copies with rep movsd at 0x7d0a53, and has byte-sized tail mov rows; the 0x7d0b00 "through" wording is not a copy instruction but the tail region ends before it.
A2: REFUTED
Measured: total xrefs=11 outside_0x7d482c=10 push_rows=0x7d48a9:[0x87cba0] 0x7d48af:edi 0x7d48b0:eax call=0x7d48b1. The three pushes map to size=global, source=edi, destination=eax under the callee parameter roles, and other direct call xrefs exist.
B1: PASS
Measured: rows=38 first_ret=0x7d1471 alloc_calls=0 field50_writes=0 memory_stores=1 eax_return_rows=1 global_read_push=2 global_strict_rows=2 GetCurrentThreadId_at_0x7d1450=YES. The body calls TLS/GetLastError helpers, returns cached esi through eax, reads and pushes 0x87c7a8, and performs no allocation or vtable store.
B2: REFUTED
Measured: alloc_call_at_0x7d4898=1 alloc_arg_push_0x7d4892=NO alloc_ret_to_field50=1 getter_call_0x7d4881=1 ret_to_esi_0x7d4886=1 alloc_xrefs=54 getter_xrefs=18. The getter return becomes esi, the allocator return becomes [esi+0x50], and the allocator argument is [0x87cba0].

## OVERALL
A1/A2/B1/B2 all PASS=NO
H1 supported for both cards: the old shared table is copied into a newly allocated private table, and 0x7d140b is a getter returning an existing cached object.

## LIMITATIONS
Static evidence only: no runtime values, allocation freshness, dynamic types, or behavior after the first ret of each strict body is established.
