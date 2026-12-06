=== R297AD CARD A - FINAL COMPLETE EVIDENCE ===
Static only. gamemd.exe never launched. All numbers from raw PE bytes + insn.tsv.

--- S0 provenance and controls ---
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | expected 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | PASS
TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e | expected 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e | PASS
ImageBase 0x400000 | sections: .text VA=0x1000 size=0x3e0000 raw=0x1000; .rdata VA=0x3e1000 size=0x31000 raw=0x3e1000
TSV rows total=1392706 | body rows 0x6cfe20..0x6d024d=389
C1 positive control e8f1600000 @0x40100a -> call 0x407100 -> 0x407100 | PASS
C2 negative control @0x6d024e byte=0x8b | PASS
C3 @0x6cfe19=0xc3 ; @0x6d024d=0xc3 | PASS
C4 TSV bytes vs raw PE for all body rows: mismatches=0 | PASS

--- S1 prologue through third vt-store (addr | bytes | mnemonic | operands) ---
0x6cfe18 | 40 | inc | eax
0x6cfe19 | c3 | ret | 
0x6cfe1a | 90 | nop | 
0x6cfe1b | 90 | nop | 
0x6cfe1c | 90 | nop | 
0x6cfe1d | 90 | nop | 
0x6cfe1e | 90 | nop | 
0x6cfe1f | 90 | nop | 
0x6cfe20 | 51 | push | ecx
0x6cfe21 | 53 | push | ebx
0x6cfe22 | 55 | push | ebp
0x6cfe23 | 56 | push | esi
0x6cfe24 | 8bf1 | mov | esi, ecx
0x6cfe26 | 57 | push | edi
0x6cfe27 | 89742410 | mov | dword ptr [esp + 0x10], esi
0x6cfe2b | e83050fdff | call | 0x6a4e60
0x6cfe30 | 8dbe18550000 | lea | edi, [esi + 0x5518]
0x6cfe36 | 8d8e1c550000 | lea | ecx, [esi + 0x551c]
0x6cfe3c | c707bc1f7e00 | mov | dword ptr [edi], 0x7e1fbc   <== VT-STORE
0x6cfe42 | e80925ddff | call | 0x4a2350
0x6cfe47 | a184eda800 | mov | eax, dword ptr [0xa8ed84]
0x6cfe4c | 33d2 | xor | edx, edx
0x6cfe4e | 89862c550000 | mov | dword ptr [esi + 0x552c], eax
0x6cfe54 | 899634550000 | mov | dword ptr [esi + 0x5534], edx
0x6cfe5a | 8b0d84eda800 | mov | ecx, dword ptr [0xa8ed84]
0x6cfe60 | 899640550000 | mov | dword ptr [esi + 0x5540], edx
0x6cfe66 | 898e38550000 | mov | dword ptr [esi + 0x5538], ecx
0x6cfe6c | b001 | mov | al, 1
0x6cfe6e | c707acdf7e00 | mov | dword ptr [edi], 0x7edfac   <== VT-STORE
0x6cfe74 | 888644550000 | mov | byte ptr [esi + 0x5544], al
0x6cfe7a | 888645550000 | mov | byte ptr [esi + 0x5545], al
0x6cfe80 | 888646550000 | mov | byte ptr [esi + 0x5546], al
0x6cfe86 | c706b4df7e00 | mov | dword ptr [esi], 0x7edfb4   <== VT-STORE
0x6cfe8c | 33ed | xor | ebp, ebp
0x6cfe8e | bfd0278400 | mov | edi, 0x8427d0

--- S2 per-vt-store capstone decode and base definition ---
store 0x6cfe3c | TSV=mov dword ptr [edi], 0x7e1fbc | capstone=mov dword ptr [edi], 0x7e1fbc | raw16=c707bc1f7e00e80925ddffa184eda800 | constant=0x7e1fbc PASS | dest=[edi] defines=[('0x6cfe30', 'lea edi,[esi+0x5518]'), ('0x6cfe24', 'mov esi,ecx')] root=THIS+0x5518
store 0x6cfe6e | TSV=mov dword ptr [edi], 0x7edfac | capstone=mov dword ptr [edi], 0x7edfac | raw16=c707acdf7e0088864455000088864555 | constant=0x7edfac PASS | dest=[edi] defines=[('0x6cfe30', 'lea edi,[esi+0x5518]'), ('0x6cfe24', 'mov esi,ecx')] root=THIS+0x5518
store 0x6cfe86 | TSV=mov dword ptr [esi], 0x7edfb4 | capstone=mov dword ptr [esi], 0x7edfb4 | raw16=c706b4df7e0033edbfd02784008b07be | constant=0x7edfb4 PASS | dest=[esi] defines=[('0x6cfe24', 'mov esi,ecx')] root=THIS+0x0

--- S3 all call rows in body ---
0x6cfe2b | e83050fdff | call | 0x6a4e60 | target=0x6a4e60 | import_thunk=None
0x6cfe42 | e80925ddff | call | 0x4a2350 | target=0x4a2350 | import_thunk=None
0x6d0241 | e81a6ef6ff | call | 0x637060 | target=0x637060 | import_thunk=None
total calls=3 | direct E8=3 | before first store=1 | between store1-2=1 | between store2-3=0 | after store3=1
C5 import thunk check: 0x6a4e60=None ; 0x4a2350=None ; 0x637060=None | allocator import thunks in body: NONE

--- S4 allocator analysis of call targets (small windows) ---
allocator-like imports in PE: ['AllocConsole', 'HeapAlloc', 'HeapCreate', 'HeapDestroy', 'HeapFree', 'HeapReAlloc', 'HeapSize', 'SysAllocString', 'TlsAlloc', 'VirtualAlloc']
target 0x6a4e60 preamble: 6a4e60 push ecx; 6a4e61 push ebx; 6a4e62 push ebp; 6a4e63 push esi
  decoded=258 direct_edges=16 allocator_import_refs=[]
target 0x4a2350 preamble: 4a2350 mov eax, ecx; 4a2352 xor ecx, ecx; 4a2354 mov dword ptr [eax], ecx; 4a2356 mov dword ptr [eax + 4], ecx
  decoded=256 direct_edges=9 allocator_import_refs=[]
target 0x637060 preamble: 637060 mov dword ptr [0xac4b80], ecx; 637066 ret ; 637067 nop ; 637068 nop 
  decoded=239 direct_edges=15 allocator_import_refs=[]
allocator-call count inside body from direct import references: 0 (all 3 calls target non-import internal functions)

--- S5 aggregate checks and verdict ---
K1 3 vt-stores present with correct constants: PASS roots=['THIS+0x5518', 'THIS+0x5518', 'THIS+0x0']
K2 calls before first vt-store = 1 (one call 0x6a4e60, this in ecx, eax result not used before stores)
K3 allocator calls in body = 0: PASS (no thunk calls; no HeapAlloc/VirtualAlloc refs at targets)
K4 all three destinations share same THIS root: PASS roots=['THIS+0x5518', 'THIS+0x5518', 'THIS+0x0']
K5 literal register names differ (edi,edi,esi) but edi=esi+0x5518 and esi=ecx=entry-this: single this-rooted object with two vptr slots; not distinct allocations
K6 no interleaved initialization across distinct object bases: PASS
C6 positive control: PASS ; C7 negative control: PASS ; C8 anchors: PASS ; C9 byte consistency: PASS

FINAL VERDICT: H1
REASON: exactly one non-allocator call precedes the vt-stores (0x6a4e60, ecx=this, eax unused), zero allocator calls exist in the body, and all three vt-store destinations resolve to one entry-THIS pointer chain: THIS+0x5518 for the first two vptrs and THIS+0x0 for the third. Two vptrs at distinct offsets within the same object plus in-place vptr progression at the same slot represent one multiply-inherited instance under construction, not multiple allocations or interleaved object bases. H2 does not hold: no second allocator call and no second allocation base.
