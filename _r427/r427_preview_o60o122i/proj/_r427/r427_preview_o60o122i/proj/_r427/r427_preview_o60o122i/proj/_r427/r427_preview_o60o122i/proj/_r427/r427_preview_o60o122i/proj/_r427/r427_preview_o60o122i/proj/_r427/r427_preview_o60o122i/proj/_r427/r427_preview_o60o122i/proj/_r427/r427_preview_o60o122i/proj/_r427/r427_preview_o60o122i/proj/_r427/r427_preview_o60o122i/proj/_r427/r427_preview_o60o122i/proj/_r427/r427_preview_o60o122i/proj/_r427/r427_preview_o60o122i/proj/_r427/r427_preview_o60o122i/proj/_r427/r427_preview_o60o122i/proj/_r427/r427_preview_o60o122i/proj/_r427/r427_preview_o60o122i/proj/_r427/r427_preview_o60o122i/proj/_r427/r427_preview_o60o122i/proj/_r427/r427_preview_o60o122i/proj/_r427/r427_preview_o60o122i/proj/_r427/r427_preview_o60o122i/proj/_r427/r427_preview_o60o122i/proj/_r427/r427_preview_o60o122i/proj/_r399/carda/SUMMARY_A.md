# R399 Card A Summary

Turns used: 10

## Hash and sections
- SHA256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 : PASS
- Section baseline : PASS
- Wrapper bytes : ff35c482b700ff742408e8030000 (anchor PASS)

## Exact xrefs
- raw E8 : 54
- verified aligned : 54
- pointer dwords : 0
- ff15 real code : 0

## Per-caller source class
- 0x4086cf seed=0x40866f skipdb=0 bytes=e85c0d3c00 => immediate chosen={'addr': '0x4086cd', 'bytes': '6a12', 'op': '0x12'} adj=True
    0x4086b7 8b5500       mov    edx, dword ptr [ebp]
    0x4086ba 6a01         push   1
    0x4086bc 50           push   eax
    0x4086bd 8bcd         mov    ecx, ebp
    0x4086bf ff5228       call   dword ptr [edx + 0x28]
    0x4086c2 eb66         jmp    0x40872a
    0x4086c4 8b442418     mov    eax, dword ptr [esp + 0x18]
    0x4086c8 83f812       cmp    eax, 0x12
    0x4086cb 7321         jae    0x4086ee
    0x4086cd 6a12         push   0x12
    0x4086cf e85c0d3c00   call   0x7c9430
- 0x4086ef seed=0x40868f skipdb=0 bytes=e83c0d3c00 => register chosen={'addr': '0x4086ee', 'bytes': '50', 'op': 'eax'} adj=True
    0x4086d6 83c404       add    esp, 4
    0x4086d9 8bd6         mov    edx, esi
    0x4086db 33c9         xor    ecx, ecx
    0x4086dd 890a         mov    dword ptr [edx], ecx
    0x4086df 894a04       mov    dword ptr [edx + 4], ecx
    0x4086e2 894a08       mov    dword ptr [edx + 8], ecx
    0x4086e5 894a0c       mov    dword ptr [edx + 0xc], ecx
    0x4086e8 66894a10     mov    word ptr [edx + 0x10], cx
    0x4086ec eb25         jmp    0x408713
    0x4086ee 50           push   eax
    0x4086ef e83c0d3c00   call   0x7c9430
- 0x409d13 seed=0x409cb3 skipdb=0 bytes=e818f73b00 => register chosen={'addr': '0x409d12', 'bytes': '52', 'op': 'edx'} adj=True
    0x409cf8 3bc8         cmp    ecx, eax
    0x409cfa 7d3a         jge    0x409d36
    0x409cfc 8b467c       mov    eax, dword ptr [esi + 0x7c]
    0x409cff 3bc7         cmp    eax, edi
    0x409d01 7409         je     0x409d0c
    0x409d03 50           push   eax
    0x409d04 e8dff63b00   call   0x7c93e8
    0x409d09 83c404       add    esp, 4
    0x409d0c 8b968c000000 mov    edx, dword ptr [esi + 0x8c]
    0x409d12 52           push   edx
    0x409d13 e818f73b00   call   0x7c9430
- 0x409d60 seed=0x409d00 skipdb=0 bytes=e8cbf63b00 => register chosen={'addr': '0x409d5f', 'bytes': '52', 'op': 'edx'} adj=True
    0x409d42 3bc8         cmp    ecx, eax
    0x409d44 7d41         jge    0x409d87
    0x409d46 8b8690000000 mov    eax, dword ptr [esi + 0x90]
    0x409d4c 3bc7         cmp    eax, edi
    0x409d4e 7409         je     0x409d59
    0x409d50 50           push   eax
    0x409d51 e892f63b00   call   0x7c93e8
    0x409d56 83c404       add    esp, 4
    0x409d59 8b96a0000000 mov    edx, dword ptr [esi + 0xa0]
    0x409d5f 52           push   edx
    0x409d60 e8cbf63b00   call   0x7c9430
- 0x433ae7 seed=0x433a87 skipdb=0 bytes=e844593900 => register chosen={'addr': '0x433ae6', 'bytes': '51', 'op': 'ecx'} adj=True
    0x433ac9 8b442448     mov    eax, dword ptr [esp + 0x48]
    0x433acd 894e04       mov    dword ptr [esi + 4], ecx
    0x433ad0 894614       mov    dword ptr [esi + 0x14], eax
    0x433ad3 8b442444     mov    eax, dword ptr [esp + 0x44]
    0x433ad7 895608       mov    dword ptr [esi + 8], edx
    0x433ada 8b542434     mov    edx, dword ptr [esp + 0x34]
    0x433ade 8d0c40       lea    ecx, [eax + eax*2]
    0x433ae1 8916         mov    dword ptr [esi], edx
    0x433ae3 c1e102       shl    ecx, 2
    0x433ae6 51           push   ecx
    0x433ae7 e844593900   call   0x7c9430
- 0x434713 seed=0x4346b3 skipdb=0 bytes=e8184d3900 => register chosen={'addr': '0x434712', 'bytes': '51', 'op': 'ecx'} adj=True
    0x4346ff 90           nop    
    0x434700 55           push   ebp
    0x434701 56           push   esi
    0x434702 8bf1         mov    esi, ecx
    0x434704 57           push   edi
    0x434705 8b4604       mov    eax, dword ptr [esi + 4]
    0x434708 8b4808       mov    ecx, dword ptr [eax + 8]
    0x43470b 0faf4804     imul   ecx, dword ptr [eax + 4]
    0x43470f 83c102       add    ecx, 2
    0x434712 51           push   ecx
    0x434713 e8184d3900   call   0x7c9430
- 0x4c17f8 seed=0x4c1798 skipdb=0 bytes=e8337c3000 => immediate chosen={'addr': '0x4c17f3', 'bytes': '6800000200', 'op': '0x20000'} adj=True
    0x4c17d6 747c         je     0x4c1854
    0x4c17d8 53           push   ebx
    0x4c17d9 6800010000   push   0x100
    0x4c17de 6800010000   push   0x100
    0x4c17e3 8bc8         mov    ecx, eax
    0x4c17e5 e8861afeff   call   0x4a3270
    0x4c17ea 3bc3         cmp    eax, ebx
    0x4c17ec a3040e8a00   mov    dword ptr [0x8a0e04], eax
    0x4c17f1 7467         je     0x4c185a
    0x4c17f3 6800000200   push   0x20000
    0x4c17f8 e8337c3000   call   0x7c9430
- 0x759590 seed=0x759530 skipdb=0 bytes=e89bfe0600 => register chosen={'addr': '0x75957d', 'bytes': '50', 'op': 'eax'} adj=False
    0x75956d b8fcffffff   mov    eax, 0xfffffffc
    0x759572 5b           pop    ebx
    0x759573 c20400       ret    4
    0x759576 8b17         mov    edx, dword ptr [edi]
    0x759578 8bcf         mov    ecx, edi
    0x75957a ff522c       call   dword ptr [edx + 0x2c]
    0x75957d 50           push   eax
    0x75957e 898630050000 mov    dword ptr [esi + 0x530], eax
    0x759584 899e38050000 mov    dword ptr [esi + 0x538], ebx
    0x75958a 899e34050000 mov    dword ptr [esi + 0x534], ebx
    0x759590 e89bfe0600   call   0x7c9430
- 0x75a308 seed=0x75a2a8 skipdb=0 bytes=e823f10600 => register chosen={'addr': '0x75a307', 'bytes': '51', 'op': 'ecx'} adj=True
    0x75a2ed 90           nop    
    0x75a2ee 90           nop    
    0x75a2ef 90           nop    
    0x75a2f0 8b442408     mov    eax, dword ptr [esp + 8]
    0x75a2f4 83c0fe       add    eax, -2
    0x75a2f7 83f804       cmp    eax, 4
    0x75a2fa 7734         ja     0x75a330
    0x75a2fc ff248534a37500 jmp    dword ptr [eax*4 + 0x75a334]
    0x75a303 8b4c2410     mov    ecx, dword ptr [esp + 0x10]
    0x75a307 51           push   ecx
    0x75a308 e823f10600   call   0x7c9430
- 0x777e55 seed=0x777df5 skipdb=0 bytes=e8d6150500 => register chosen={'addr': '0x777e54', 'bytes': '50', 'op': 'eax'} adj=True
    0x777e42 56           push   esi
    0x777e43 7455         je     0x777e9a
    0x777e45 6a00         push   0
    0x777e47 6a00         push   0
    0x777e49 52           push   edx
    0x777e4a 51           push   ecx
    0x777e4b e8de0b0500   call   0x7c8a2e
    0x777e50 85c0         test   eax, eax
    0x777e52 7446         je     0x777e9a
    0x777e54 50           push   eax
    0x777e55 e8d6150500   call   0x7c9430
- 0x7be5eb seed=0x7be58b skipdb=0 bytes=e840ae0000 => register chosen={'addr': '0x7be5ea', 'bytes': '51', 'op': 'ecx'} adj=True
    0x7be5cf 90           nop    
    0x7be5d0 8b442408     mov    eax, dword ptr [esp + 8]
    0x7be5d4 56           push   esi
    0x7be5d5 83c0fe       add    eax, -2
    0x7be5d8 33f6         xor    esi, esi
    0x7be5da 83f804       cmp    eax, 4
    0x7be5dd 773b         ja     0x7be61a
    0x7be5df ff248520e67b00 jmp    dword ptr [eax*4 + 0x7be620]
    0x7be5e6 8b4c2414     mov    ecx, dword ptr [esp + 0x14]
    0x7be5ea 51           push   ecx
    0x7be5eb e840ae0000   call   0x7c9430
- 0x7c97a1 seed=0x7c9741 skipdb=0 bytes=e88afcffff => immediate chosen={'addr': '0x7c979c', 'bytes': '6880000000', 'op': '0x80'} adj=True
    0x7c9789 c3           ret    
    0x7c978a ff742404     push   dword ptr [esp + 4]
    0x7c978e e879ffffff   call   0x7c970c
    0x7c9793 f7d8         neg    eax
    0x7c9795 1bc0         sbb    eax, eax
    0x7c9797 59           pop    ecx
    0x7c9798 f7d8         neg    eax
    0x7c979a 48           dec    eax
    0x7c979b c3           ret    
    0x7c979c 6880000000   push   0x80
    0x7c97a1 e88afcffff   call   0x7c9430
- 0x7cc700 seed=0x7cc6a0 skipdb=0 bytes=e82bcdffff => register chosen={'addr': '0x7cc6ff', 'bytes': '53', 'op': 'ebx'} adj=True
    0x7cc6e9 e8b24e0000   call   0x7d15a0
    0x7cc6ee 03c3         add    eax, ebx
    0x7cc6f0 59           pop    ecx
    0x7cc6f1 83c604       add    esi, 4
    0x7cc6f4 ff4dfc       dec    dword ptr [ebp - 4]
    0x7cc6f7 59           pop    ecx
    0x7cc6f8 8d5c3802     lea    ebx, [eax + edi + 2]
    0x7cc6fc 75df         jne    0x7cc6dd
    0x7cc6fe 43           inc    ebx
    0x7cc6ff 53           push   ebx
    0x7cc700 e82bcdffff   call   0x7c9430
- 0x7cc795 seed=0x7cc735 skipdb=0 bytes=e896ccffff => register chosen={'addr': '0x7cc794', 'bytes': '50', 'op': 'eax'} adj=True
    0x7cc77f 0345fc       add    eax, dword ptr [ebp - 4]
    0x7cc782 59           pop    ecx
    0x7cc783 83c604       add    esi, 4
    0x7cc786 ff4df8       dec    dword ptr [ebp - 8]
    0x7cc789 59           pop    ecx
    0x7cc78a 8d441802     lea    eax, [eax + ebx + 2]
    0x7cc78e 8945fc       mov    dword ptr [ebp - 4], eax
    0x7cc791 75db         jne    0x7cc76e
    0x7cc793 40           inc    eax
    0x7cc794 50           push   eax
    0x7cc795 e896ccffff   call   0x7c9430
- 0x7cc8b6 seed=0x7cc856 skipdb=0 bytes=e875cbffff => register chosen={'addr': '0x7cc8b5', 'bytes': '50', 'op': 'eax'} adj=True
    0x7cc889 e8124d0000   call   0x7d15a0
    0x7cc88e ffb6a4000000 push   dword ptr [esi + 0xa4]
    0x7cc894 8d7c0701     lea    edi, [edi + eax + 1]
    0x7cc898 e8034d0000   call   0x7d15a0
    0x7cc89d ffb6a8000000 push   dword ptr [esi + 0xa8]
    0x7cc8a3 8d7c0701     lea    edi, [edi + eax + 1]
    0x7cc8a7 e8f44c0000   call   0x7d15a0
    0x7cc8ac 8d440701     lea    eax, [edi + eax + 1]
    0x7cc8b0 05ac000000   add    eax, 0xac
    0x7cc8b5 50           push   eax
    0x7cc8b6 e875cbffff   call   0x7c9430
- 0x7cd4b3 seed=0x7cd453 skipdb=0 bytes=e878bfffff => immediate chosen={'addr': '0x7cd4b1', 'bytes': '6a0e', 'op': '0xe'} adj=True
    0x7cd499 33ff         xor    edi, edi
    0x7cd49b eb33         jmp    0x7cd4d0
    0x7cd49d 8b7c2410     mov    edi, dword ptr [esp + 0x10]
    0x7cd4a1 3bfb         cmp    edi, ebx
    0x7cd4a3 7522         jne    0x7cd4c7
    0x7cd4a5 e8613f0000   call   0x7d140b
    0x7cd4aa 8bf8         mov    edi, eax
    0x7cd4ac 395f28       cmp    dword ptr [edi + 0x28], ebx
    0x7cd4af 7513         jne    0x7cd4c4
    0x7cd4b1 6a0e         push   0xe
    0x7cd4b3 e878bfffff   call   0x7c9430
- 0x7cda10 seed=0x7cd9b0 skipdb=0 bytes=e81bbaffff => immediate chosen={'addr': '0x7cda0e', 'bytes': '6a18', 'op': '0x18'} adj=True
    0x7cd9f4 c3           ret    
    0x7cd9f5 55           push   ebp
    0x7cd9f6 8bec         mov    ebp, esp
    0x7cd9f8 8b4508       mov    eax, dword ptr [ebp + 8]
    0x7cd9fb 56           push   esi
    0x7cd9fc 833c85a8c2870000 cmp    dword ptr [eax*4 + 0x87c2a8], 0
    0x7cda04 8d3485a8c28700 lea    esi, [eax*4 + 0x87c2a8]
    0x7cda0b 753e         jne    0x7cda4b
    0x7cda0d 57           push   edi
    0x7cda0e 6a18         push   0x18
    0x7cda10 e81bbaffff   call   0x7c9430
- 0x7cdd9a seed=0x7cdd3a skipdb=0 bytes=e891b6ffff => register chosen={'addr': '0x7cdd99', 'bytes': '50', 'op': 'eax'} adj=True
    0x7cdd79 ff750c       push   dword ptr [ebp + 0xc]
    0x7cdd7c e8ad010000   call   0x7cdf2e
    0x7cdd81 83c414       add    esp, 0x14
    0x7cdd84 85c0         test   eax, eax
    0x7cdd86 0f84c8000000 je     0x7cde54
    0x7cdd8c 8d855cffffff lea    eax, [ebp - 0xa4]
    0x7cdd92 50           push   eax
    0x7cdd93 e808380000   call   0x7d15a0
    0x7cdd98 40           inc    eax
    0x7cdd99 50           push   eax
    0x7cdd9a e891b6ffff   call   0x7c9430
- 0x7cde8a seed=0x7cde2a skipdb=0 bytes=e8a1b5ffff => immediate chosen={'addr': '0x7cde85', 'bytes': '6851030000', 'op': '0x351'} adj=True
    0x7cde75 a184c48700   mov    eax, dword ptr [0x87c484]
    0x7cde7a 53           push   ebx
    0x7cde7b 55           push   ebp
    0x7cde7c 56           push   esi
    0x7cde7d 57           push   edi
    0x7cde7e 6a01         push   1
    0x7cde80 85c0         test   eax, eax
    0x7cde82 5d           pop    ebp
    0x7cde83 7510         jne    0x7cde95
    0x7cde85 6851030000   push   0x351
    0x7cde8a e8a1b5ffff   call   0x7c9430
- 0x7d0f55 seed=0x7d0ef5 skipdb=0 bytes=e8d684ffff => caller_stack_slot chosen={'addr': '0x7d0f52', 'bytes': 'ff750c', 'op': 'dword ptr [ebp + 0xc]'} adj=True
    0x7d0f44 c3           ret    
    0x7d0f45 55           push   ebp
    0x7d0f46 8bec         mov    ebp, esp
    0x7d0f48 53           push   ebx
    0x7d0f49 8b5d08       mov    ebx, dword ptr [ebp + 8]
    0x7d0f4c 56           push   esi
    0x7d0f4d 57           push   edi
    0x7d0f4e 85db         test   ebx, ebx
    0x7d0f50 750e         jne    0x7d0f60
    0x7d0f52 ff750c       push   dword ptr [ebp + 0xc]
    0x7d0f55 e8d684ffff   call   0x7c9430
- 0x7d2bcf seed=0x7d2b6f skipdb=0 bytes=e85c68ffff => register chosen={'addr': '0x7d2bce', 'bytes': '53', 'op': 'ebx'} adj=True
    0x7d2ba8 ff05c081b700 inc    dword ptr [0xb781c0]
    0x7d2bae 66f7460c0c01 test   word ptr [esi + 0xc], 0x10c
    0x7d2bb4 7552         jne    0x7d2c08
    0x7d2bb6 833c85d082b70000 cmp    dword ptr [eax*4 + 0xb782d0], 0
    0x7d2bbe 53           push   ebx
    0x7d2bbf 57           push   edi
    0x7d2bc0 8d3c85d082b700 lea    edi, [eax*4 + 0xb782d0]
    0x7d2bc7 bb00100000   mov    ebx, 0x1000
    0x7d2bcc 7520         jne    0x7d2bee
    0x7d2bce 53           push   ebx
    0x7d2bcf e85c68ffff   call   0x7c9430
- 0x7d2e0b seed=0x7d2dab skipdb=0 bytes=e82066ffff => immediate chosen={'addr': '0x7d2e06', 'bytes': '6a38', 'op': '0x38'} adj=False
    0x7d2df4 59           pop    ecx
    0x7d2df5 59           pop    ecx
    0x7d2df6 46           inc    esi
    0x7d2df7 3b35e09bb700 cmp    esi, dword ptr [0xb79be0]
    0x7d2dfd 7cc4         jl     0x7d2dc3
    0x7d2dff eb5f         jmp    0x7d2e60
    0x7d2e01 8b3cb1       mov    edi, dword ptr [ecx + esi*4]
    0x7d2e04 eb44         jmp    0x7d2e4a
    0x7d2e06 6a38         push   0x38
    0x7d2e08 c1e602       shl    esi, 2
    0x7d2e0b e82066ffff   call   0x7c9430
- 0x7d3172 seed=0x7d3112 skipdb=0 bytes=e8b962ffff => immediate chosen={'addr': '0x7d316d', 'bytes': '6880040000', 'op': '0x480'} adj=True
    0x7d3161 5e           pop    esi
    0x7d3162 5b           pop    ebx
    0x7d3163 c3           ret    
    0x7d3164 55           push   ebp
    0x7d3165 8bec         mov    ebp, esp
    0x7d3167 83ec48       sub    esp, 0x48
    0x7d316a 53           push   ebx
    0x7d316b 56           push   esi
    0x7d316c 57           push   edi
    0x7d316d 6880040000   push   0x480
    0x7d3172 e8b962ffff   call   0x7c9430
- 0x7d3206 seed=0x7d31a6 skipdb=0 bytes=e82562ffff => immediate chosen={'addr': '0x7d3201', 'bytes': '6880040000', 'op': '0x480'} adj=True
    0x7d31e3 8d043b       lea    eax, [ebx + edi]
    0x7d31e6 8945fc       mov    dword ptr [ebp - 4], eax
    0x7d31e9 b800080000   mov    eax, 0x800
    0x7d31ee 3bf8         cmp    edi, eax
    0x7d31f0 7c02         jl     0x7d31f4
    0x7d31f2 8bf8         mov    edi, eax
    0x7d31f4 393d808bb700 cmp    dword ptr [0xb78b80], edi
    0x7d31fa 7d56         jge    0x7d3252
    0x7d31fc be848ab700   mov    esi, 0xb78a84
    0x7d3201 6880040000   push   0x480
    0x7d3206 e82562ffff   call   0x7c9430
- 0x7d3eff seed=0x7d3e9f skipdb=0 bytes=e82c55ffff => register chosen={'addr': '0x7d3efe', 'bytes': '56', 'op': 'esi'} adj=True
    0x7d3ed9 0f8441060000 je     0x7d4520
    0x7d3edf 807dfa00     cmp    byte ptr [ebp - 6], 0
    0x7d3ee3 0f85e1050000 jne    0x7d44ca
    0x7d3ee9 66832600     and    word ptr [esi], 0
    0x7d3eed 8d85fcfcffff lea    eax, [ebp - 0x304]
    0x7d3ef3 ff45d0       inc    dword ptr [ebp - 0x30]
    0x7d3ef6 2bf0         sub    esi, eax
    0x7d3ef8 d1fe         sar    esi, 1
    0x7d3efa 8d743602     lea    esi, [esi + esi + 2]
    0x7d3efe 56           push   esi
    0x7d3eff e82c55ffff   call   0x7c9430
- 0x7d464a seed=0x7d45ea skipdb=0 bytes=e8e14dffff => register chosen={'addr': '0x7d4649', 'bytes': '55', 'op': 'ebp'} adj=True
    0x7d463a 57           push   edi
    0x7d463b 6aff         push   -1
    0x7d463d 50           push   eax
    0x7d463e 57           push   edi
    0x7d463f 6a01         push   1
    0x7d4641 ffd3         call   ebx
    0x7d4643 8be8         mov    ebp, eax
    0x7d4645 3bef         cmp    ebp, edi
    0x7d4647 743e         je     0x7d4687
    0x7d4649 55           push   ebp
    0x7d464a e8e14dffff   call   0x7c9430
- 0x7d4898 seed=0x7d4838 skipdb=0 bytes=e8934bffff => global_load chosen={'addr': '0x7d4892', 'bytes': 'ff35a0cb8700', 'op': 'dword ptr [0x87cba0]'} adj=True
    0x7d4873 83fb04       cmp    ebx, 4
    0x7d4876 7409         je     0x7d4881
    0x7d4878 83fb0b       cmp    ebx, 0xb
    0x7d487b 0f85e1000000 jne    0x7d4962
    0x7d4881 e885cbffff   call   0x7d140b
    0x7d4886 8bf0         mov    esi, eax
    0x7d4888 bf20cb8700   mov    edi, 0x87cb20
    0x7d488d 397e50       cmp    dword ptr [esi + 0x50], edi
    0x7d4890 7527         jne    0x7d48b9
    0x7d4892 ff35a0cb8700 push   dword ptr [0x87cba0]
    0x7d4898 e8934bffff   call   0x7c9430
- 0x7d4e98 seed=0x7d4e38 skipdb=0 bytes=e89345ffff => register chosen={'addr': '0x7d4e97', 'bytes': '50', 'op': 'eax'} adj=True
    0x7d4e7b 59           pop    ecx
    0x7d4e7c 85c0         test   eax, eax
    0x7d4e7e 59           pop    ecx
    0x7d4e7f 0f841a010000 je     0x7d4f9f
    0x7d4e85 ff35a483b700 push   dword ptr [0xb783a4]
    0x7d4e8b e85845ffff   call   0x7c93e8
    0x7d4e90 56           push   esi
    0x7d4e91 e80ac7ffff   call   0x7d15a0
    0x7d4e96 40           inc    eax
    0x7d4e97 50           push   eax
    0x7d4e98 e89345ffff   call   0x7c9430
- 0x7d52dd seed=0x7d527d skipdb=0 bytes=e84e41ffff => immediate chosen={'addr': '0x7d52db', 'bytes': '6a24', 'op': '0x24'} adj=True
    0x7d52c1 33db         xor    ebx, ebx
    0x7d52c3 e843c1ffff   call   0x7d140b
    0x7d52c8 85f6         test   esi, esi
    0x7d52ca 8bf8         mov    edi, eax
    0x7d52cc 7d07         jge    0x7d52d5
    0x7d52ce 33c0         xor    eax, eax
    0x7d52d0 e9e9000000   jmp    0x7d53be
    0x7d52d5 837f4000     cmp    dword ptr [edi + 0x40], 0
    0x7d52d9 7514         jne    0x7d52ef
    0x7d52db 6a24         push   0x24
    0x7d52dd e84e41ffff   call   0x7c9430
- 0x7d5419 seed=0x7d53b9 skipdb=0 bytes=e81240ffff => register chosen={'addr': '0x7d5418', 'bytes': '50', 'op': 'eax'} adj=True
    0x7d5405 33c0         xor    eax, eax
    0x7d5407 c3           ret    
    0x7d5408 56           push   esi
    0x7d5409 8b742408     mov    esi, dword ptr [esp + 8]
    0x7d540d 85f6         test   esi, esi
    0x7d540f 741e         je     0x7d542f
    0x7d5411 56           push   esi
    0x7d5412 e889c1ffff   call   0x7d15a0
    0x7d5417 40           inc    eax
    0x7d5418 50           push   eax
    0x7d5419 e81240ffff   call   0x7c9430
- 0x7d5811 seed=0x7d57b1 skipdb=0 bytes=e81a3cffff => immediate chosen={'addr': '0x7d580f', 'bytes': '6a1a', 'op': '0x1a'} adj=True
    0x7d57fd c3           ret    
    0x7d57fe 53           push   ebx
    0x7d57ff 55           push   ebp
    0x7d5800 56           push   esi
    0x7d5801 57           push   edi
    0x7d5802 e804bcffff   call   0x7d140b
    0x7d5807 8bf0         mov    esi, eax
    0x7d5809 837e3800     cmp    dword ptr [esi + 0x38], 0
    0x7d580d 7514         jne    0x7d5823
    0x7d580f 6a1a         push   0x1a
    0x7d5811 e81a3cffff   call   0x7c9430
- 0x7d5afa seed=0x7d5a9a skipdb=0 bytes=e83139ffff => register chosen={'addr': '0x7d5af9', 'bytes': '50', 'op': 'eax'} adj=True
    0x7d5ae0 3c3d         cmp    al, 0x3d
    0x7d5ae2 7401         je     0x7d5ae5
    0x7d5ae4 47           inc    edi
    0x7d5ae5 56           push   esi
    0x7d5ae6 e8b5baffff   call   0x7d15a0
    0x7d5aeb 59           pop    ecx
    0x7d5aec 8d740601     lea    esi, [esi + eax + 1]
    0x7d5af0 ebe8         jmp    0x7d5ada
    0x7d5af2 8d04bd04000000 lea    eax, [edi*4 + 4]
    0x7d5af9 50           push   eax
    0x7d5afa e83139ffff   call   0x7c9430
- 0x7d5b2f seed=0x7d5acf skipdb=0 bytes=e8fc38ffff => register chosen={'addr': '0x7d5b2e', 'bytes': '55', 'op': 'ebp'} adj=True
    0x7d5b1c 7439         je     0x7d5b57
    0x7d5b1e 55           push   ebp
    0x7d5b1f 57           push   edi
    0x7d5b20 e87bbaffff   call   0x7d15a0
    0x7d5b25 8be8         mov    ebp, eax
    0x7d5b27 59           pop    ecx
    0x7d5b28 45           inc    ebp
    0x7d5b29 803f3d       cmp    byte ptr [edi], 0x3d
    0x7d5b2c 7422         je     0x7d5b50
    0x7d5b2e 55           push   ebp
    0x7d5b2f e8fc38ffff   call   0x7c9430
- 0x7d5bcf seed=0x7d5b6f skipdb=0 bytes=e85c38ffff => register chosen={'addr': '0x7d5bce', 'bytes': '50', 'op': 'eax'} adj=True
    0x7d5bb9 8d45fc       lea    eax, [ebp - 4]
    0x7d5bbc 50           push   eax
    0x7d5bbd 53           push   ebx
    0x7d5bbe 53           push   ebx
    0x7d5bbf 57           push   edi
    0x7d5bc0 e84d000000   call   0x7d5c12
    0x7d5bc5 8b45f8       mov    eax, dword ptr [ebp - 8]
    0x7d5bc8 8b4dfc       mov    ecx, dword ptr [ebp - 4]
    0x7d5bcb 8d0488       lea    eax, [eax + ecx*4]
    0x7d5bce 50           push   eax
    0x7d5bcf e85c38ffff   call   0x7c9430
- 0x7d5e62 seed=0x7d5e02 skipdb=0 bytes=e8c935ffff => register chosen={'addr': '0x7d5e61', 'bytes': '55', 'op': 'ebp'} adj=True
    0x7d5e51 50           push   eax
    0x7d5e52 56           push   esi
    0x7d5e53 53           push   ebx
    0x7d5e54 53           push   ebx
    0x7d5e55 89442434     mov    dword ptr [esp + 0x34], eax
    0x7d5e59 ffd7         call   edi
    0x7d5e5b 8be8         mov    ebp, eax
    0x7d5e5d 3beb         cmp    ebp, ebx
    0x7d5e5f 7432         je     0x7d5e93
    0x7d5e61 55           push   ebp
    0x7d5e62 e8c935ffff   call   0x7c9430
- 0x7d5ec9 seed=0x7d5e69 skipdb=0 bytes=e86235ffff => register chosen={'addr': '0x7d5ec8', 'bytes': '55', 'op': 'ebp'} adj=True
    0x7d5eb9 40           inc    eax
    0x7d5eba 3818         cmp    byte ptr [eax], bl
    0x7d5ebc 75fb         jne    0x7d5eb9
    0x7d5ebe 40           inc    eax
    0x7d5ebf 3818         cmp    byte ptr [eax], bl
    0x7d5ec1 75f6         jne    0x7d5eb9
    0x7d5ec3 2bc7         sub    eax, edi
    0x7d5ec5 40           inc    eax
    0x7d5ec6 8be8         mov    ebp, eax
    0x7d5ec8 55           push   ebp
    0x7d5ec9 e86235ffff   call   0x7c9430
- 0x7d6769 seed=0x7d6709 skipdb=0 bytes=e8c22cffff => immediate chosen={'addr': '0x7d6755', 'bytes': '6a02', 'op': '2'} adj=False
    0x7d6734 ff350885b700 push   dword ptr [0xb78508]
    0x7d673a e8a92cffff   call   0x7c93e8
    0x7d673f ff350c85b700 push   dword ptr [0xb7850c]
    0x7d6745 e89e2cffff   call   0x7c93e8
    0x7d674a ff351085b700 push   dword ptr [0xb78510]
    0x7d6750 e8932cffff   call   0x7c93e8
    0x7d6755 6a02         push   2
    0x7d6757 891d0885b700 mov    dword ptr [0xb78508], ebx
    0x7d675d 891d0c85b700 mov    dword ptr [0xb7850c], ebx
    0x7d6763 891d1085b700 mov    dword ptr [0xb78510], ebx
    0x7d6769 e8c22cffff   call   0x7c9430
- 0x7d6795 seed=0x7d6735 skipdb=0 bytes=e8962cffff => immediate chosen={'addr': '0x7d6793', 'bytes': '6a02', 'op': '2'} adj=True
    0x7d6774 83c410       add    esp, 0x10
    0x7d6777 8901         mov    dword ptr [ecx], eax
    0x7d6779 a120d68700   mov    eax, dword ptr [0x87d620]
    0x7d677e 8b00         mov    eax, dword ptr [eax]
    0x7d6780 3bc3         cmp    eax, ebx
    0x7d6782 0f8431ffffff je     0x7d66b9
    0x7d6788 6898658200   push   0x826598
    0x7d678d 50           push   eax
    0x7d678e e85de4ffff   call   0x7d4bf0
    0x7d6793 6a02         push   2
    0x7d6795 e8962cffff   call   0x7c9430
- 0x7d67ba seed=0x7d675a skipdb=0 bytes=e8712cffff => immediate chosen={'addr': '0x7d67b6', 'bytes': '6a02', 'op': '2'} adj=False
    0x7d6795 e8962cffff   call   0x7c9430
    0x7d679a 8b0d20d68700 mov    ecx, dword ptr [0x87d620]
    0x7d67a0 83c40c       add    esp, 0xc
    0x7d67a3 894104       mov    dword ptr [ecx + 4], eax
    0x7d67a6 a120d68700   mov    eax, dword ptr [0x87d620]
    0x7d67ab 8b4004       mov    eax, dword ptr [eax + 4]
    0x7d67ae 3bc3         cmp    eax, ebx
    0x7d67b0 0f8403ffffff je     0x7d66b9
    0x7d67b6 6a02         push   2
    0x7d67b8 8818         mov    byte ptr [eax], bl
    0x7d67ba e8712cffff   call   0x7c9430
- 0x7d6af0 seed=0x7d6a90 skipdb=0 bytes=e83b29ffff => register chosen={'addr': '0x7d6aef', 'bytes': '56', 'op': 'esi'} adj=True
    0x7d6ace 68b082b700   push   0xb782b0
    0x7d6ad3 6804100000   push   0x1004
    0x7d6ad8 50           push   eax
    0x7d6ad9 53           push   ebx
    0x7d6ada e849440000   call   0x7daf28
    0x7d6adf 83c410       add    esp, 0x10
    0x7d6ae2 85c0         test   eax, eax
    0x7d6ae4 0f85ae010000 jne    0x7d6c98
    0x7d6aea be02020000   mov    esi, 0x202
    0x7d6aef 56           push   esi
    0x7d6af0 e83b29ffff   call   0x7c9430
- 0x7d6afb seed=0x7d6a9b skipdb=0 bytes=e83029ffff => register chosen={'addr': '0x7d6af7', 'bytes': '56', 'op': 'esi'} adj=False
    0x7d6ada e849440000   call   0x7daf28
    0x7d6adf 83c410       add    esp, 0x10
    0x7d6ae2 85c0         test   eax, eax
    0x7d6ae4 0f85ae010000 jne    0x7d6c98
    0x7d6aea be02020000   mov    esi, 0x202
    0x7d6aef 56           push   esi
    0x7d6af0 e83b29ffff   call   0x7c9430
    0x7d6af5 8bf8         mov    edi, eax
    0x7d6af7 56           push   esi
    0x7d6af8 897df0       mov    dword ptr [ebp - 0x10], edi
    0x7d6afb e83029ffff   call   0x7c9430
- 0x7d6b08 seed=0x7d6aa8 skipdb=0 bytes=e82329ffff => immediate chosen={'addr': '0x7d6b00', 'bytes': '6801010000', 'op': '0x101'} adj=False
    0x7d6ae4 0f85ae010000 jne    0x7d6c98
    0x7d6aea be02020000   mov    esi, 0x202
    0x7d6aef 56           push   esi
    0x7d6af0 e83b29ffff   call   0x7c9430
    0x7d6af5 8bf8         mov    edi, eax
    0x7d6af7 56           push   esi
    0x7d6af8 897df0       mov    dword ptr [ebp - 0x10], edi
    0x7d6afb e83029ffff   call   0x7c9430
    0x7d6b00 6801010000   push   0x101
    0x7d6b05 8945f4       mov    dword ptr [ebp - 0xc], eax
    0x7d6b08 e82329ffff   call   0x7c9430
- 0x7d6b11 seed=0x7d6ab1 skipdb=0 bytes=e81a29ffff => register chosen={'addr': '0x7d6b0d', 'bytes': '56', 'op': 'esi'} adj=False
    0x7d6af0 e83b29ffff   call   0x7c9430
    0x7d6af5 8bf8         mov    edi, eax
    0x7d6af7 56           push   esi
    0x7d6af8 897df0       mov    dword ptr [ebp - 0x10], edi
    0x7d6afb e83029ffff   call   0x7c9430
    0x7d6b00 6801010000   push   0x101
    0x7d6b05 8945f4       mov    dword ptr [ebp - 0xc], eax
    0x7d6b08 e82329ffff   call   0x7c9430
    0x7d6b0d 56           push   esi
    0x7d6b0e 8945fc       mov    dword ptr [ebp - 4], eax
    0x7d6b11 e81a29ffff   call   0x7c9430
- 0x7d771b seed=0x7d76bb skipdb=0 bytes=e8101dffff => immediate chosen={'addr': '0x7d7716', 'bytes': '6800100000', 'op': '0x1000'} adj=True
    0x7d76f8 8b0c8d808ab700 mov    ecx, dword ptr [ecx*4 + 0xb78a80]
    0x7d76ff 8d04c0       lea    eax, [eax + eax*8]
    0x7d7702 80648104fd   and    byte ptr [ecx + eax*4 + 4], 0xfd
    0x7d7707 8d448104     lea    eax, [ecx + eax*4 + 4]
    0x7d770b 8bc7         mov    eax, edi
    0x7d770d 5f           pop    edi
    0x7d770e 5e           pop    esi
    0x7d770f c3           ret    
    0x7d7710 ff05c081b700 inc    dword ptr [0xb781c0]
    0x7d7716 6800100000   push   0x1000
    0x7d771b e8101dffff   call   0x7c9430
- 0x7d946b seed=0x7d940b skipdb=0 bytes=e8c0fffeff => register chosen={'addr': '0x7d946a', 'bytes': '56', 'op': 'esi'} adj=True
    0x7d9446 8b5c2410     mov    ebx, dword ptr [esp + 0x10]
    0x7d944a 8344241420   add    dword ptr [esp + 0x14], 0x20
    0x7d944f 83c504       add    ebp, 4
    0x7d9452 43           inc    ebx
    0x7d9453 81fd808bb700 cmp    ebp, 0xb78b80
    0x7d9459 895c2410     mov    dword ptr [esp + 0x10], ebx
    0x7d945d 0f8c5effffff jl     0x7d93c1
    0x7d9463 eb4e         jmp    0x7d94b3
    0x7d9465 be80040000   mov    esi, 0x480
    0x7d946a 56           push   esi
    0x7d946b e8c0fffeff   call   0x7c9430
- 0x7daa43 seed=0x7da9e3 skipdb=0 bytes=e8e8e9feff => immediate chosen={'addr': '0x7daa41', 'bytes': '6a04', 'op': '4'} adj=True
    0x7daa2f 743e         je     0x7daa6f
    0x7daa31 83c8ff       or     eax, 0xffffffff
    0x7daa34 5f           pop    edi
    0x7daa35 5e           pop    esi
    0x7daa36 5b           pop    ebx
    0x7daa37 c9           leave  
    0x7daa38 c3           ret    
    0x7daa39 3bdf         cmp    ebx, edi
    0x7daa3b 0f850c010000 jne    0x7dab4d
    0x7daa41 6a04         push   4
    0x7daa43 e8e8e9feff   call   0x7c9430
- 0x7daa5e seed=0x7da9fe skipdb=0 bytes=e8cde9feff => immediate chosen={'addr': '0x7daa5c', 'bytes': '6a04', 'op': '4'} adj=True
    0x7daa41 6a04         push   4
    0x7daa43 e8e8e9feff   call   0x7c9430
    0x7daa48 3bc7         cmp    eax, edi
    0x7daa4a 59           pop    ecx
    0x7daa4b a3e481b700   mov    dword ptr [0xb781e4], eax
    0x7daa50 74df         je     0x7daa31
    0x7daa52 8938         mov    dword ptr [eax], edi
    0x7daa54 393dec81b700 cmp    dword ptr [0xb781ec], edi
    0x7daa5a 7513         jne    0x7daa6f
    0x7daa5c 6a04         push   4
    0x7daa5e e8cde9feff   call   0x7c9430
- 0x7dab12 seed=0x7daab2 skipdb=0 bytes=e819e9feff => register chosen={'addr': '0x7dab11', 'bytes': '50', 'op': 'eax'} adj=True
    0x7daaf4 890cb0       mov    dword ptr [eax + esi*4], ecx
    0x7daaf7 8364b00400   and    dword ptr [eax + esi*4 + 4], 0
    0x7daafc a3e481b700   mov    dword ptr [0xb781e4], eax
    0x7dab01 837d0c00     cmp    dword ptr [ebp + 0xc], 0
    0x7dab05 7446         je     0x7dab4d
    0x7dab07 ff7508       push   dword ptr [ebp + 8]
    0x7dab0a e8916affff   call   0x7d15a0
    0x7dab0f 40           inc    eax
    0x7dab10 40           inc    eax
    0x7dab11 50           push   eax
    0x7dab12 e819e9feff   call   0x7c9430
- 0x7dabd8 seed=0x7dab78 skipdb=0 bytes=e853e8feff => register chosen={'addr': '0x7dabd7', 'bytes': '50', 'op': 'eax'} adj=True
    0x7dabc3 8b10         mov    edx, dword ptr [eax]
    0x7dabc5 41           inc    ecx
    0x7dabc6 83c004       add    eax, 4
    0x7dabc9 85d2         test   edx, edx
    0x7dabcb 75f6         jne    0x7dabc3
    0x7dabcd 53           push   ebx
    0x7dabce 55           push   ebp
    0x7dabcf 8d048d04000000 lea    eax, [ecx*4 + 4]
    0x7dabd6 56           push   esi
    0x7dabd7 50           push   eax
    0x7dabd8 e853e8feff   call   0x7c9430
- 0x7daf87 seed=0x7daf27 skipdb=0 bytes=e8a4e4feff => register chosen={'addr': '0x7daf86', 'bytes': '56', 'op': 'esi'} adj=True
    0x7daf70 53           push   ebx
    0x7daf71 53           push   ebx
    0x7daf72 ff7510       push   dword ptr [ebp + 0x10]
    0x7daf75 ff750c       push   dword ptr [ebp + 0xc]
    0x7daf78 e85f160000   call   0x7dc5dc
    0x7daf7d 8bf0         mov    esi, eax
    0x7daf7f 83c414       add    esp, 0x14
    0x7daf82 3bf3         cmp    esi, ebx
    0x7daf84 7447         je     0x7dafcd
    0x7daf86 56           push   esi
    0x7daf87 e8a4e4feff   call   0x7c9430
- 0x7dafb2 seed=0x7daf52 skipdb=0 bytes=e879e4feff => register chosen={'addr': '0x7dafb1', 'bytes': '56', 'op': 'esi'} adj=True
    0x7daf95 57           push   edi
    0x7daf96 c7450801000000 mov    dword ptr [ebp + 8], 1
    0x7daf9d ff7510       push   dword ptr [ebp + 0x10]
    0x7dafa0 ff750c       push   dword ptr [ebp + 0xc]
    0x7dafa3 e834160000   call   0x7dc5dc
    0x7dafa8 8bf0         mov    esi, eax
    0x7dafaa 83c414       add    esp, 0x14
    0x7dafad 3bf3         cmp    esi, ebx
    0x7dafaf 7415         je     0x7dafc6
    0x7dafb1 56           push   esi
    0x7dafb2 e879e4feff   call   0x7c9430
- 0x7dd098 seed=0x7dd038 skipdb=0 bytes=e893c3feff => register chosen={'addr': '0x7dd097', 'bytes': '53', 'op': 'ebx'} adj=True
    0x7dd07f ff7508       push   dword ptr [ebp + 8]
    0x7dd082 be00020000   mov    esi, 0x200
    0x7dd087 56           push   esi
    0x7dd088 50           push   eax
    0x7dd089 e83440ffff   call   0x7d10c2
    0x7dd08e 8bd8         mov    ebx, eax
    0x7dd090 83c420       add    esp, 0x20
    0x7dd093 85db         test   ebx, ebx
    0x7dd095 7439         je     0x7dd0d0
    0x7dd097 53           push   ebx
    0x7dd098 e893c3feff   call   0x7c9430
- 0x7dddb5 seed=0x7ddd55 skipdb=0 bytes=e876b6feff => register chosen={'addr': '0x7dddb4', 'bytes': '50', 'op': 'eax'} adj=True
    0x7ddd9e ff7508       push   dword ptr [ebp + 8]
    0x7ddda1 56           push   esi
    0x7ddda2 50           push   eax
    0x7ddda3 e80ec5ffff   call   0x7da2b6
    0x7ddda8 8bf8         mov    edi, eax
    0x7dddaa 83c41c       add    esp, 0x1c
    0x7dddad 85ff         test   edi, edi
    0x7dddaf 743a         je     0x7dddeb
    0x7dddb1 8d043f       lea    eax, [edi + edi]
    0x7dddb4 50           push   eax
    0x7dddb5 e876b6feff   call   0x7c9430
- 0x7dde27 seed=0x7dddc7 skipdb=0 bytes=e804b6feff => register chosen={'addr': '0x7dde26', 'bytes': '50', 'op': 'eax'} adj=True
    0x7dde11 c9           leave  
    0x7dde12 c3           ret    
    0x7dde13 56           push   esi
    0x7dde14 8b742408     mov    esi, dword ptr [esp + 8]
    0x7dde18 85f6         test   esi, esi
    0x7dde1a 7421         je     0x7dde3d
    0x7dde1c 56           push   esi
    0x7dde1d e8e3c5feff   call   0x7ca405
    0x7dde22 8d440002     lea    eax, [eax + eax + 2]
    0x7dde26 50           push   eax
    0x7dde27 e804b6feff   call   0x7c9430

## Symbol counts
- 7c9430 : 0
- 7c9442 : 0
- 7d06e8 : 0
- b782c4 : 0
- ZZZ_NO_SUCH_399_A : 0

## Verdict
- H2
- Verified callers forward heterogeneous registers / caller stack slots / globals into the entry_ESP+4 slot with no uniform immediate producer (36 forwarded vs 18 immediate).

## Controls
- wrapper byte anchor : PASS ff35c482b700ff742408e8030000
- fabricated token zero hits : PASS count=0
- wrapper != thunk : PASS 0x7c9430 vs 0x7d06e8
- VA<->offset round trip (verified callers) : PASS n=54
- wrapper VA round trip : PASS 
- hash baseline : PASS 
- sections baseline : PASS 
- detail budget <=24 : PASS used=24
- all writes under _r399/carda : PASS result.json/evidence.txt/SUMMARY_A.md only
- no runtime values inferred : PASS static classes only

