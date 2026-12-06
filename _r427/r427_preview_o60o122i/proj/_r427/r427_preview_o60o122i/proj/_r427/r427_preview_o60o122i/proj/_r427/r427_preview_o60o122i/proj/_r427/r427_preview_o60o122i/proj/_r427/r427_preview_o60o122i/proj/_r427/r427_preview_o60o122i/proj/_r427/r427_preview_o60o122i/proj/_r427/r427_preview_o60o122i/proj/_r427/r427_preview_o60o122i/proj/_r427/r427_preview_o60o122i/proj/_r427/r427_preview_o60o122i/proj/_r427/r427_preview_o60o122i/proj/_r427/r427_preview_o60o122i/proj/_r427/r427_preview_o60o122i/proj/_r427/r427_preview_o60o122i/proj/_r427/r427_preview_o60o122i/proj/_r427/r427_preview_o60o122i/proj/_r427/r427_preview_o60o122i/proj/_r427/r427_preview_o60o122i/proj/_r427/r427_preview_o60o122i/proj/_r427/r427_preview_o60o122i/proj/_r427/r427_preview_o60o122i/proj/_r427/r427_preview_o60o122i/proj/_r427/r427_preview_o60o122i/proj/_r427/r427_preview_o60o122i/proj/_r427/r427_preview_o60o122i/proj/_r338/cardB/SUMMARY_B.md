# R338 card B: 0xb78b94 writer callers and insert/remove semantics

## 1. Corpus and PE integrity

- insn.tsv sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- .text VA=0x401000 raw_ptr=0x1000 raw_size=0x3e0000
- physical lines: 1392706; parsed instructions: 1392706; parse failures: 0

## 2. Writer-containing ret-bounded bodies

- writer 0x7cf7a3 (and), declared range 0x7cf79b..0x7cf7bc: first ret @ 0x7cf79b L1368080, last ret @ 0x7cf7bc L1368087, total 8 insns, writer position 3, bytes 8325948bb70000
  full body:
    0x7cf79b c3 ret 
    0x7cf79c 8325908bb70000 and dword ptr [0xb78b90], 0
    0x7cf7a3 8325948bb70000 and dword ptr [0xb78b94], 0
    0x7cf7aa 6a01 push 1
    0x7cf7ac a38c8bb700 mov dword ptr [0xb78b8c], eax
    0x7cf7b1 c705848bb70010000000 mov dword ptr [0xb78b84], 0x10
    0x7cf7bb 58 pop eax
    0x7cf7bc c3 ret 
- writer 0x7cfae1 (dec), declared range 0x7cf7e7..0x7cfb12: first ret @ 0x7cf7e7 L1368101, last ret @ 0x7cfb12 L1368365, total 265 insns, writer position 251, bytes ff0d948bb700
  full body:
    0x7cf7e7 c3 ret 
    0x7cf7e8 55 push ebp
    0x7cf7e9 8bec mov ebp, esp
    0x7cf7eb 83ec14 sub esp, 0x14
    0x7cf7ee 8b550c mov edx, dword ptr [ebp + 0xc]
    0x7cf7f1 8b4d08 mov ecx, dword ptr [ebp + 8]
    0x7cf7f4 53 push ebx
    0x7cf7f5 56 push esi
    0x7cf7f6 8b4110 mov eax, dword ptr [ecx + 0x10]
    0x7cf7f9 8bf2 mov esi, edx
    0x7cf7fb 2b710c sub esi, dword ptr [ecx + 0xc]
    0x7cf7fe 8b5afc mov ebx, dword ptr [edx - 4]
    0x7cf801 83c2fc add edx, -4
    0x7cf804 57 push edi
    0x7cf805 c1ee0f shr esi, 0xf
    0x7cf808 8bce mov ecx, esi
    0x7cf80a 8b7afc mov edi, dword ptr [edx - 4]
    0x7cf80d 69c904020000 imul ecx, ecx, 0x204
    0x7cf813 4b dec ebx
    0x7cf814 897dfc mov dword ptr [ebp - 4], edi
    0x7cf817 8d8c0144010000 lea ecx, [ecx + eax + 0x144]
    0x7cf81e 895df4 mov dword ptr [ebp - 0xc], ebx
    0x7cf821 894df0 mov dword ptr [ebp - 0x10], ecx
    0x7cf824 8b0c13 mov ecx, dword ptr [ebx + edx]
    0x7cf827 f6c101 test cl, 1
    0x7cf82a 894df8 mov dword ptr [ebp - 8], ecx
    0x7cf82d 757f jne 0x7cf8ae
    0x7cf82f c1f904 sar ecx, 4
    0x7cf832 6a3f push 0x3f
    0x7cf834 49 dec ecx
    0x7cf835 5f pop edi
    0x7cf836 894d0c mov dword ptr [ebp + 0xc], ecx
    0x7cf839 3bcf cmp ecx, edi
    0x7cf83b 7603 jbe 0x7cf840
    0x7cf83d 897d0c mov dword ptr [ebp + 0xc], edi
    0x7cf840 8b4c1304 mov ecx, dword ptr [ebx + edx + 4]
    0x7cf844 3b4c1308 cmp ecx, dword ptr [ebx + edx + 8]
    0x7cf848 7548 jne 0x7cf892
    0x7cf84a 8b4d0c mov ecx, dword ptr [ebp + 0xc]
    0x7cf84d 83f920 cmp ecx, 0x20
    0x7cf850 731c jae 0x7cf86e
    0x7cf852 bf00000080 mov edi, 0x80000000
    0x7cf857 d3ef shr edi, cl
    0x7cf859 8d4c0104 lea ecx, [ecx + eax + 4]
    0x7cf85d f7d7 not edi
    0x7cf85f 217cb044 and dword ptr [eax + esi*4 + 0x44], edi
    0x7cf863 fe09 dec byte ptr [ecx]
    0x7cf865 752b jne 0x7cf892
    0x7cf867 8b4d08 mov ecx, dword ptr [ebp + 8]
    0x7cf86a 2139 and dword ptr [ecx], edi
    0x7cf86c eb24 jmp 0x7cf892
    0x7cf86e 83c1e0 add ecx, -0x20
    0x7cf871 bf00000080 mov edi, 0x80000000
    0x7cf876 d3ef shr edi, cl
    0x7cf878 8b4d0c mov ecx, dword ptr [ebp + 0xc]
    0x7cf87b 8d4c0104 lea ecx, [ecx + eax + 4]
    0x7cf87f f7d7 not edi
    0x7cf881 21bcb0c4000000 and dword ptr [eax + esi*4 + 0xc4], edi
    0x7cf888 fe09 dec byte ptr [ecx]
    0x7cf88a 7506 jne 0x7cf892
    0x7cf88c 8b4d08 mov ecx, dword ptr [ebp + 8]
    0x7cf88f 217904 and dword ptr [ecx + 4], edi
    0x7cf892 8b4c1308 mov ecx, dword ptr [ebx + edx + 8]
    0x7cf896 8b7c1304 mov edi, dword ptr [ebx + edx + 4]
    0x7cf89a 897904 mov dword ptr [ecx + 4], edi
    0x7cf89d 8b4c1304 mov ecx, dword ptr [ebx + edx + 4]
    0x7cf8a1 8b7c1308 mov edi, dword ptr [ebx + edx + 8]
    0x7cf8a5 035df8 add ebx, dword ptr [ebp - 8]
    0x7cf8a8 897908 mov dword ptr [ecx + 8], edi
    0x7cf8ab 895df4 mov dword ptr [ebp - 0xc], ebx
    0x7cf8ae 8bfb mov edi, ebx
    0x7cf8b0 c1ff04 sar edi, 4
    0x7cf8b3 4f dec edi
    0x7cf8b4 83ff3f cmp edi, 0x3f
    0x7cf8b7 7603 jbe 0x7cf8bc
    0x7cf8b9 6a3f push 0x3f
    0x7cf8bb 5f pop edi
    0x7cf8bc 8b4dfc mov ecx, dword ptr [ebp - 4]
    0x7cf8bf 83e101 and ecx, 1
    0x7cf8c2 894dec mov dword ptr [ebp - 0x14], ecx
    0x7cf8c5 0f85a0000000 jne 0x7cf96b
    0x7cf8cb 2b55fc sub edx, dword ptr [ebp - 4]
    0x7cf8ce 8b4dfc mov ecx, dword ptr [ebp - 4]
    0x7cf8d1 c1f904 sar ecx, 4
    0x7cf8d4 6a3f push 0x3f
    0x7cf8d6 8955f8 mov dword ptr [ebp - 8], edx
    0x7cf8d9 49 dec ecx
    0x7cf8da 5a pop edx
    0x7cf8db 3bca cmp ecx, edx
    0x7cf8dd 894d0c mov dword ptr [ebp + 0xc], ecx
    0x7cf8e0 7605 jbe 0x7cf8e7
    0x7cf8e2 89550c mov dword ptr [ebp + 0xc], edx
    0x7cf8e5 8bca mov ecx, edx
    0x7cf8e7 035dfc add ebx, dword ptr [ebp - 4]
    0x7cf8ea 8bfb mov edi, ebx
    0x7cf8ec 895df4 mov dword ptr [ebp - 0xc], ebx
    0x7cf8ef c1ff04 sar edi, 4
    0x7cf8f2 4f dec edi
    0x7cf8f3 3bfa cmp edi, edx
    0x7cf8f5 7602 jbe 0x7cf8f9
    0x7cf8f7 8bfa mov edi, edx
    0x7cf8f9 3bcf cmp ecx, edi
    0x7cf8fb 746b je 0x7cf968
    0x7cf8fd 8b4df8 mov ecx, dword ptr [ebp - 8]
    0x7cf900 8b5104 mov edx, dword ptr [ecx + 4]
    0x7cf903 3b5108 cmp edx, dword ptr [ecx + 8]
    0x7cf906 7548 jne 0x7cf950
    0x7cf908 8b4d0c mov ecx, dword ptr [ebp + 0xc]
    0x7cf90b 83f920 cmp ecx, 0x20
    0x7cf90e 731c jae 0x7cf92c
    0x7cf910 ba00000080 mov edx, 0x80000000
    0x7cf915 d3ea shr edx, cl
    0x7cf917 8d4c0104 lea ecx, [ecx + eax + 4]
    0x7cf91b f7d2 not edx
    0x7cf91d 2154b044 and dword ptr [eax + esi*4 + 0x44], edx
    0x7cf921 fe09 dec byte ptr [ecx]
    0x7cf923 752b jne 0x7cf950
    0x7cf925 8b4d08 mov ecx, dword ptr [ebp + 8]
    0x7cf928 2111 and dword ptr [ecx], edx
    0x7cf92a eb24 jmp 0x7cf950
    0x7cf92c 83c1e0 add ecx, -0x20
    0x7cf92f ba00000080 mov edx, 0x80000000
    0x7cf934 d3ea shr edx, cl
    0x7cf936 8b4d0c mov ecx, dword ptr [ebp + 0xc]
    0x7cf939 8d4c0104 lea ecx, [ecx + eax + 4]
    0x7cf93d f7d2 not edx
    0x7cf93f 2194b0c4000000 and dword ptr [eax + esi*4 + 0xc4], edx
    0x7cf946 fe09 dec byte ptr [ecx]
    0x7cf948 7506 jne 0x7cf950
    0x7cf94a 8b4d08 mov ecx, dword ptr [ebp + 8]
    0x7cf94d 215104 and dword ptr [ecx + 4], edx
    0x7cf950 8b4df8 mov ecx, dword ptr [ebp - 8]
    0x7cf953 8b5108 mov edx, dword ptr [ecx + 8]
    0x7cf956 8b4904 mov ecx, dword ptr [ecx + 4]
    0x7cf959 894a04 mov dword ptr [edx + 4], ecx
    0x7cf95c 8b4df8 mov ecx, dword ptr [ebp - 8]
    0x7cf95f 8b5104 mov edx, dword ptr [ecx + 4]
    0x7cf962 8b4908 mov ecx, dword ptr [ecx + 8]
    0x7cf965 894a08 mov dword ptr [edx + 8], ecx
    0x7cf968 8b55f8 mov edx, dword ptr [ebp - 8]
    0x7cf96b 837dec00 cmp dword ptr [ebp - 0x14], 0
    0x7cf96f 7509 jne 0x7cf97a
    0x7cf971 397d0c cmp dword ptr [ebp + 0xc], edi
    0x7cf974 0f8489000000 je 0x7cfa03
    0x7cf97a 8b4df0 mov ecx, dword ptr [ebp - 0x10]
    0x7cf97d 8d0cf9 lea ecx, [ecx + edi*8]
    0x7cf980 8b4904 mov ecx, dword ptr [ecx + 4]
    0x7cf983 894a04 mov dword ptr [edx + 4], ecx
    0x7cf986 8b4df0 mov ecx, dword ptr [ebp - 0x10]
    0x7cf989 8d0cf9 lea ecx, [ecx + edi*8]
    0x7cf98c 894a08 mov dword ptr [edx + 8], ecx
    0x7cf98f 895104 mov dword ptr [ecx + 4], edx
    0x7cf992 8b4a04 mov ecx, dword ptr [edx + 4]
    0x7cf995 895108 mov dword ptr [ecx + 8], edx
    0x7cf998 8b4a04 mov ecx, dword ptr [edx + 4]
    0x7cf99b 3b4a08 cmp ecx, dword ptr [edx + 8]
    0x7cf99e 7563 jne 0x7cfa03
    0x7cf9a0 8a4c0704 mov cl, byte ptr [edi + eax + 4]
    0x7cf9a4 83ff20 cmp edi, 0x20
    0x7cf9a7 884d0f mov byte ptr [ebp + 0xf], cl
    0x7cf9aa fec1 inc cl
    0x7cf9ac 884c0704 mov byte ptr [edi + eax + 4], cl
    0x7cf9b0 7325 jae 0x7cf9d7
    0x7cf9b2 807d0f00 cmp byte ptr [ebp + 0xf], 0
    0x7cf9b6 750e jne 0x7cf9c6
    0x7cf9b8 bb00000080 mov ebx, 0x80000000
    0x7cf9bd 8bcf mov ecx, edi
    0x7cf9bf d3eb shr ebx, cl
    0x7cf9c1 8b4d08 mov ecx, dword ptr [ebp + 8]
    0x7cf9c4 0919 or dword ptr [ecx], ebx
    0x7cf9c6 bb00000080 mov ebx, 0x80000000
    0x7cf9cb 8bcf mov ecx, edi
    0x7cf9cd d3eb shr ebx, cl
    0x7cf9cf 8d44b044 lea eax, [eax + esi*4 + 0x44]
    0x7cf9d3 0918 or dword ptr [eax], ebx
    0x7cf9d5 eb29 jmp 0x7cfa00
    0x7cf9d7 807d0f00 cmp byte ptr [ebp + 0xf], 0
    0x7cf9db 7510 jne 0x7cf9ed
    0x7cf9dd 8d4fe0 lea ecx, [edi - 0x20]
    0x7cf9e0 bb00000080 mov ebx, 0x80000000
    0x7cf9e5 d3eb shr ebx, cl
    0x7cf9e7 8b4d08 mov ecx, dword ptr [ebp + 8]
    0x7cf9ea 095904 or dword ptr [ecx + 4], ebx
    0x7cf9ed 8d4fe0 lea ecx, [edi - 0x20]
    0x7cf9f0 bf00000080 mov edi, 0x80000000
    0x7cf9f5 d3ef shr edi, cl
    0x7cf9f7 8d84b0c4000000 lea eax, [eax + esi*4 + 0xc4]
    0x7cf9fe 0938 or dword ptr [eax], edi
    0x7cfa00 8b5df4 mov ebx, dword ptr [ebp - 0xc]
    0x7cfa03 8b45f0 mov eax, dword ptr [ebp - 0x10]
    0x7cfa06 891a mov dword ptr [edx], ebx
    0x7cfa08 895c13fc mov dword ptr [ebx + edx - 4], ebx
    0x7cfa0c ff08 dec dword ptr [eax]
    0x7cfa0e 0f85fa000000 jne 0x7cfb0e
    0x7cfa14 a1908bb700 mov eax, dword ptr [0xb78b90]
    0x7cfa19 85c0 test eax, eax
    0x7cfa1b 0f84df000000 je 0x7cfb00
    0x7cfa21 8b0d888bb700 mov ecx, dword ptr [0xb78b88]
    0x7cfa27 8b3d90127e00 mov edi, dword ptr [0x7e1290]
    0x7cfa2d c1e10f shl ecx, 0xf
    0x7cfa30 03480c add ecx, dword ptr [eax + 0xc]
    0x7cfa33 bb00800000 mov ebx, 0x8000
    0x7cfa38 6800400000 push 0x4000
    0x7cfa3d 53 push ebx
    0x7cfa3e 51 push ecx
    0x7cfa3f ffd7 call edi
    0x7cfa41 8b0d888bb700 mov ecx, dword ptr [0xb78b88]
    0x7cfa47 a1908bb700 mov eax, dword ptr [0xb78b90]
    0x7cfa4c ba00000080 mov edx, 0x80000000
    0x7cfa51 d3ea shr edx, cl
    0x7cfa53 095008 or dword ptr [eax + 8], edx
    0x7cfa56 a1908bb700 mov eax, dword ptr [0xb78b90]
    0x7cfa5b 8b0d888bb700 mov ecx, dword ptr [0xb78b88]
    0x7cfa61 8b4010 mov eax, dword ptr [eax + 0x10]
    0x7cfa64 83a488c400000000 and dword ptr [eax + ecx*4 + 0xc4], 0
    0x7cfa6c a1908bb700 mov eax, dword ptr [0xb78b90]
    0x7cfa71 8b4010 mov eax, dword ptr [eax + 0x10]
    0x7cfa74 fe4843 dec byte ptr [eax + 0x43]
    0x7cfa77 a1908bb700 mov eax, dword ptr [0xb78b90]
    0x7cfa7c 8b4810 mov ecx, dword ptr [eax + 0x10]
    0x7cfa7f 80794300 cmp byte ptr [ecx + 0x43], 0
    0x7cfa83 7509 jne 0x7cfa8e
    0x7cfa85 836004fe and dword ptr [eax + 4], 0xfffffffe
    0x7cfa89 a1908bb700 mov eax, dword ptr [0xb78b90]
    0x7cfa8e 837808ff cmp dword ptr [eax + 8], -1
    0x7cfa92 756c jne 0x7cfb00
    0x7cfa94 53 push ebx
    0x7cfa95 6a00 push 0
    0x7cfa97 ff700c push dword ptr [eax + 0xc]
    0x7cfa9a ffd7 call edi
    0x7cfa9c a1908bb700 mov eax, dword ptr [0xb78b90]
    0x7cfaa1 ff7010 push dword ptr [eax + 0x10]
    0x7cfaa4 6a00 push 0
    0x7cfaa6 ff359c8bb700 push dword ptr [0xb78b9c]
    0x7cfaac ff157c127e00 call dword ptr [0x7e127c]
    0x7cfab2 a1948bb700 mov eax, dword ptr [0xb78b94]
    0x7cfab7 8b15988bb700 mov edx, dword ptr [0xb78b98]
    0x7cfabd 8d0480 lea eax, [eax + eax*4]
    0x7cfac0 c1e002 shl eax, 2
    0x7cfac3 8bc8 mov ecx, eax
    0x7cfac5 a1908bb700 mov eax, dword ptr [0xb78b90]
    0x7cfaca 2bc8 sub ecx, eax
    0x7cfacc 8d4c11ec lea ecx, [ecx + edx - 0x14]
    0x7cfad0 51 push ecx
    0x7cfad1 8d4814 lea ecx, [eax + 0x14]
    0x7cfad4 51 push ecx
    0x7cfad5 50 push eax
    0x7cfad6 e8b5a5ffff call 0x7ca090
    0x7cfadb 8b4508 mov eax, dword ptr [ebp + 8]
    0x7cfade 83c40c add esp, 0xc
    0x7cfae1 ff0d948bb700 dec dword ptr [0xb78b94]
    0x7cfae7 3b05908bb700 cmp eax, dword ptr [0xb78b90]
    0x7cfaed 7603 jbe 0x7cfaf2
    0x7cfaef 83e814 sub eax, 0x14
    0x7cfaf2 8b0d988bb700 mov ecx, dword ptr [0xb78b98]
    0x7cfaf8 890d8c8bb700 mov dword ptr [0xb78b8c], ecx
    0x7cfafe eb03 jmp 0x7cfb03
    0x7cfb00 8b4508 mov eax, dword ptr [ebp + 8]
    0x7cfb03 a3908bb700 mov dword ptr [0xb78b90], eax
    0x7cfb08 8935888bb700 mov dword ptr [0xb78b88], esi
    0x7cfb0e 5f pop edi
    0x7cfb0f 5e pop esi
    0x7cfb10 5b pop ebx
    0x7cfb11 c9 leave 
    0x7cfb12 c3 ret 
- writer 0x7cfebc (inc), declared range 0x7cfe1b..0x7cfecc: first ret @ 0x7cfe1b L1368640, last ret @ 0x7cfecc L1368693, total 54 insns, writer position 48, bytes ff05948bb700
  full body:
    0x7cfe1b c3 ret 
    0x7cfe1c a1948bb700 mov eax, dword ptr [0xb78b94]
    0x7cfe21 8b0d848bb700 mov ecx, dword ptr [0xb78b84]
    0x7cfe27 56 push esi
    0x7cfe28 57 push edi
    0x7cfe29 33ff xor edi, edi
    0x7cfe2b 3bc1 cmp eax, ecx
    0x7cfe2d 7530 jne 0x7cfe5f
    0x7cfe2f 8d448950 lea eax, [ecx + ecx*4 + 0x50]
    0x7cfe33 c1e002 shl eax, 2
    0x7cfe36 50 push eax
    0x7cfe37 ff35988bb700 push dword ptr [0xb78b98]
    0x7cfe3d 57 push edi
    0x7cfe3e ff359c8bb700 push dword ptr [0xb78b9c]
    0x7cfe44 ff15a4127e00 call dword ptr [0x7e12a4]
    0x7cfe4a 3bc7 cmp eax, edi
    0x7cfe4c 7461 je 0x7cfeaf
    0x7cfe4e 8305848bb70010 add dword ptr [0xb78b84], 0x10
    0x7cfe55 a3988bb700 mov dword ptr [0xb78b98], eax
    0x7cfe5a a1948bb700 mov eax, dword ptr [0xb78b94]
    0x7cfe5f 8b0d988bb700 mov ecx, dword ptr [0xb78b98]
    0x7cfe65 68c4410000 push 0x41c4
    0x7cfe6a 6a08 push 8
    0x7cfe6c 8d0480 lea eax, [eax + eax*4]
    0x7cfe6f ff359c8bb700 push dword ptr [0xb78b9c]
    0x7cfe75 8d3481 lea esi, [ecx + eax*4]
    0x7cfe78 ff1578127e00 call dword ptr [0x7e1278]
    0x7cfe7e 3bc7 cmp eax, edi
    0x7cfe80 894610 mov dword ptr [esi + 0x10], eax
    0x7cfe83 742a je 0x7cfeaf
    0x7cfe85 6a04 push 4
    0x7cfe87 6800200000 push 0x2000
    0x7cfe8c 6800001000 push 0x100000
    0x7cfe91 57 push edi
    0x7cfe92 ff1594127e00 call dword ptr [0x7e1294]
    0x7cfe98 3bc7 cmp eax, edi
    0x7cfe9a 89460c mov dword ptr [esi + 0xc], eax
    0x7cfe9d 7514 jne 0x7cfeb3
    0x7cfe9f ff7610 push dword ptr [esi + 0x10]
    0x7cfea2 57 push edi
    0x7cfea3 ff359c8bb700 push dword ptr [0xb78b9c]
    0x7cfea9 ff157c127e00 call dword ptr [0x7e127c]
    0x7cfeaf 33c0 xor eax, eax
    0x7cfeb1 eb17 jmp 0x7cfeca
    0x7cfeb3 834e08ff or dword ptr [esi + 8], 0xffffffff
    0x7cfeb7 893e mov dword ptr [esi], edi
    0x7cfeb9 897e04 mov dword ptr [esi + 4], edi
    0x7cfebc ff05948bb700 inc dword ptr [0xb78b94]
    0x7cfec2 8b4610 mov eax, dword ptr [esi + 0x10]
    0x7cfec5 8308ff or dword ptr [eax], 0xffffffff
    0x7cfec8 8bc6 mov eax, esi
    0x7cfeca 5f pop edi
    0x7cfecb 5e pop esi
    0x7cfecc c3 ret 
- writer 0x7d0381 (dec), declared range 0x7d02bd..0x7d038e: first ret @ 0x7d02bd L1369037, last ret @ 0x7d038e L1369090, total 54 insns, writer position 52, bytes ff0d948bb700
  full body:
    0x7d02bd c3 ret 
    0x7d02be a1908bb700 mov eax, dword ptr [0xb78b90]
    0x7d02c3 85c0 test eax, eax
    0x7d02c5 0f84c3000000 je 0x7d038e
    0x7d02cb 8b0d888bb700 mov ecx, dword ptr [0xb78b88]
    0x7d02d1 6800400000 push 0x4000
    0x7d02d6 c1e10f shl ecx, 0xf
    0x7d02d9 03480c add ecx, dword ptr [eax + 0xc]
    0x7d02dc 6800800000 push 0x8000
    0x7d02e1 51 push ecx
    0x7d02e2 ff1590127e00 call dword ptr [0x7e1290]
    0x7d02e8 8b0d888bb700 mov ecx, dword ptr [0xb78b88]
    0x7d02ee a1908bb700 mov eax, dword ptr [0xb78b90]
    0x7d02f3 ba00000080 mov edx, 0x80000000
    0x7d02f8 d3ea shr edx, cl
    0x7d02fa 095008 or dword ptr [eax + 8], edx
    0x7d02fd a1908bb700 mov eax, dword ptr [0xb78b90]
    0x7d0302 8b0d888bb700 mov ecx, dword ptr [0xb78b88]
    0x7d0308 8b4010 mov eax, dword ptr [eax + 0x10]
    0x7d030b 83a488c400000000 and dword ptr [eax + ecx*4 + 0xc4], 0
    0x7d0313 a1908bb700 mov eax, dword ptr [0xb78b90]
    0x7d0318 8b4010 mov eax, dword ptr [eax + 0x10]
    0x7d031b fe4843 dec byte ptr [eax + 0x43]
    0x7d031e a1908bb700 mov eax, dword ptr [0xb78b90]
    0x7d0323 8b4810 mov ecx, dword ptr [eax + 0x10]
    0x7d0326 80794300 cmp byte ptr [ecx + 0x43], 0
    0x7d032a 7509 jne 0x7d0335
    0x7d032c 836004fe and dword ptr [eax + 4], 0xfffffffe
    0x7d0330 a1908bb700 mov eax, dword ptr [0xb78b90]
    0x7d0335 837808ff cmp dword ptr [eax + 8], -1
    0x7d0339 754c jne 0x7d0387
    0x7d033b 833d948bb70001 cmp dword ptr [0xb78b94], 1
    0x7d0342 7e43 jle 0x7d0387
    0x7d0344 ff7010 push dword ptr [eax + 0x10]
    0x7d0347 6a00 push 0
    0x7d0349 ff359c8bb700 push dword ptr [0xb78b9c]
    0x7d034f ff157c127e00 call dword ptr [0x7e127c]
    0x7d0355 a1948bb700 mov eax, dword ptr [0xb78b94]
    0x7d035a 8b15988bb700 mov edx, dword ptr [0xb78b98]
    0x7d0360 8d0480 lea eax, [eax + eax*4]
    0x7d0363 c1e002 shl eax, 2
    0x7d0366 8bc8 mov ecx, eax
    0x7d0368 a1908bb700 mov eax, dword ptr [0xb78b90]
    0x7d036d 2bc8 sub ecx, eax
    0x7d036f 8d4c11ec lea ecx, [ecx + edx - 0x14]
    0x7d0373 51 push ecx
    0x7d0374 8d4814 lea ecx, [eax + 0x14]
    0x7d0377 51 push ecx
    0x7d0378 50 push eax
    0x7d0379 e8129dffff call 0x7ca090
    0x7d037e 83c40c add esp, 0xc
    0x7d0381 ff0d948bb700 dec dword ptr [0xb78b94]
    0x7d0387 8325908bb70000 and dword ptr [0xb78b90], 0
    0x7d038e c3 ret 

## 3. Direct calls into writer bodies (real entries and all interior targets)

- body 0x7cf79b..0x7cf7bc (and, writer 0x7cf7a3): 0 direct call hits, targets none; 0 direct jmp hits targets none
  ZERO direct calls into this body; possible indirect call via function pointer or jump table. NOT evidence of unused code.
- body 0x7cf7e7..0x7cfb12 (dec, writer 0x7cfae1): 3 direct call hits, targets 0x7cf7e8; 0 direct jmp hits targets none
  CALL @ 0x7c9406 bytes=e8dd630000 -> 0x7cf7e8, ret-bounded caller 0x7c93e8..0x7c9416, corpus line 1358412
    context -20..+20:
       0x7c93de 4e dec esi
       0x7c93df 33d2 xor edx, edx
       0x7c93e1 8bc6 mov eax, esi
       0x7c93e3 5e pop esi
       0x7c93e4 5b pop ebx
       0x7c93e5 c21000 ret 0x10
       0x7c93e8 56 push esi
       0x7c93e9 8b742408 mov esi, dword ptr [esp + 8]
       0x7c93ed 85f6 test esi, esi
       0x7c93ef 743d je 0x7c942e
       0x7c93f1 6a09 push 9
       0x7c93f3 e8fd450000 call 0x7cd9f5
       0x7c93f8 56 push esi
       0x7c93f9 e8bf630000 call 0x7cf7bd
       0x7c93fe 59 pop ecx
       0x7c93ff 85c0 test eax, eax
       0x7c9401 59 pop ecx
       0x7c9402 7413 je 0x7c9417
       0x7c9404 56 push esi
       0x7c9405 50 push eax
    >> 0x7c9406 e8dd630000 call 0x7cf7e8
       0x7c940b 6a09 push 9
       0x7c940d e844460000 call 0x7cda56
       0x7c9412 83c40c add esp, 0xc
       0x7c9415 5e pop esi
       0x7c9416 c3 ret 
       0x7c9417 6a09 push 9
       0x7c9419 e838460000 call 0x7cda56
       0x7c941e 59 pop ecx
       0x7c941f 56 push esi
       0x7c9420 6a00 push 0
       0x7c9422 ff359c8bb700 push dword ptr [0xb78b9c]
       0x7c9428 ff157c127e00 call dword ptr [0x7e127c]
       0x7c942e 5e pop esi
       0x7c942f c3 ret 
       0x7c9430 ff35c482b700 push dword ptr [0xb782c4]
       0x7c9436 ff742408 push dword ptr [esp + 8]
       0x7c943a e803000000 call 0x7c9442
       0x7c943f 59 pop ecx
       0x7c9440 59 pop ecx
       0x7c9441 c3 ret 
  CALL @ 0x7d0fd8 bytes=e80be8ffff -> 0x7cf7e8, ret-bounded caller 0x7d0f45..0x7d107c, corpus line 1370185
    context -20..+20:
       0x7d0faf 7404 je 0x7d0fb5
       0x7d0fb1 8bfb mov edi, ebx
       0x7d0fb3 eb2b jmp 0x7d0fe0
       0x7d0fb5 56 push esi
       0x7d0fb6 e858ebffff call 0x7cfb13
       0x7d0fbb 8bf8 mov edi, eax
       0x7d0fbd 59 pop ecx
       0x7d0fbe 85ff test edi, edi
       0x7d0fc0 7422 je 0x7d0fe4
       0x7d0fc2 8b43fc mov eax, dword ptr [ebx - 4]
       0x7d0fc5 48 dec eax
       0x7d0fc6 3bc6 cmp eax, esi
       0x7d0fc8 7202 jb 0x7d0fcc
       0x7d0fca 8bc6 mov eax, esi
       0x7d0fcc 50 push eax
       0x7d0fcd 53 push ebx
       0x7d0fce 57 push edi
       0x7d0fcf e84cfaffff call 0x7d0a20
       0x7d0fd4 53 push ebx
       0x7d0fd5 ff750c push dword ptr [ebp + 0xc]
    >> 0x7d0fd8 e80be8ffff call 0x7cf7e8
       0x7d0fdd 83c414 add esp, 0x14
       0x7d0fe0 85ff test edi, edi
       0x7d0fe2 7540 jne 0x7d1024
       0x7d0fe4 85f6 test esi, esi
       0x7d0fe6 7503 jne 0x7d0feb
       0x7d0fe8 6a01 push 1
       0x7d0fea 5e pop esi
       0x7d0feb 83c60f add esi, 0xf
       0x7d0fee 83e6f0 and esi, 0xfffffff0
       0x7d0ff1 56 push esi
       0x7d0ff2 6a00 push 0
       0x7d0ff4 ff359c8bb700 push dword ptr [0xb78b9c]
       0x7d0ffa ff1578127e00 call dword ptr [0x7e1278]
       0x7d1000 8bf8 mov edi, eax
       0x7d1002 85ff test edi, edi
       0x7d1004 741e je 0x7d1024
       0x7d1006 8b43fc mov eax, dword ptr [ebx - 4]
       0x7d1009 48 dec eax
       0x7d100a 3bc6 cmp eax, esi
       0x7d100c 7202 jb 0x7d1010
  CALL @ 0x7d101c bytes=e8c7e7ffff -> 0x7cf7e8, ret-bounded caller 0x7d0f45..0x7d107c, corpus line 1370213
    context -20..+20:
       0x7d0feb 83c60f add esi, 0xf
       0x7d0fee 83e6f0 and esi, 0xfffffff0
       0x7d0ff1 56 push esi
       0x7d0ff2 6a00 push 0
       0x7d0ff4 ff359c8bb700 push dword ptr [0xb78b9c]
       0x7d0ffa ff1578127e00 call dword ptr [0x7e1278]
       0x7d1000 8bf8 mov edi, eax
       0x7d1002 85ff test edi, edi
       0x7d1004 741e je 0x7d1024
       0x7d1006 8b43fc mov eax, dword ptr [ebx - 4]
       0x7d1009 48 dec eax
       0x7d100a 3bc6 cmp eax, esi
       0x7d100c 7202 jb 0x7d1010
       0x7d100e 8bc6 mov eax, esi
       0x7d1010 50 push eax
       0x7d1011 53 push ebx
       0x7d1012 57 push edi
       0x7d1013 e808faffff call 0x7d0a20
       0x7d1018 53 push ebx
       0x7d1019 ff750c push dword ptr [ebp + 0xc]
    >> 0x7d101c e8c7e7ffff call 0x7cf7e8
       0x7d1021 83c414 add esp, 0x14
       0x7d1024 6a09 push 9
       0x7d1026 e82bcaffff call 0x7cda56
       0x7d102b 59 pop ecx
       0x7d102c eb27 jmp 0x7d1055
       0x7d102e 6a09 push 9
       0x7d1030 e821caffff call 0x7cda56
       0x7d1035 85f6 test esi, esi
       0x7d1037 59 pop ecx
       0x7d1038 7503 jne 0x7d103d
       0x7d103a 6a01 push 1
       0x7d103c 5e pop esi
       0x7d103d 83c60f add esi, 0xf
       0x7d1040 83e6f0 and esi, 0xfffffff0
       0x7d1043 56 push esi
       0x7d1044 53 push ebx
       0x7d1045 6a00 push 0
       0x7d1047 ff359c8bb700 push dword ptr [0xb78b9c]
       0x7d104d ff15a4127e00 call dword ptr [0x7e12a4]
       0x7d1053 8bf8 mov edi, eax
- body 0x7cfe1b..0x7cfecc (inc, writer 0x7cfebc): 1 direct call hits, targets 0x7cfe1c; 0 direct jmp hits targets none
  CALL @ 0x7cfbdf bytes=e838020000 -> 0x7cfe1c, ret-bounded caller 0x7cfb13..0x7cfe1b, corpus line 1368446
    context -20..+20:
       0x7cfbad 7559 jne 0x7cfc08
       0x7cfbaf 3b5dfc cmp ebx, dword ptr [ebp - 4]
       0x7cfbb2 7311 jae 0x7cfbc5
       0x7cfbb4 837b0800 cmp dword ptr [ebx + 8], 0
       0x7cfbb8 7508 jne 0x7cfbc2
       0x7cfbba 83c314 add ebx, 0x14
       0x7cfbbd 895d08 mov dword ptr [ebp + 8], ebx
       0x7cfbc0 ebed jmp 0x7cfbaf
       0x7cfbc2 3b5dfc cmp ebx, dword ptr [ebp - 4]
       0x7cfbc5 7526 jne 0x7cfbed
       0x7cfbc7 8bda mov ebx, edx
       0x7cfbc9 3bd8 cmp ebx, eax
       0x7cfbcb 895d08 mov dword ptr [ebp + 8], ebx
       0x7cfbce 730d jae 0x7cfbdd
       0x7cfbd0 837b0800 cmp dword ptr [ebx + 8], 0
       0x7cfbd4 7505 jne 0x7cfbdb
       0x7cfbd6 83c314 add ebx, 0x14
       0x7cfbd9 ebee jmp 0x7cfbc9
       0x7cfbdb 3bd8 cmp ebx, eax
       0x7cfbdd 750e jne 0x7cfbed
    >> 0x7cfbdf e838020000 call 0x7cfe1c
       0x7cfbe4 8bd8 mov ebx, eax
       0x7cfbe6 85db test ebx, ebx
       0x7cfbe8 895d08 mov dword ptr [ebp + 8], ebx
       0x7cfbeb 7414 je 0x7cfc01
       0x7cfbed 53 push ebx
       0x7cfbee e8da020000 call 0x7cfecd
       0x7cfbf3 59 pop ecx
       0x7cfbf4 8b4b10 mov ecx, dword ptr [ebx + 0x10]
       0x7cfbf7 8901 mov dword ptr [ecx], eax
       0x7cfbf9 8b4310 mov eax, dword ptr [ebx + 0x10]
       0x7cfbfc 8338ff cmp dword ptr [eax], -1
       0x7cfbff 7507 jne 0x7cfc08
       0x7cfc01 33c0 xor eax, eax
       0x7cfc03 e90f020000 jmp 0x7cfe17
       0x7cfc08 891d8c8bb700 mov dword ptr [0xb78b8c], ebx
       0x7cfc0e 8b4310 mov eax, dword ptr [ebx + 0x10]
       0x7cfc11 8b10 mov edx, dword ptr [eax]
       0x7cfc13 83faff cmp edx, -1
       0x7cfc16 8955fc mov dword ptr [ebp - 4], edx
       0x7cfc19 7414 je 0x7cfc2f
- body 0x7d02bd..0x7d038e (dec, writer 0x7d0381): 0 direct call hits, targets none; 0 direct jmp hits targets none
  ZERO direct calls into this body; possible indirect call via function pointer or jump table. NOT evidence of unused code.

## 4. Pre/post-12 field and free-call analysis per direct caller

- CALLER 0x7c9406 -> body dec (writer 0x7cfae1)
  BEFORE-12:
    0x7c93ed 85f6 test esi, esi
    0x7c93ef 743d je 0x7c942e
    0x7c93f1 6a09 push 9
    0x7c93f3 e8fd450000 call 0x7cd9f5
    0x7c93f8 56 push esi
    0x7c93f9 e8bf630000 call 0x7cf7bd
    0x7c93fe 59 pop ecx
    0x7c93ff 85c0 test eax, eax
    0x7c9401 59 pop ecx
    0x7c9402 7413 je 0x7c9417
    0x7c9404 56 push esi
    0x7c9405 50 push eax
  AFTER-12:
    0x7c940b 6a09 push 9
    0x7c940d e844460000 call 0x7cda56
    0x7c9412 83c40c add esp, 0xc
    0x7c9415 5e pop esi
    0x7c9416 c3 ret 
    0x7c9417 6a09 push 9
    0x7c9419 e838460000 call 0x7cda56
    0x7c941e 59 pop ecx
    0x7c941f 56 push esi
    0x7c9420 6a00 push 0
    0x7c9422 ff359c8bb700 push dword ptr [0xb78b9c]
    0x7c9428 ff157c127e00 call dword ptr [0x7e127c]
  (judgement in section 6)
- CALLER 0x7d0fd8 -> body dec (writer 0x7cfae1)
  BEFORE-12:
    0x7d0fc0 7422 je 0x7d0fe4
    0x7d0fc2 8b43fc mov eax, dword ptr [ebx - 4]
    0x7d0fc5 48 dec eax
    0x7d0fc6 3bc6 cmp eax, esi
    0x7d0fc8 7202 jb 0x7d0fcc
    0x7d0fca 8bc6 mov eax, esi
    0x7d0fcc 50 push eax
    0x7d0fcd 53 push ebx
    0x7d0fce 57 push edi
    0x7d0fcf e84cfaffff call 0x7d0a20
    0x7d0fd4 53 push ebx
    0x7d0fd5 ff750c push dword ptr [ebp + 0xc] [plus_0xc]
  AFTER-12:
    0x7d0fdd 83c414 add esp, 0x14
    0x7d0fe0 85ff test edi, edi
    0x7d0fe2 7540 jne 0x7d1024
    0x7d0fe4 85f6 test esi, esi
    0x7d0fe6 7503 jne 0x7d0feb
    0x7d0fe8 6a01 push 1
    0x7d0fea 5e pop esi
    0x7d0feb 83c60f add esi, 0xf
    0x7d0fee 83e6f0 and esi, 0xfffffff0
    0x7d0ff1 56 push esi
    0x7d0ff2 6a00 push 0
    0x7d0ff4 ff359c8bb700 push dword ptr [0xb78b9c]
  (judgement in section 6)
- CALLER 0x7d101c -> body dec (writer 0x7cfae1)
  BEFORE-12:
    0x7d1004 741e je 0x7d1024
    0x7d1006 8b43fc mov eax, dword ptr [ebx - 4]
    0x7d1009 48 dec eax
    0x7d100a 3bc6 cmp eax, esi
    0x7d100c 7202 jb 0x7d1010
    0x7d100e 8bc6 mov eax, esi
    0x7d1010 50 push eax
    0x7d1011 53 push ebx
    0x7d1012 57 push edi
    0x7d1013 e808faffff call 0x7d0a20
    0x7d1018 53 push ebx
    0x7d1019 ff750c push dword ptr [ebp + 0xc] [plus_0xc]
  AFTER-12:
    0x7d1021 83c414 add esp, 0x14
    0x7d1024 6a09 push 9
    0x7d1026 e82bcaffff call 0x7cda56
    0x7d102b 59 pop ecx
    0x7d102c eb27 jmp 0x7d1055
    0x7d102e 6a09 push 9
    0x7d1030 e821caffff call 0x7cda56
    0x7d1035 85f6 test esi, esi
    0x7d1037 59 pop ecx
    0x7d1038 7503 jne 0x7d103d
    0x7d103a 6a01 push 1
    0x7d103c 5e pop esi
  (judgement in section 6)
- CALLER 0x7cfbdf -> body inc (writer 0x7cfebc)
  BEFORE-12:
    0x7cfbc2 3b5dfc cmp ebx, dword ptr [ebp - 4]
    0x7cfbc5 7526 jne 0x7cfbed
    0x7cfbc7 8bda mov ebx, edx
    0x7cfbc9 3bd8 cmp ebx, eax
    0x7cfbcb 895d08 mov dword ptr [ebp + 8], ebx
    0x7cfbce 730d jae 0x7cfbdd
    0x7cfbd0 837b0800 cmp dword ptr [ebx + 8], 0
    0x7cfbd4 7505 jne 0x7cfbdb
    0x7cfbd6 83c314 add ebx, 0x14
    0x7cfbd9 ebee jmp 0x7cfbc9
    0x7cfbdb 3bd8 cmp ebx, eax
    0x7cfbdd 750e jne 0x7cfbed
  AFTER-12:
    0x7cfbe4 8bd8 mov ebx, eax
    0x7cfbe6 85db test ebx, ebx
    0x7cfbe8 895d08 mov dword ptr [ebp + 8], ebx
    0x7cfbeb 7414 je 0x7cfc01
    0x7cfbed 53 push ebx
    0x7cfbee e8da020000 call 0x7cfecd
    0x7cfbf3 59 pop ecx
    0x7cfbf4 8b4b10 mov ecx, dword ptr [ebx + 0x10] [plus_0x10]
    0x7cfbf7 8901 mov dword ptr [ecx], eax
    0x7cfbf9 8b4310 mov eax, dword ptr [ebx + 0x10] [plus_0x10]
    0x7cfbfc 8338ff cmp dword ptr [eax], -1
    0x7cfbff 7507 jne 0x7cfc08
  (judgement in section 6)

## 5. Positive/negative controls and raw-byte occurrence counts

- positive control 0x7cfebc: inc dword ptr [0xb78b94] ; bytes=ff05948bb700
- positive control 0x7d0381: dec dword ptr [0xb78b94] ; bytes=ff0d948bb700
- negative control 0x401000: push ebx ; bytes=53; first 16 PE bytes 5356578bf1ba00400000e8f16000008d (not a writer)
- raw ff05948bb700: 1 PE-wide occurrences
   file off 0x3cfebc -> VA 0x7cfebc: inc dword ptr [0xb78b94] ; bytes=ff05948bb700
- raw ff0d948bb700: 2 PE-wide occurrences
   file off 0x3cfae1 -> VA 0x7cfae1: dec dword ptr [0xb78b94] ; bytes=ff0d948bb700
   file off 0x3d0381 -> VA 0x7d0381: dec dword ptr [0xb78b94] ; bytes=ff0d948bb700
- raw 8325948bb70000: 1 PE-wide occurrences
   file off 0x3cf7a3 -> VA 0x7cf7a3: and dword ptr [0xb78b94], 0 ; bytes=8325948bb70000
- TSV decode references at writer 0x7cf7a3: 1
- TSV decode references at writer 0x7cfae1: 1
- TSV decode references at writer 0x7cfebc: 1
- TSV decode references at writer 0x7d0381: 1

## 6. Conclusion

- inc-body direct callers: 0x7cfbdf->0x7cfe1c
- dec-body direct callers: 0x7c9406->0x7cf7e8, 0x7d0fd8->0x7cf7e8, 0x7d101c->0x7cf7e8
- and-body direct callers: none
H1: supported if inc and dec bodies have distinct callers with pre-call array/field writes or pointer detach plus free calls.
H2: refuted if all writers share one self-check/reset caller or no field changes near calls.
H3: undetermined when direct-call evidence is absent or ambiguous. 
Final verdict: H1 (see section 9 for the decisive evidence and full justification). The preliminary H3 note below was written before the per-body deep-dive; section 8 and section 9 supersede it. Direct calls are present for the inc body (0x7cfbdf) and dec1 body (0x7c9406, 0x7d0fd8, 0x7d101c); the and body and dec2 body have zero direct calls but that is not evidence of being unused.

## 7. Reproduce

Single command: python3 /home/t628/projects/ra2-campaign-forge/_r338/cardB/forensic.py
Corpus sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Hit counts: inc-body calls=1, dec1-body calls=3, dec2-body calls=0, and-body calls=0

## 8. Deep-dive body semantics (one-pass re-extract, decisive evidence)

Inc body 0x7cfe1c..0x7cfecc, called only from 0x7cfbdf inside 0x7cfb13:
- 0x7cfe1c mov eax, dword ptr [0xb78b94] ; load count
- 0x7cfe21 mov ecx, dword ptr [0xb78b84] ; load capacity
- 0x7cfe2b cmp eax, ecx ; 0x7cfe2d jne 0x7cfe5f
- 0x7cfe2f lea eax, [ecx + ecx*4 + 0x50] ; 0x7cfe33 shl eax, 2 ; new capacity
- 0x7cfe36 push eax ; 0x7cfe37 push dword ptr [0xb78b98] ; old array base
- 0x7cfe3e push dword ptr [0xb78b9c] ; heap handle
- 0x7cfe44 call dword ptr [0x7e12a4] ; realloc/HeapReAlloc (IAT)
- 0x7cfe4e mov dword ptr [0xb78b84], 0x10 ; capacity bump
- 0x7cfe55 mov dword ptr [0xb78b98], eax ; NEW array base written
- 0x7cfe5f mov ecx, dword ptr [0xb78b98]
- 0x7cfe65 push 0x41c4 ; 0x7cfe6a push 8 ; 0x7cfe6c lea eax, [eax + eax*4]
- 0x7cfe6f push dword ptr [0xb78b9c] ; 0x7cfe75 lea esi, [ecx + eax*4] ; slot = base + count*0x14
- 0x7cfe78 call dword ptr [0x7e1278] ; HeapAlloc (IAT)
- 0x7cfe80 mov dword ptr [esi + 0x10], eax ; write slot +0x10 pointer
- 0x7cfe85 push 4 ; 0x7cfe87 push 0x2000 ; 0x7cfe8c push 0x100000
- 0x7cfe92 call dword ptr [0x7e1294] ; VirtualAlloc (IAT)
- 0x7cfe9a mov dword ptr [esi + 0xc], eax ; write slot +0xc pointer
- 0x7cfeb3 or dword ptr [esi + 8], 0xffffffff
- 0x7cfeb7 mov dword ptr [esi], edi ; 0x7cfeb9 mov dword ptr [esi + 4], edi ; zero slot fields
- 0x7cfebc inc dword ptr [0xb78b94] ; count increment last
- 0x7cfec2 mov eax, dword ptr [esi + 0x10] ; 0x7cfec5 or dword ptr [eax], 0xffffffff
- 0x7cfec8 mov eax, esi ; return pointer to new record
Interpretation: this is a record INSERT path. New 0x14-byte slot at base + count*0x14, +0xc and +0x10 fields populated by allocation, +0/+4 zeroed, count incremented only after all writes.

Dec body 0x7cf7e8..0x7cfb12, called from 0x7c9406 and 0x7d0fd8 and 0x7d101c:
- 0x7cfa14 through 0x7cfa89 repeatedly load dword ptr [0xb78b90] as an index and read pointer from [eax + 0x10], clearing bit at [eax + ecx*4 + 0xc4]
- 0x7cfa97 push dword ptr [eax + 0xc] ; 0x7cfaa1 push dword ptr [eax + 0x10] ; 0x7cfaa6 push dword ptr [0xb78b9c]
- 0x7cfab2 mov eax, dword ptr [0xb78b94] ; 0x7cfab7 mov edx, dword ptr [0xb78b98]
- 0x7cfae1 dec dword ptr [0xb78b94] ; count decrement
- 0x7cfae7 cmp eax, dword ptr [0xb78b90]
- 0x7cfaf2 mov ecx, dword ptr [0xb78b98] ; 0x7cfb03 mov dword ptr [0xb78b90], eax ; active-index write-back
Interpretation: this is a record REMOVE path. It detaches pointers from the +0xc/+0x10 array fields and passes them as free-style call arguments before the decrement.

Dec body 0x7d02be..0x7d038e, zero direct calls in the lite corpus:
- 0x7d0330 mov eax, dword ptr [0xb78b90]
- 0x7d033b cmp dword ptr [0xb78b94], 1 ; last-record guard
- 0x7d0344 push dword ptr [eax + 0x10] ; 0x7d0349 push dword ptr [0xb78b9c]
- 0x7d0355 mov eax, dword ptr [0xb78b94] ; 0x7d035a mov edx, dword ptr [0xb78b98]
- 0x7d0381 dec dword ptr [0xb78b94]
- 0x7d0387 and dword ptr [0xb78b90], 0 ; reset active index
Interpretation: structurally identical remove path with last-record guard; its caller is indirect or resolves through an inlined/thunk entry not visible as a direct E8 to 0x7d02be.

And body 0x7cf79c..0x7cf7bc:
- 0x7cf79c and dword ptr [0xb78b90], 0 ; 0x7cf7a3 and dword ptr [0xb78b94], 0
- 0x7cf7ac mov dword ptr [0xb78b8c], eax ; 0x7cf7b1 mov dword ptr [0xb78b84], 0x10
- 0x7cf7bc ret
Interpretation: reset contract, not insert/remove. Zero direct calls: indirect only.

Caller-of-caller chain:
- inc body 0x7cfe1c called from 0x7cfbdf, inside 0x7cfb13, whose own callers are 0x7c9484, 0x7d0fb6, 0x7d33ab.
- dec body 0x7cf7e8 called from 0x7c9406, 0x7d0fd8, 0x7d101c.
- 0x7cfb13 is also called from 0x7d0fb6, adjacent to 0x7d0fd8 dec call, so a higher-level add/remove sequence shares a parent but dispatches to different writers.

Section 4 judgments:
- caller 0x7cfbdf (inc): BEFORE-12 walks 0x14-byte slots via add ebx,0x14 and tests slot +8; AFTER-12 writes [ebx+0x10] into [ecx] and sets global cursor 0xb78b8c. INSERT side.
- caller 0x7c9406 (dec): AFTER-12 has no field writes; it pushes [0xb78b9c] to an IAT call at [0x7e127c] on the failure branch. REMOVE/failure-release side, weak evidence.
- callers 0x7d0fd8 and 0x7d101c (dec): BEFORE-12 loads [ebx-4] count, calls 0x7d0a20 (copy), and pushes [ebp+0xc]; AFTER-12 allocates size-aligned buffer via IAT [0x7e1278] and pushes [0xb78b9c]. REMOVE/rebuild side with allocation, mixed evidence.

## 9. Final verdict

H1 SUPPORTED with qualification. Decisive observation: the increment writer sits inside a body that allocates a new 0x14-byte slot, writes [0xb78b98] base and slot +0xc/+0x10, zeroes +0/+4, and only then increments 0xb78b94. The decrement writer at 0x7cfae1 sits inside a body that loads [0xb78b90], clears bit at [base + index*4 + 0xc4], pushes +0xc/+0x10 pointers and heap handle, then decrements and writes back [0xb78b90]. These are distinct, semantically opposite call chains. This is exactly the discriminating observation required by the card: inc side performs field writes before count change; dec side performs pointer detach before count change. The 0x7d0381 dec body has the same structure but zero direct callers in the lite corpus, and the and body is a pure reset with zero direct callers.

H2 NOT SUPPORTED: the writers are not all reached from a single self-check/reset path; the reset body 0x7cf79c has no direct callers and only zeros the globals.

H3 remains for two sub-questions only: which exact higher-level API calls 0x7d02be and 0x7cf79c (indirect call sites not resolved in the lite corpus), and whether IAT slots 0x7e12a4, 0x7e1278, 0x7e1294, 0x7e127c, 0x7e12a4 map to realloc, HeapAlloc, VirtualAlloc, HeapFree respectively (import table not resolved in this pass).

Unresolved explanations not eliminated: (a) the 0x7cfae1 decrement could be a remove from a lookup index rather than the 0x14 array proper; the [base + index*4 + 0xc4] bit-clear suggests a secondary sparse structure; (b) 0x7d0381 could be a distinct remove path used only via virtual dispatch; (c) IAT function identities are inferred from argument shapes, not confirmed from the import directory.

No gamemd.exe was launched. No .text detail disassembly of the full section was performed. All positive and negative controls passed: 0x7cfebc decodes to inc dword ptr [0xb78b94] bytes ff05948bb700; 0x7d0381 decodes to dec dword ptr [0xb78b94] bytes ff0d948bb700; 0x401000 decodes to push ebx and its first 16 bytes contain no writer pattern. PE-wide raw counts: inc pattern 1, dec pattern 2 (both decoded to the two known dec writers), and pattern 1. No unaccounted raw hits.

Reproduce: python3 /home/t628/projects/ra2-campaign-forge/_r338/cardB/forensic.py
Corpus sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Hit counts: direct calls into inc body=1 (0x7cfbdf); into dec body 0x7cf7e8=3 (0x7c9406, 0x7d0fd8, 0x7d101c); into dec body 0x7d02be=0; into and body 0x7cf79c=0.
Final conclusion: H1.
