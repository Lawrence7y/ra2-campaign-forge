[0] card_exists True out /home/t628/projects/ra2-campaign-forge/_r415/S415-R415-B/EVIDENCE.md
[1] file_size 4825360 sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 expect 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 MATCH
[1] ImageBase 0x400000 mapping VA->off = raw+(VA-ImageBase-RVA)
[1] section .text RVA 0x1000 raw 0x1000 rawsize 0x3e0000 vsz 0x3df38d
[1] section .rdata RVA 0x3e1000 raw 0x3e1000 rawsize 0x31000 vsz 0x30074
[1] section .data RVA 0x412000 raw 0x412000 rawsize 0x6c000 vsz 0x367be4
[1] section .rsrc RVA 0x77a000 raw 0x47e000 rawsize 0x19000 vsz 0x18128
[1] section .detour RVA 0x793000 raw 0x497000 rawsize 0x3000 vsz 0x2718
[1] .text RVA 0x1000 raw 0x1000 size 0x3e0000 sha256 c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738 expect c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738 MATCH
[1] .text VA range [0x401000,0x7e1000)
[2] === .text refs to BASE/END ===
[2] target 0xb78bc0 LE32 raw hits 10 hit-VA ['0x7c9714', '0x7c971f', '0x7c9741', '0x7c975d', '0x7c9762', '0x7c97aa', '0x7c97b8', '0x7c97c1', '0x7cbe57', '0x7cbe7a']
[2] HIT hitVA=0x7c9714 insnVA=0x7c9712 raw=af270000ff35c08bb700e8607900008b asm=push dword ptr [0xb78bc0]
[2] HIT hitVA=0x7c9714 insnVA=0x7c9713 raw=af270000ff35c08bb700e8607900008b asm=xor eax, 0xb78bc0
[2] HIT hitVA=0x7c971f insnVA=0x7c971d raw=607900008b15c08bb700598b0dbc8bb7 asm=mov edx, dword ptr [0xb78bc0]
[2] HIT hitVA=0x7c971f insnVA=0x7c971e raw=607900008b15c08bb700598b0dbc8bb7 asm=adc eax, 0xb78bc0
[2] HIT hitVA=0x7c9741 insnVA=0x7c973f raw=83c01050ff35c08bb700e8fb77000083 asm=push dword ptr [0xb78bc0]
[2] HIT hitVA=0x7c9741 insnVA=0x7c9740 raw=83c01050ff35c08bb700e8fb77000083 asm=xor eax, 0xb78bc0
[2] HIT hitVA=0x7c975d insnVA=0x7c975b raw=bc8bb7002b0dc08bb700a3c08bb700c1 asm=sub ecx, dword ptr [0xb78bc0]
[2] HIT hitVA=0x7c975d insnVA=0x7c975c raw=bc8bb7002b0dc08bb700a3c08bb700c1 asm=or eax, 0xb78bc0
[2] HIT hitVA=0x7c9762 insnVA=0x7c9761 raw=0dc08bb700a3c08bb700c1f9028d0c88 asm=mov dword ptr [0xb78bc0], eax
[2] HIT hitVA=0x7c97aa insnVA=0x7c97a9 raw=ffff85c059a3c08bb700750d6a18e860 asm=mov dword ptr [0xb78bc0], eax
[2] HIT hitVA=0x7c97b8 insnVA=0x7c97b7 raw=e860410000a1c08bb70059832000a1c0 asm=mov eax, dword ptr [0xb78bc0]
[2] HIT hitVA=0x7c97c1 insnVA=0x7c97c0 raw=0059832000a1c08bb700a3bc8bb700c3 asm=mov eax, dword ptr [0xb78bc0]
[2] HIT hitVA=0x7cbe57 insnVA=0x7cbe51 raw=81b700753ca1c08bb70085c074228b0d asm=xor dword ptr [edi - 0x5ec38b00], 0xb78bc0
[2] HIT hitVA=0x7cbe57 insnVA=0x7cbe56 raw=81b700753ca1c08bb70085c074228b0d asm=mov eax, dword ptr [0xb78bc0]
[2] HIT hitVA=0x7cbe7a insnVA=0x7cbe78 raw=d083ee043b35c08bb70073ed5e68d05d asm=cmp esi, dword ptr [0xb78bc0]
[2] HIT hitVA=0x7cbe7a insnVA=0x7cbe79 raw=d083ee043b35c08bb70073ed5e68d05d asm=xor eax, 0xb78bc0
[2] target 0xb78bbc LE32 raw hits 6 hit-VA ['0x7c9726', '0x7c9757', '0x7c976e', '0x7c977a', '0x7c97c6', '0x7cbe61']
[2] HIT hitVA=0x7c9726 insnVA=0x7c9724 raw=8bb700598b0dbc8bb7008bf12bf283c6 asm=mov ecx, dword ptr [0xb78bbc]
[2] HIT hitVA=0x7c9726 insnVA=0x7c9725 raw=8bb700598b0dbc8bb7008bf12bf283c6 asm=or eax, 0xb78bbc
[2] HIT hitVA=0x7c9757 insnVA=0x7c9755 raw=33f6eb2c8b0dbc8bb7002b0dc08bb700 asm=mov ecx, dword ptr [0xb78bbc]
[2] HIT hitVA=0x7c9757 insnVA=0x7c9756 raw=33f6eb2c8b0dbc8bb7002b0dc08bb700 asm=or eax, 0xb78bbc
[2] HIT hitVA=0x7c976e insnVA=0x7c976c raw=028d0c88890dbc8bb7008b4424088901 asm=mov dword ptr [0xb78bbc], ecx
[2] HIT hitVA=0x7c976e insnVA=0x7c976d raw=028d0c88890dbc8bb7008b4424088901 asm=or eax, 0xb78bbc
[2] HIT hitVA=0x7c977a insnVA=0x7c9778 raw=240889018305bc8bb700048bf0e84427 asm=add dword ptr [0xb78bbc], 4
[2] HIT hitVA=0x7c977a insnVA=0x7c9779 raw=240889018305bc8bb700048bf0e84427 asm=add eax, 0xb78bbc
[2] HIT hitVA=0x7c97c6 insnVA=0x7c97c5 raw=a1c08bb700a3bc8bb700c38b44240483 asm=mov dword ptr [0xb78bbc], eax
[2] HIT hitVA=0x7cbe61 insnVA=0x7cbe5f raw=85c074228b0dbc8bb700568d71fc3bf0 asm=mov ecx, dword ptr [0xb78bbc]
[2] HIT hitVA=0x7cbe61 insnVA=0x7cbe60 raw=85c074228b0dbc8bb700568d71fc3bf0 asm=or eax, 0xb78bbc
[2] unique resolved referencing instructions 27
[2] outside registration function: ['0x7cbe51', '0x7cbe56', '0x7cbe5f', '0x7cbe60', '0x7cbe78', '0x7cbe79']
[3] === registration function VA 0x7c970c..+0xc0 ===
[3] 0x7c970c push esi | 56
[3] 0x7c970d call 0x7cbec1 | e8af270000
[3] 0x7c9712 push dword ptr [0xb78bc0] | ff35c08bb700
[3] 0x7c9718 call 0x7d107d | e860790000
[3] 0x7c971d mov edx, dword ptr [0xb78bc0] | 8b15c08bb700
[3] 0x7c9723 pop ecx | 59
[3] 0x7c9724 mov ecx, dword ptr [0xb78bbc] | 8b0dbc8bb700
[3] 0x7c972a mov esi, ecx | 8bf1
[3] 0x7c972c sub esi, edx | 2bf2
[3] 0x7c972e add esi, 4 | 83c604
[3] 0x7c9731 cmp eax, esi | 3bc6
[3] 0x7c9733 jae 0x7c9772 | 733d
[3] 0x7c9735 push edx | 52
[3] 0x7c9736 call 0x7d107d | e842790000
[3] 0x7c973b add eax, 0x10 | 83c010
[3] 0x7c973e push eax | 50
[3] 0x7c973f push dword ptr [0xb78bc0] | ff35c08bb700
[3] 0x7c9745 call 0x7d0f45 | e8fb770000
[3] 0x7c974a add esp, 0xc | 83c40c
[3] 0x7c974d test eax, eax | 85c0
[3] 0x7c974f jne 0x7c9755 | 7504
[3] 0x7c9751 xor esi, esi | 33f6
[3] 0x7c9753 jmp 0x7c9781 | eb2c
[3] 0x7c9755 mov ecx, dword ptr [0xb78bbc] | 8b0dbc8bb700
[3] 0x7c975b sub ecx, dword ptr [0xb78bc0] | 2b0dc08bb700
[3] 0x7c9761 mov dword ptr [0xb78bc0], eax | a3c08bb700
[3] 0x7c9766 sar ecx, 2 | c1f902
[3] 0x7c9769 lea ecx, [eax + ecx*4] | 8d0c88
[3] 0x7c976c mov dword ptr [0xb78bbc], ecx | 890dbc8bb700
[3] 0x7c9772 mov eax, dword ptr [esp + 8] | 8b442408
[3] 0x7c9776 mov dword ptr [ecx], eax | 8901
[3] 0x7c9778 add dword ptr [0xb78bbc], 4 | 8305bc8bb70004
[3] 0x7c977f mov esi, eax | 8bf0
[3] 0x7c9781 call 0x7cbeca | e844270000
[3] 0x7c9786 mov eax, esi | 8bc6
[3] 0x7c9788 pop esi | 5e
[3] 0x7c9789 ret  | c3
[3] 0x7c978a push dword ptr [esp + 4] | ff742404
[3] 0x7c978e call 0x7c970c | e879ffffff
[3] 0x7c9793 neg eax | f7d8
[3] 0x7c9795 sbb eax, eax | 1bc0
[3] 0x7c9797 pop ecx | 59
[3] 0x7c9798 neg eax | f7d8
[3] 0x7c979a dec eax | 48
[3] 0x7c979b ret  | c3
[3] 0x7c979c push 0x80 | 6880000000
[3] 0x7c97a1 call 0x7c9430 | e88afcffff
[3] 0x7c97a6 test eax, eax | 85c0
[3] 0x7c97a8 pop ecx | 59
[3] 0x7c97a9 mov dword ptr [0xb78bc0], eax | a3c08bb700
[3] 0x7c97ae jne 0x7c97bd | 750d
[3] 0x7c97b0 push 0x18 | 6a18
[3] 0x7c97b2 call 0x7cd917 | e860410000
[3] 0x7c97b7 mov eax, dword ptr [0xb78bc0] | a1c08bb700
[3] 0x7c97bc pop ecx | 59
[3] 0x7c97bd and dword ptr [eax], 0 | 832000
[3] 0x7c97c0 mov eax, dword ptr [0xb78bc0] | a1c08bb700
[3] 0x7c97c5 mov dword ptr [0xb78bbc], eax | a3bc8bb700
[3] 0x7c97ca ret  | c3
[3] array-address operand instruction count 13
[3] ARRAY 0x7c9712 push dword ptr [0xb78bc0]
[3] ARRAY 0x7c971d mov edx, dword ptr [0xb78bc0]
[3] ARRAY 0x7c9724 mov ecx, dword ptr [0xb78bbc]
[3] ARRAY 0x7c973f push dword ptr [0xb78bc0]
[3] ARRAY 0x7c9755 mov ecx, dword ptr [0xb78bbc]
[3] ARRAY 0x7c975b sub ecx, dword ptr [0xb78bc0]
[3] ARRAY 0x7c9761 mov dword ptr [0xb78bc0], eax
[3] ARRAY 0x7c976c mov dword ptr [0xb78bbc], ecx
[3] ARRAY 0x7c9778 add dword ptr [0xb78bbc], 4
[3] ARRAY 0x7c97a9 mov dword ptr [0xb78bc0], eax
[3] ARRAY 0x7c97b7 mov eax, dword ptr [0xb78bc0]
[3] ARRAY 0x7c97c0 mov eax, dword ptr [0xb78bc0]
[3] ARRAY 0x7c97c5 mov dword ptr [0xb78bbc], eax
[4] === consumer scan +-0x40 around each ref ===
[4] ref=0x7c9712 tgt=0xb78bc0 ind=[] callreg=[] back=['0x7c96ea', '0x7c970a']
[4] ref=0x7c9713 tgt=0xb78bc0 ind=[] callreg=[] back=['0x7c96ea', '0x7c970a']
[4] ref=0x7c971d tgt=0xb78bc0 ind=[] callreg=[] back=['0x7c96ea', '0x7c970a']
[4] ref=0x7c971e tgt=0xb78bc0 ind=[] callreg=[] back=[]
[4] ref=0x7c973f tgt=0xb78bc0 ind=[] callreg=[] back=['0x7c970a']
[4] ref=0x7c9740 tgt=0xb78bc0 ind=[] callreg=[] back=['0x7c970a']
[4] ref=0x7c975b tgt=0xb78bc0 ind=[] callreg=[] back=[]
[4] ref=0x7c975c tgt=0xb78bc0 ind=[] callreg=[] back=[]
[4] ref=0x7c9761 tgt=0xb78bc0 ind=[] callreg=[] back=[]
[4] ref=0x7c97a9 tgt=0xb78bc0 ind=[] callreg=[] back=[]
[4] ref=0x7c97b7 tgt=0xb78bc0 ind=[] callreg=[] back=[]
[4] ref=0x7c97c0 tgt=0xb78bc0 ind=[] callreg=[] back=[]
[4] ref=0x7cbe51 tgt=0xb78bc0 ind=['0x7cbe31', '0x7cbe38', '0x7cbe73'] callreg=['0x7cbe73'] back=['0x7cbe7e']
[4]   0x7cbe11 push 0
[4]   0x7cbe13 call 0x7cbe1c
[4]   0x7cbe18 add esp, 0xc
[4]   0x7cbe1b ret 
[4]   0x7cbe1c push edi
[4]   0x7cbe1d call 0x7cbec1
[4]   0x7cbe22 push 1
[4]   0x7cbe24 pop edi
[4]   0x7cbe25 cmp dword ptr [0xb78204], edi
[4]   0x7cbe2b jne 0x7cbe3e
[4]   0x7cbe2d push dword ptr [esp + 8]
[4]   0x7cbe31 call dword ptr [0x7e11a4] <== INDIRECT_OR_REG_CALL
[4]   0x7cbe37 push eax
[4]   0x7cbe38 call dword ptr [0x7e11b0] <== INDIRECT_OR_REG_CALL
[4]   0x7cbe3e cmp dword ptr [esp + 0xc], 0
[4]   0x7cbe43 push ebx
[4]   0x7cbe44 mov ebx, dword ptr [esp + 0x14]
[4]   0x7cbe48 mov dword ptr [0xb78200], edi
[4]   0x7cbe4e mov byte ptr [0xb781fc], bl
[4]   0x7cbe54 jne 0x7cbe92
[4]   0x7cbe56 mov eax, dword ptr [0xb78bc0]
[4]   0x7cbe5b test eax, eax
[4]   0x7cbe5d je 0x7cbe81
[4]   0x7cbe5f mov ecx, dword ptr [0xb78bbc]
[4]   0x7cbe65 push esi
[4]   0x7cbe66 lea esi, [ecx - 4]
[4]   0x7cbe69 cmp esi, eax
[4]   0x7cbe6b jb 0x7cbe80
[4]   0x7cbe6d mov eax, dword ptr [esi]
[4]   0x7cbe6f test eax, eax
[4]   0x7cbe71 je 0x7cbe75
[4]   0x7cbe73 call eax <== INDIRECT_OR_REG_CALL
[4]   0x7cbe75 sub esi, 4
[4]   0x7cbe78 cmp esi, dword ptr [0xb78bc0]
[4]   0x7cbe7e jae 0x7cbe6d <== BACK_JUMP
[4]   0x7cbe80 pop esi
[4]   0x7cbe81 push 0x815dd0
[4]   0x7cbe86 push 0x815dc0
[4]   0x7cbe8b call 0x7cbed3
[4]   0x7cbe90 pop ecx
[4] ref=0x7cbe56 tgt=0xb78bc0 ind=['0x7cbe31', '0x7cbe38', '0x7cbe73'] callreg=['0x7cbe73'] back=['0x7cbe7e']
[4]   0x7cbe16 add byte ptr [eax], al
[4]   0x7cbe18 add esp, 0xc
[4]   0x7cbe1b ret 
[4]   0x7cbe1c push edi
[4]   0x7cbe1d call 0x7cbec1
[4]   0x7cbe22 push 1
[4]   0x7cbe24 pop edi
[4]   0x7cbe25 cmp dword ptr [0xb78204], edi
[4]   0x7cbe2b jne 0x7cbe3e
[4]   0x7cbe2d push dword ptr [esp + 8]
[4]   0x7cbe31 call dword ptr [0x7e11a4] <== INDIRECT_OR_REG_CALL
[4]   0x7cbe37 push eax
[4]   0x7cbe38 call dword ptr [0x7e11b0] <== INDIRECT_OR_REG_CALL
[4]   0x7cbe3e cmp dword ptr [esp + 0xc], 0
[4]   0x7cbe43 push ebx
[4]   0x7cbe44 mov ebx, dword ptr [esp + 0x14]
[4]   0x7cbe48 mov dword ptr [0xb78200], edi
[4]   0x7cbe4e mov byte ptr [0xb781fc], bl
[4]   0x7cbe54 jne 0x7cbe92
[4]   0x7cbe56 mov eax, dword ptr [0xb78bc0]
[4]   0x7cbe5b test eax, eax
[4]   0x7cbe5d je 0x7cbe81
[4]   0x7cbe5f mov ecx, dword ptr [0xb78bbc]
[4]   0x7cbe65 push esi
[4]   0x7cbe66 lea esi, [ecx - 4]
[4]   0x7cbe69 cmp esi, eax
[4]   0x7cbe6b jb 0x7cbe80
[4]   0x7cbe6d mov eax, dword ptr [esi]
[4]   0x7cbe6f test eax, eax
[4]   0x7cbe71 je 0x7cbe75
[4]   0x7cbe73 call eax <== INDIRECT_OR_REG_CALL
[4]   0x7cbe75 sub esi, 4
[4]   0x7cbe78 cmp esi, dword ptr [0xb78bc0]
[4]   0x7cbe7e jae 0x7cbe6d <== BACK_JUMP
[4]   0x7cbe80 pop esi
[4]   0x7cbe81 push 0x815dd0
[4]   0x7cbe86 push 0x815dc0
[4]   0x7cbe8b call 0x7cbed3
[4]   0x7cbe90 pop ecx
[4]   0x7cbe91 pop ecx
[4] ref=0x7cbe78 tgt=0xb78bc0 ind=['0x7cbe38', '0x7cbe73'] callreg=['0x7cbe73'] back=['0x7cbe7e']
[4]   0x7cbe38 call dword ptr [0x7e11b0] <== INDIRECT_OR_REG_CALL
[4]   0x7cbe3e cmp dword ptr [esp + 0xc], 0
[4]   0x7cbe43 push ebx
[4]   0x7cbe44 mov ebx, dword ptr [esp + 0x14]
[4]   0x7cbe48 mov dword ptr [0xb78200], edi
[4]   0x7cbe4e mov byte ptr [0xb781fc], bl
[4]   0x7cbe54 jne 0x7cbe92
[4]   0x7cbe56 mov eax, dword ptr [0xb78bc0]
[4]   0x7cbe5b test eax, eax
[4]   0x7cbe5d je 0x7cbe81
[4]   0x7cbe5f mov ecx, dword ptr [0xb78bbc]
[4]   0x7cbe65 push esi
[4]   0x7cbe66 lea esi, [ecx - 4]
[4]   0x7cbe69 cmp esi, eax
[4]   0x7cbe6b jb 0x7cbe80
[4]   0x7cbe6d mov eax, dword ptr [esi]
[4]   0x7cbe6f test eax, eax
[4]   0x7cbe71 je 0x7cbe75
[4]   0x7cbe73 call eax <== INDIRECT_OR_REG_CALL
[4]   0x7cbe75 sub esi, 4
[4]   0x7cbe78 cmp esi, dword ptr [0xb78bc0]
[4]   0x7cbe7e jae 0x7cbe6d <== BACK_JUMP
[4]   0x7cbe80 pop esi
[4]   0x7cbe81 push 0x815dd0
[4]   0x7cbe86 push 0x815dc0
[4]   0x7cbe8b call 0x7cbed3
[4]   0x7cbe90 pop ecx
[4]   0x7cbe91 pop ecx
[4]   0x7cbe92 push 0x815ddc
[4]   0x7cbe97 push 0x815dd4
[4]   0x7cbe9c call 0x7cbed3
[4]   0x7cbea1 pop ecx
[4]   0x7cbea2 pop ecx
[4]   0x7cbea3 test ebx, ebx
[4]   0x7cbea5 pop ebx
[4]   0x7cbea6 je 0x7cbeaf
[4]   0x7cbea8 call 0x7cbeca
[4]   0x7cbead pop edi
[4]   0x7cbeae ret 
[4]   0x7cbeaf push dword ptr [esp + 8]
[4] ref=0x7cbe79 tgt=0xb78bc0 ind=['0x7cbe73'] callreg=['0x7cbe73'] back=['0x7cbe7e']
[4]   0x7cbe39 adc eax, 0x7e11b0
[4]   0x7cbe3e cmp dword ptr [esp + 0xc], 0
[4]   0x7cbe43 push ebx
[4]   0x7cbe44 mov ebx, dword ptr [esp + 0x14]
[4]   0x7cbe48 mov dword ptr [0xb78200], edi
[4]   0x7cbe4e mov byte ptr [0xb781fc], bl
[4]   0x7cbe54 jne 0x7cbe92
[4]   0x7cbe56 mov eax, dword ptr [0xb78bc0]
[4]   0x7cbe5b test eax, eax
[4]   0x7cbe5d je 0x7cbe81
[4]   0x7cbe5f mov ecx, dword ptr [0xb78bbc]
[4]   0x7cbe65 push esi
[4]   0x7cbe66 lea esi, [ecx - 4]
[4]   0x7cbe69 cmp esi, eax
[4]   0x7cbe6b jb 0x7cbe80
[4]   0x7cbe6d mov eax, dword ptr [esi]
[4]   0x7cbe6f test eax, eax
[4]   0x7cbe71 je 0x7cbe75
[4]   0x7cbe73 call eax <== INDIRECT_OR_REG_CALL
[4]   0x7cbe75 sub esi, 4
[4]   0x7cbe78 cmp esi, dword ptr [0xb78bc0]
[4]   0x7cbe7e jae 0x7cbe6d <== BACK_JUMP
[4]   0x7cbe80 pop esi
[4]   0x7cbe81 push 0x815dd0
[4]   0x7cbe86 push 0x815dc0
[4]   0x7cbe8b call 0x7cbed3
[4]   0x7cbe90 pop ecx
[4]   0x7cbe91 pop ecx
[4]   0x7cbe92 push 0x815ddc
[4]   0x7cbe97 push 0x815dd4
[4]   0x7cbe9c call 0x7cbed3
[4]   0x7cbea1 pop ecx
[4]   0x7cbea2 pop ecx
[4]   0x7cbea3 test ebx, ebx
[4]   0x7cbea5 pop ebx
[4]   0x7cbea6 je 0x7cbeaf
[4]   0x7cbea8 call 0x7cbeca
[4]   0x7cbead pop edi
[4]   0x7cbeae ret 
[4]   0x7cbeaf push dword ptr [esp + 8]
[4]   0x7cbeb3 mov dword ptr [0xb78204], edi
[4] ref=0x7c9724 tgt=0xb78bbc ind=[] callreg=[] back=['0x7c96ea', '0x7c970a']
[4] ref=0x7c9725 tgt=0xb78bbc ind=[] callreg=[] back=[]
[4] ref=0x7c9755 tgt=0xb78bbc ind=[] callreg=[] back=[]
[4] ref=0x7c9756 tgt=0xb78bbc ind=[] callreg=[] back=[]
[4] ref=0x7c976c tgt=0xb78bbc ind=[] callreg=[] back=[]
[4] ref=0x7c976d tgt=0xb78bbc ind=[] callreg=[] back=[]
[4] ref=0x7c9778 tgt=0xb78bbc ind=[] callreg=[] back=[]
[4] ref=0x7c9779 tgt=0xb78bbc ind=[] callreg=[] back=[]
[4] ref=0x7c97c5 tgt=0xb78bbc ind=[] callreg=[] back=[]
[4] ref=0x7cbe5f tgt=0xb78bbc ind=['0x7cbe31', '0x7cbe38', '0x7cbe73'] callreg=['0x7cbe73'] back=['0x7cbe7e']
[4]   0x7cbe1f add byte ptr [eax], al
[4]   0x7cbe21 add byte ptr [edx + 1], ch
[4]   0x7cbe24 pop edi
[4]   0x7cbe25 cmp dword ptr [0xb78204], edi
[4]   0x7cbe2b jne 0x7cbe3e
[4]   0x7cbe2d push dword ptr [esp + 8]
[4]   0x7cbe31 call dword ptr [0x7e11a4] <== INDIRECT_OR_REG_CALL
[4]   0x7cbe37 push eax
[4]   0x7cbe38 call dword ptr [0x7e11b0] <== INDIRECT_OR_REG_CALL
[4]   0x7cbe3e cmp dword ptr [esp + 0xc], 0
[4]   0x7cbe43 push ebx
[4]   0x7cbe44 mov ebx, dword ptr [esp + 0x14]
[4]   0x7cbe48 mov dword ptr [0xb78200], edi
[4]   0x7cbe4e mov byte ptr [0xb781fc], bl
[4]   0x7cbe54 jne 0x7cbe92
[4]   0x7cbe56 mov eax, dword ptr [0xb78bc0]
[4]   0x7cbe5b test eax, eax
[4]   0x7cbe5d je 0x7cbe81
[4]   0x7cbe5f mov ecx, dword ptr [0xb78bbc]
[4]   0x7cbe65 push esi
[4]   0x7cbe66 lea esi, [ecx - 4]
[4]   0x7cbe69 cmp esi, eax
[4]   0x7cbe6b jb 0x7cbe80
[4]   0x7cbe6d mov eax, dword ptr [esi]
[4]   0x7cbe6f test eax, eax
[4]   0x7cbe71 je 0x7cbe75
[4]   0x7cbe73 call eax <== INDIRECT_OR_REG_CALL
[4]   0x7cbe75 sub esi, 4
[4]   0x7cbe78 cmp esi, dword ptr [0xb78bc0]
[4]   0x7cbe7e jae 0x7cbe6d <== BACK_JUMP
[4]   0x7cbe80 pop esi
[4]   0x7cbe81 push 0x815dd0
[4]   0x7cbe86 push 0x815dc0
[4]   0x7cbe8b call 0x7cbed3
[4]   0x7cbe90 pop ecx
[4]   0x7cbe91 pop ecx
[4]   0x7cbe92 push 0x815ddc
[4]   0x7cbe97 push 0x815dd4
[4] ref=0x7cbe60 tgt=0xb78bbc ind=['0x7cbe31', '0x7cbe38', '0x7cbe73'] callreg=['0x7cbe73'] back=['0x7cbe7e']
[4]   0x7cbe20 add byte ptr [eax], al
[4]   0x7cbe22 push 1
[4]   0x7cbe24 pop edi
[4]   0x7cbe25 cmp dword ptr [0xb78204], edi
[4]   0x7cbe2b jne 0x7cbe3e
[4]   0x7cbe2d push dword ptr [esp + 8]
[4]   0x7cbe31 call dword ptr [0x7e11a4] <== INDIRECT_OR_REG_CALL
[4]   0x7cbe37 push eax
[4]   0x7cbe38 call dword ptr [0x7e11b0] <== INDIRECT_OR_REG_CALL
[4]   0x7cbe3e cmp dword ptr [esp + 0xc], 0
[4]   0x7cbe43 push ebx
[4]   0x7cbe44 mov ebx, dword ptr [esp + 0x14]
[4]   0x7cbe48 mov dword ptr [0xb78200], edi
[4]   0x7cbe4e mov byte ptr [0xb781fc], bl
[4]   0x7cbe54 jne 0x7cbe92
[4]   0x7cbe56 mov eax, dword ptr [0xb78bc0]
[4]   0x7cbe5b test eax, eax
[4]   0x7cbe5d je 0x7cbe81
[4]   0x7cbe5f mov ecx, dword ptr [0xb78bbc]
[4]   0x7cbe65 push esi
[4]   0x7cbe66 lea esi, [ecx - 4]
[4]   0x7cbe69 cmp esi, eax
[4]   0x7cbe6b jb 0x7cbe80
[4]   0x7cbe6d mov eax, dword ptr [esi]
[4]   0x7cbe6f test eax, eax
[4]   0x7cbe71 je 0x7cbe75
[4]   0x7cbe73 call eax <== INDIRECT_OR_REG_CALL
[4]   0x7cbe75 sub esi, 4
[4]   0x7cbe78 cmp esi, dword ptr [0xb78bc0]
[4]   0x7cbe7e jae 0x7cbe6d <== BACK_JUMP
[4]   0x7cbe80 pop esi
[4]   0x7cbe81 push 0x815dd0
[4]   0x7cbe86 push 0x815dc0
[4]   0x7cbe8b call 0x7cbed3
[4]   0x7cbe90 pop ecx
[4]   0x7cbe91 pop ecx
[4]   0x7cbe92 push 0x815ddc
[4]   0x7cbe97 push 0x815dd4
[4] consumer candidates ['0x7cbe51', '0x7cbe56', '0x7cbe5f', '0x7cbe60', '0x7cbe78', '0x7cbe79']
[5] === 0x4e7e50 direct-call + LE32 constants ===
[5] E8 rel32 -> 0x4e7e50 count 0 sites []
[5] .text LE32(0x4e7e50) count 1 VA ['0x4e7e3b']
[5] .rdata LE32(0x4e7e50) count 0 VA []
[5] .data LE32(0x4e7e50) count 0 VA []
[6] === controls ===
[6] push imm32 site 0x4e7e3a in_text True raw 68507e4e00e846192e0059c3
[6]    0x4e7e3a push 0x4e7e50
[6]    0x4e7e3f call 0x7c978a
[6]    0x4e7e44 pop ecx
[6] call regfunc site 0x4e7e3f in_text True raw e846192e0059c39090909090
[6]    0x4e7e3f call 0x7c978a
[6]    0x4e7e44 pop ecx
[6]    0x4e7e45 ret 
[6] regfunc thunk entry 0x7c978a in_text True raw ff742404e879fffffff7d81b
[6]    0x7c978a push dword ptr [esp + 4]
[6]    0x7c978e call 0x7c970c
[6]    0x7c9793 neg eax
[6] POS regfunc array mem ops ['0x7c9712:push dword ptr [0xb78bc0]', '0x7c971d:mov edx, dword ptr [0xb78bc0]', '0x7c9724:mov ecx, dword ptr [0xb78bbc]', '0x7c973f:push dword ptr [0xb78bc0]', '0x7c9755:mov ecx, dword ptr [0xb78bbc]', '0x7c975b:sub ecx, dword ptr [0xb78bc0]', '0x7c9761:mov dword ptr [0xb78bc0], eax', '0x7c976c:mov dword ptr [0xb78bbc], ecx', '0x7c9778:add dword ptr [0xb78bbc], 4', '0x7c97a9:mov dword ptr [0xb78bc0], eax', '0x7c97b7:mov eax, dword ptr [0xb78bc0]', '0x7c97c0:mov eax, dword ptr [0xb78bc0]', '0x7c97c5:mov dword ptr [0xb78bbc], eax']
[6] NEG wrong-anchor 0xb78bc1 LE32 count .text 0
[6] NEG wrong-anchor 0xb78bbd LE32 count .text 0
[7] === verdict ===
[7] inputs: dtor_direct_e8=0 consumer_candidates=['0x7cbe51', '0x7cbe56', '0x7cbe5f', '0x7cbe60', '0x7cbe78', '0x7cbe79']
[7] consumer loop VA 0x7cbe54..0x7cbe7e: [base read]->[end read]->esi=end-4->[esi]->test->call eax->esi-=4->cmp esi,[base]->jae back
[7] direction DESCENDING (end-4 down to base), so H1 ascending sub-claim is FALSE; consumer existence is TRUE.
[7] 0x4e7e50: 0 direct E8; LE32 only .text VA 0x4e7e3b (push imm32); no .rdata/.data LE32 -> indirect-only claim supported statically.
[7] H1 REJECTED (wrong direction). H2 REJECTED (independent consumer exists). H3 -> refined: consumer EXISTS, DESCENDING; dtor path indirect only.
[7] remaining gap: dynamic proof that pushed 0x4e7e50 value is the one enumerated at process teardown; no runtime used per card.
