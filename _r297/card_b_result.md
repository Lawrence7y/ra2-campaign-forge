== PE HEADER ==
Magic=0x10B Machine=0x14C Sections=5 ImageBase=0x400000
SEC .text    RVA=0x00001000 VA=0x00401000 VS=0x3DF38D RAWPTR=0x00001000 RAWSZ=0x3E0000 CHAR=0x60000020
SEC .rdata   RVA=0x003E1000 VA=0x007E1000 VS=0x030074 RAWPTR=0x003E1000 RAWSZ=0x031000 CHAR=0x40000040
SEC .data    RVA=0x00412000 VA=0x00812000 VS=0x367BE4 RAWPTR=0x00412000 RAWSZ=0x06C000 CHAR=0xC0000040
SEC .rsrc    RVA=0x0077A000 VA=0x00B7A000 VS=0x018128 RAWPTR=0x0047E000 RAWSZ=0x019000 CHAR=0x40000040
SEC .detour  RVA=0x00793000 VA=0x00B93000 VS=0x002718 RAWPTR=0x00497000 RAWSZ=0x003000 CHAR=0xC0000040

== TARGET FILE OFFSETS (absolute VA; RVA=VA-ImageBase) ==
VA=0x00B78B94 RVA=0x00778B94 sec=.data delta=0x366B94 fileoff=NONE_BSS
VA=0x00B78B98 RVA=0x00778B98 sec=.data delta=0x366B98 fileoff=NONE_BSS
VA=0x00B78B9C RVA=0x00778B9C sec=.data delta=0x366B9C fileoff=NONE_BSS

== EXACT BYTE PATTERNS ==
VA=0x00B78B94 LE32=94 8B B7 00
VA=0x00B78B98 LE32=98 8B B7 00
VA=0x00B78B9C LE32=9C 8B B7 00
MODE=32bit PE32: RIP-relative addressing unavailable; disp32 is absolute moffs.
Template moffs : A1 <LE32> = mov eax,[imm32]; A3 <LE32> = mov [imm32],eax
Template modrm : 8B 05 <LE32> = mov eax,[disp32]; 89 05 <LE32> = mov [disp32],eax
Template imm   : 68 <LE32> = push imm32; B8..BF <LE32> = mov reg,imm32
Template cmp   : 80 3D <LE32> imm8 / 81 3D <LE32> imm32 = cmp byte/dword [disp32],imm
Hypothetical 64-bit RIP disp32 for VA 0xB78B9C at next-IP 0x401000 = 0x00777B96 (NOT applicable to PE32)

== RAW 4-BYTE OCCURRENCES ALL SECTIONS ==
count=46
sec=.text    fileoff=0x003CF6F2 va=0x007CF6F2 target=0x00B78B94
sec=.text    fileoff=0x003CF73B va=0x007CF73B target=0x00B78B94
sec=.text    fileoff=0x003CF7A5 va=0x007CF7A5 target=0x00B78B94
sec=.text    fileoff=0x003CF7BE va=0x007CF7BE target=0x00B78B94
sec=.text    fileoff=0x003CFAB3 va=0x007CFAB3 target=0x00B78B94
sec=.text    fileoff=0x003CFAE3 va=0x007CFAE3 target=0x00B78B94
sec=.text    fileoff=0x003CFB1A va=0x007CFB1A target=0x00B78B94
sec=.text    fileoff=0x003CFE1D va=0x007CFE1D target=0x00B78B94
sec=.text    fileoff=0x003CFE5B va=0x007CFE5B target=0x00B78B94
sec=.text    fileoff=0x003CFEBE va=0x007CFEBE target=0x00B78B94
sec=.text    fileoff=0x003D033D va=0x007D033D target=0x00B78B94
sec=.text    fileoff=0x003D0356 va=0x007D0356 target=0x00B78B94
sec=.text    fileoff=0x003D0383 va=0x007D0383 target=0x00B78B94
sec=.text    fileoff=0x003D0399 va=0x007D0399 target=0x00B78B94
sec=.text    fileoff=0x003D03C9 va=0x007D03C9 target=0x00B78B94
sec=.text    fileoff=0x003D0670 va=0x007D0670 target=0x00B78B94
sec=.text    fileoff=0x003CF700 va=0x007CF700 target=0x00B78B98
sec=.text    fileoff=0x003CF745 va=0x007CF745 target=0x00B78B98
sec=.text    fileoff=0x003CF795 va=0x007CF795 target=0x00B78B98
sec=.text    fileoff=0x003CF7C6 va=0x007CF7C6 target=0x00B78B98
sec=.text    fileoff=0x003CFAB9 va=0x007CFAB9 target=0x00B78B98
sec=.text    fileoff=0x003CFAF4 va=0x007CFAF4 target=0x00B78B98
sec=.text    fileoff=0x003CFB20 va=0x007CFB20 target=0x00B78B98
sec=.text    fileoff=0x003CFE39 va=0x007CFE39 target=0x00B78B98
sec=.text    fileoff=0x003CFE56 va=0x007CFE56 target=0x00B78B98
sec=.text    fileoff=0x003CFE61 va=0x007CFE61 target=0x00B78B98
sec=.text    fileoff=0x003D035C va=0x007D035C target=0x00B78B98
sec=.text    fileoff=0x003D03A9 va=0x007D03A9 target=0x00B78B98
sec=.text    fileoff=0x003D03C1 va=0x007D03C1 target=0x00B78B98
sec=.text    fileoff=0x003C9424 va=0x007C9424 target=0x00B78B9C
sec=.text    fileoff=0x003C94AF va=0x007C94AF target=0x00B78B9C
sec=.text    fileoff=0x003CF6CB va=0x007CF6CB target=0x00B78B9C
sec=.text    fileoff=0x003CF6DC va=0x007CF6DC target=0x00B78B9C
sec=.text    fileoff=0x003CF72F va=0x007CF72F target=0x00B78B9C
sec=.text    fileoff=0x003CF74D va=0x007CF74D target=0x00B78B9C
sec=.text    fileoff=0x003CF755 va=0x007CF755 target=0x00B78B9C
sec=.text    fileoff=0x003CF788 va=0x007CF788 target=0x00B78B9C
sec=.text    fileoff=0x003CFAA8 va=0x007CFAA8 target=0x00B78B9C
sec=.text    fileoff=0x003CFE40 va=0x007CFE40 target=0x00B78B9C
sec=.text    fileoff=0x003CFE71 va=0x007CFE71 target=0x00B78B9C
sec=.text    fileoff=0x003CFEA5 va=0x007CFEA5 target=0x00B78B9C
sec=.text    fileoff=0x003D034B va=0x007D034B target=0x00B78B9C
sec=.text    fileoff=0x003D0FF6 va=0x007D0FF6 target=0x00B78B9C
sec=.text    fileoff=0x003D1049 va=0x007D1049 target=0x00B78B9C
sec=.text    fileoff=0x003D10B2 va=0x007D10B2 target=0x00B78B9C
sec=.text    fileoff=0x003D33C5 va=0x007D33C5 target=0x00B78B9C

== LINEAR DISASM LITE SWEEP .text ==
insn_count=1394186 first=0x00401000 last_end=0x007E1000 ret_int3_count=31967

== CLASSIFICATION OF .text OCCURRENCES ==
text_occurrences=46
fileoff=0x003CF6F2 va=0x007CF6F2 target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32 addr=007CF6F0 reason=mn=cmp ops=dword ptr [0xb78b94], ebx bytes=391d948bb700 operand_refs=ABS_DISP32
fileoff=0x003CF73B va=0x007CF73B target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32 addr=007CF739 reason=mn=cmp ops=ebx, dword ptr [0xb78b94] bytes=3b1d948bb700 operand_refs=ABS_DISP32
fileoff=0x003CF7A5 va=0x007CF7A5 target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32 addr=007CF7A3 reason=mn=and ops=dword ptr [0xb78b94], 0 bytes=8325948bb70000 operand_refs=ABS_DISP32
fileoff=0x003CF7BE va=0x007CF7BE target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32 addr=007CF7BD reason=mn=mov ops=eax, dword ptr [0xb78b94] bytes=a1948bb700 operand_refs=ABS_DISP32
fileoff=0x003CFAB3 va=0x007CFAB3 target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32 addr=007CFAB2 reason=mn=mov ops=eax, dword ptr [0xb78b94] bytes=a1948bb700 operand_refs=ABS_DISP32
fileoff=0x003CFAE3 va=0x007CFAE3 target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32 addr=007CFAE1 reason=mn=dec ops=dword ptr [0xb78b94] bytes=ff0d948bb700 operand_refs=ABS_DISP32
fileoff=0x003CFB1A va=0x007CFB1A target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32 addr=007CFB19 reason=mn=mov ops=eax, dword ptr [0xb78b94] bytes=a1948bb700 operand_refs=ABS_DISP32
fileoff=0x003CFE1D va=0x007CFE1D target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32 addr=007CFE1C reason=mn=mov ops=eax, dword ptr [0xb78b94] bytes=a1948bb700 operand_refs=ABS_DISP32
fileoff=0x003CFE5B va=0x007CFE5B target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32 addr=007CFE5A reason=mn=mov ops=eax, dword ptr [0xb78b94] bytes=a1948bb700 operand_refs=ABS_DISP32
fileoff=0x003CFEBE va=0x007CFEBE target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32 addr=007CFEBC reason=mn=inc ops=dword ptr [0xb78b94] bytes=ff05948bb700 operand_refs=ABS_DISP32
fileoff=0x003D033D va=0x007D033D target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32 addr=007D033B reason=mn=cmp ops=dword ptr [0xb78b94], 1 bytes=833d948bb70001 operand_refs=ABS_DISP32
fileoff=0x003D0356 va=0x007D0356 target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32 addr=007D0355 reason=mn=mov ops=eax, dword ptr [0xb78b94] bytes=a1948bb700 operand_refs=ABS_DISP32
fileoff=0x003D0383 va=0x007D0383 target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32 addr=007D0381 reason=mn=dec ops=dword ptr [0xb78b94] bytes=ff0d948bb700 operand_refs=ABS_DISP32
fileoff=0x003D0399 va=0x007D0399 target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32 addr=007D0398 reason=mn=mov ops=eax, dword ptr [0xb78b94] bytes=a1948bb700 operand_refs=ABS_DISP32
fileoff=0x003D03C9 va=0x007D03C9 target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32 addr=007D03C7 reason=mn=cmp ops=dword ptr [0xb78b94], edi bytes=393d948bb700 operand_refs=ABS_DISP32
fileoff=0x003D0670 va=0x007D0670 target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32 addr=007D066E reason=mn=cmp ops=eax, dword ptr [0xb78b94] bytes=3b05948bb700 operand_refs=ABS_DISP32
fileoff=0x003CF700 va=0x007CF700 target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32 addr=007CF6FF reason=mn=mov ops=eax, dword ptr [0xb78b98] bytes=a1988bb700 operand_refs=ABS_DISP32
fileoff=0x003CF745 va=0x007CF745 target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32 addr=007CF743 reason=mn=push ops=dword ptr [0xb78b98] bytes=ff35988bb700 operand_refs=ABS_DISP32
fileoff=0x003CF795 va=0x007CF795 target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32 addr=007CF794 reason=mn=mov ops=dword ptr [0xb78b98], eax bytes=a3988bb700 operand_refs=ABS_DISP32
fileoff=0x003CF7C6 va=0x007CF7C6 target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32 addr=007CF7C5 reason=mn=mov ops=eax, dword ptr [0xb78b98] bytes=a1988bb700 operand_refs=ABS_DISP32
fileoff=0x003CFAB9 va=0x007CFAB9 target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32 addr=007CFAB7 reason=mn=mov ops=edx, dword ptr [0xb78b98] bytes=8b15988bb700 operand_refs=ABS_DISP32
fileoff=0x003CFAF4 va=0x007CFAF4 target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32 addr=007CFAF2 reason=mn=mov ops=ecx, dword ptr [0xb78b98] bytes=8b0d988bb700 operand_refs=ABS_DISP32
fileoff=0x003CFB20 va=0x007CFB20 target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32 addr=007CFB1E reason=mn=mov ops=edx, dword ptr [0xb78b98] bytes=8b15988bb700 operand_refs=ABS_DISP32
fileoff=0x003CFE39 va=0x007CFE39 target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32 addr=007CFE37 reason=mn=push ops=dword ptr [0xb78b98] bytes=ff35988bb700 operand_refs=ABS_DISP32
fileoff=0x003CFE56 va=0x007CFE56 target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32 addr=007CFE55 reason=mn=mov ops=dword ptr [0xb78b98], eax bytes=a3988bb700 operand_refs=ABS_DISP32
fileoff=0x003CFE61 va=0x007CFE61 target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32 addr=007CFE5F reason=mn=mov ops=ecx, dword ptr [0xb78b98] bytes=8b0d988bb700 operand_refs=ABS_DISP32
fileoff=0x003D035C va=0x007D035C target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32 addr=007D035A reason=mn=mov ops=edx, dword ptr [0xb78b98] bytes=8b15988bb700 operand_refs=ABS_DISP32
fileoff=0x003D03A9 va=0x007D03A9 target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32 addr=007D03A7 reason=mn=push ops=dword ptr [0xb78b98] bytes=ff35988bb700 operand_refs=ABS_DISP32
fileoff=0x003D03C1 va=0x007D03C1 target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32 addr=007D03BF reason=mn=mov ops=ebx, dword ptr [0xb78b98] bytes=8b1d988bb700 operand_refs=ABS_DISP32
fileoff=0x003C9424 va=0x007C9424 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32 addr=007C9422 reason=mn=push ops=dword ptr [0xb78b9c] bytes=ff359c8bb700 operand_refs=ABS_DISP32
fileoff=0x003C94AF va=0x007C94AF target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32 addr=007C94AD reason=mn=push ops=dword ptr [0xb78b9c] bytes=ff359c8bb700 operand_refs=ABS_DISP32
fileoff=0x003CF6CB va=0x007CF6CB target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32 addr=007CF6CA reason=mn=mov ops=dword ptr [0xb78b9c], eax bytes=a39c8bb700 operand_refs=ABS_DISP32
fileoff=0x003CF6DC va=0x007CF6DC target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32 addr=007CF6DA reason=mn=push ops=dword ptr [0xb78b9c] bytes=ff359c8bb700 operand_refs=ABS_DISP32
fileoff=0x003CF72F va=0x007CF72F target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32 addr=007CF72D reason=mn=push ops=dword ptr [0xb78b9c] bytes=ff359c8bb700 operand_refs=ABS_DISP32
fileoff=0x003CF74D va=0x007CF74D target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32 addr=007CF74B reason=mn=push ops=dword ptr [0xb78b9c] bytes=ff359c8bb700 operand_refs=ABS_DISP32
fileoff=0x003CF755 va=0x007CF755 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32 addr=007CF753 reason=mn=push ops=dword ptr [0xb78b9c] bytes=ff359c8bb700 operand_refs=ABS_DISP32
fileoff=0x003CF788 va=0x007CF788 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32 addr=007CF786 reason=mn=push ops=dword ptr [0xb78b9c] bytes=ff359c8bb700 operand_refs=ABS_DISP32
fileoff=0x003CFAA8 va=0x007CFAA8 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32 addr=007CFAA6 reason=mn=push ops=dword ptr [0xb78b9c] bytes=ff359c8bb700 operand_refs=ABS_DISP32
fileoff=0x003CFE40 va=0x007CFE40 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32 addr=007CFE3E reason=mn=push ops=dword ptr [0xb78b9c] bytes=ff359c8bb700 operand_refs=ABS_DISP32
fileoff=0x003CFE71 va=0x007CFE71 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32 addr=007CFE6F reason=mn=push ops=dword ptr [0xb78b9c] bytes=ff359c8bb700 operand_refs=ABS_DISP32
fileoff=0x003CFEA5 va=0x007CFEA5 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32 addr=007CFEA3 reason=mn=push ops=dword ptr [0xb78b9c] bytes=ff359c8bb700 operand_refs=ABS_DISP32
fileoff=0x003D034B va=0x007D034B target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32 addr=007D0349 reason=mn=push ops=dword ptr [0xb78b9c] bytes=ff359c8bb700 operand_refs=ABS_DISP32
fileoff=0x003D0FF6 va=0x007D0FF6 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32 addr=007D0FF4 reason=mn=push ops=dword ptr [0xb78b9c] bytes=ff359c8bb700 operand_refs=ABS_DISP32
fileoff=0x003D1049 va=0x007D1049 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32 addr=007D1047 reason=mn=push ops=dword ptr [0xb78b9c] bytes=ff359c8bb700 operand_refs=ABS_DISP32
fileoff=0x003D10B2 va=0x007D10B2 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32 addr=007D10B0 reason=mn=push ops=dword ptr [0xb78b9c] bytes=ff359c8bb700 operand_refs=ABS_DISP32
fileoff=0x003D33C5 va=0x007D33C5 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32 addr=007D33C3 reason=mn=push ops=dword ptr [0xb78b9c] bytes=ff359c8bb700 operand_refs=ABS_DISP32

== HIT CONTEXT 12 BEFORE / 12 AFTER + NEAREST ret/int3 ==
hit_count=46
HIT addr=0x007C9422 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32
     007C9405  50                       push     eax
     007C9406  e8dd630000               call     0x7cf7e8
     007C940B  6a09                     push     9
     007C940D  e844460000               call     0x7cda56
     007C9412  83c40c                   add      esp, 0xc
     007C9415  5e                       pop      esi
     007C9416  c3                       ret      
     007C9417  6a09                     push     9
     007C9419  e838460000               call     0x7cda56
     007C941E  59                       pop      ecx
     007C941F  56                       push     esi
     007C9420  6a00                     push     0
  >> 007C9422  ff359c8bb700             push     dword ptr [0xb78b9c]
     007C9428  ff157c127e00             call     dword ptr [0x7e127c]
     007C942E  5e                       pop      esi
     007C942F  c3                       ret      
     007C9430  ff35c482b700             push     dword ptr [0xb782c4]
     007C9436  ff742408                 push     dword ptr [esp + 8]
     007C943A  e803000000               call     0x7c9442
     007C943F  59                       pop      ecx
     007C9440  59                       pop      ecx
     007C9441  c3                       ret      
     007C9442  837c2404e0               cmp      dword ptr [esp + 4], -0x20
     007C9447  7722                     ja       0x7c946b
     007C9449  ff742404                 push     dword ptr [esp + 4]
  nearest_preceding_ret_int3=0x007C9416
  nearest_following_ret_int3=0x007C942F
HIT addr=0x007C94AD target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32
     007C9495  85ff                     test     edi, edi
     007C9497  7404                     je       0x7c949d
     007C9499  8bc7                     mov      eax, edi
     007C949B  eb1c                     jmp      0x7c94b9
     007C949D  85f6                     test     esi, esi
     007C949F  7503                     jne      0x7c94a4
     007C94A1  6a01                     push     1
     007C94A3  5e                       pop      esi
     007C94A4  83c60f                   add      esi, 0xf
     007C94A7  83e6f0                   and      esi, 0xfffffff0
     007C94AA  56                       push     esi
     007C94AB  6a00                     push     0
  >> 007C94AD  ff359c8bb700             push     dword ptr [0xb78b9c]
     007C94B3  ff1578127e00             call     dword ptr [0x7e1278]
     007C94B9  5f                       pop      edi
     007C94BA  5e                       pop      esi
     007C94BB  c3                       ret      
     007C94BC  55                       push     ebp
     007C94BD  8bec                     mov      ebp, esp
     007C94BF  56                       push     esi
     007C94C0  ff7514                   push     dword ptr [ebp + 0x14]
     007C94C3  e8311f0000               call     0x7cb3f9
     007C94C8  ff7514                   push     dword ptr [ebp + 0x14]
     007C94CB  ff7510                   push     dword ptr [ebp + 0x10]
     007C94CE  ff750c                   push     dword ptr [ebp + 0xc]
  nearest_preceding_ret_int3=0x007C946D
  nearest_following_ret_int3=0x007C94BB
HIT addr=0x007CF6CA target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32
     007CF6AC  c3                       ret      
     007CF6AD  33c0                     xor      eax, eax
     007CF6AF  c9                       leave    
     007CF6B0  c3                       ret      
     007CF6B1  33c0                     xor      eax, eax
     007CF6B3  6a00                     push     0
     007CF6B5  39442408                 cmp      dword ptr [esp + 8], eax
     007CF6B9  6800100000               push     0x1000
     007CF6BE  0f94c0                   sete     al
     007CF6C1  50                       push     eax
     007CF6C2  ff1598127e00             call     dword ptr [0x7e1298]
     007CF6C8  85c0                     test     eax, eax
  >> 007CF6CA  a39c8bb700               mov      dword ptr [0xb78b9c], eax
     007CF6CF  7415                     je       0x7cf6e6
     007CF6D1  e8a9000000               call     0x7cf77f
     007CF6D6  85c0                     test     eax, eax
     007CF6D8  750f                     jne      0x7cf6e9
     007CF6DA  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CF6E0  ff1590117e00             call     dword ptr [0x7e1190]
     007CF6E6  33c0                     xor      eax, eax
     007CF6E8  c3                       ret      
     007CF6E9  6a01                     push     1
     007CF6EB  58                       pop      eax
     007CF6EC  c3                       ret      
     007CF6ED  53                       push     ebx
  nearest_preceding_ret_int3=0x007CF6B0
  nearest_following_ret_int3=0x007CF6E8
HIT addr=0x007CF6DA target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32
     007CF6B3  6a00                     push     0
     007CF6B5  39442408                 cmp      dword ptr [esp + 8], eax
     007CF6B9  6800100000               push     0x1000
     007CF6BE  0f94c0                   sete     al
     007CF6C1  50                       push     eax
     007CF6C2  ff1598127e00             call     dword ptr [0x7e1298]
     007CF6C8  85c0                     test     eax, eax
     007CF6CA  a39c8bb700               mov      dword ptr [0xb78b9c], eax
     007CF6CF  7415                     je       0x7cf6e6
     007CF6D1  e8a9000000               call     0x7cf77f
     007CF6D6  85c0                     test     eax, eax
     007CF6D8  750f                     jne      0x7cf6e9
  >> 007CF6DA  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CF6E0  ff1590117e00             call     dword ptr [0x7e1190]
     007CF6E6  33c0                     xor      eax, eax
     007CF6E8  c3                       ret      
     007CF6E9  6a01                     push     1
     007CF6EB  58                       pop      eax
     007CF6EC  c3                       ret      
     007CF6ED  53                       push     ebx
     007CF6EE  33db                     xor      ebx, ebx
     007CF6F0  391d948bb700             cmp      dword ptr [0xb78b94], ebx
     007CF6F6  55                       push     ebp
     007CF6F7  8b2d7c127e00             mov      ebp, dword ptr [0x7e127c]
     007CF6FD  7e44                     jle      0x7cf743
  nearest_preceding_ret_int3=0x007CF6B0
  nearest_following_ret_int3=0x007CF6E8
HIT addr=0x007CF6F0 target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32
     007CF6D1  e8a9000000               call     0x7cf77f
     007CF6D6  85c0                     test     eax, eax
     007CF6D8  750f                     jne      0x7cf6e9
     007CF6DA  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CF6E0  ff1590117e00             call     dword ptr [0x7e1190]
     007CF6E6  33c0                     xor      eax, eax
     007CF6E8  c3                       ret      
     007CF6E9  6a01                     push     1
     007CF6EB  58                       pop      eax
     007CF6EC  c3                       ret      
     007CF6ED  53                       push     ebx
     007CF6EE  33db                     xor      ebx, ebx
  >> 007CF6F0  391d948bb700             cmp      dword ptr [0xb78b94], ebx
     007CF6F6  55                       push     ebp
     007CF6F7  8b2d7c127e00             mov      ebp, dword ptr [0x7e127c]
     007CF6FD  7e44                     jle      0x7cf743
     007CF6FF  a1988bb700               mov      eax, dword ptr [0xb78b98]
     007CF704  56                       push     esi
     007CF705  57                       push     edi
     007CF706  8b3d90127e00             mov      edi, dword ptr [0x7e1290]
     007CF70C  8d700c                   lea      esi, [eax + 0xc]
     007CF70F  6800400000               push     0x4000
     007CF714  6800001000               push     0x100000
     007CF719  ff36                     push     dword ptr [esi]
     007CF71B  ffd7                     call     edi
  nearest_preceding_ret_int3=0x007CF6EC
  nearest_following_ret_int3=0x007CF761
HIT addr=0x007CF6FF target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32
     007CF6E0  ff1590117e00             call     dword ptr [0x7e1190]
     007CF6E6  33c0                     xor      eax, eax
     007CF6E8  c3                       ret      
     007CF6E9  6a01                     push     1
     007CF6EB  58                       pop      eax
     007CF6EC  c3                       ret      
     007CF6ED  53                       push     ebx
     007CF6EE  33db                     xor      ebx, ebx
     007CF6F0  391d948bb700             cmp      dword ptr [0xb78b94], ebx
     007CF6F6  55                       push     ebp
     007CF6F7  8b2d7c127e00             mov      ebp, dword ptr [0x7e127c]
     007CF6FD  7e44                     jle      0x7cf743
  >> 007CF6FF  a1988bb700               mov      eax, dword ptr [0xb78b98]
     007CF704  56                       push     esi
     007CF705  57                       push     edi
     007CF706  8b3d90127e00             mov      edi, dword ptr [0x7e1290]
     007CF70C  8d700c                   lea      esi, [eax + 0xc]
     007CF70F  6800400000               push     0x4000
     007CF714  6800001000               push     0x100000
     007CF719  ff36                     push     dword ptr [esi]
     007CF71B  ffd7                     call     edi
     007CF71D  6800800000               push     0x8000
     007CF722  6a00                     push     0
     007CF724  ff36                     push     dword ptr [esi]
     007CF726  ffd7                     call     edi
  nearest_preceding_ret_int3=0x007CF6EC
  nearest_following_ret_int3=0x007CF761
HIT addr=0x007CF72D target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32
     007CF706  8b3d90127e00             mov      edi, dword ptr [0x7e1290]
     007CF70C  8d700c                   lea      esi, [eax + 0xc]
     007CF70F  6800400000               push     0x4000
     007CF714  6800001000               push     0x100000
     007CF719  ff36                     push     dword ptr [esi]
     007CF71B  ffd7                     call     edi
     007CF71D  6800800000               push     0x8000
     007CF722  6a00                     push     0
     007CF724  ff36                     push     dword ptr [esi]
     007CF726  ffd7                     call     edi
     007CF728  ff7604                   push     dword ptr [esi + 4]
     007CF72B  6a00                     push     0
  >> 007CF72D  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CF733  ffd5                     call     ebp
     007CF735  83c614                   add      esi, 0x14
     007CF738  43                       inc      ebx
     007CF739  3b1d948bb700             cmp      ebx, dword ptr [0xb78b94]
     007CF73F  7cce                     jl       0x7cf70f
     007CF741  5f                       pop      edi
     007CF742  5e                       pop      esi
     007CF743  ff35988bb700             push     dword ptr [0xb78b98]
     007CF749  6a00                     push     0
     007CF74B  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CF751  ffd5                     call     ebp
     007CF753  ff359c8bb700             push     dword ptr [0xb78b9c]
  nearest_preceding_ret_int3=0x007CF6EC
  nearest_following_ret_int3=0x007CF761
HIT addr=0x007CF739 target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32
     007CF719  ff36                     push     dword ptr [esi]
     007CF71B  ffd7                     call     edi
     007CF71D  6800800000               push     0x8000
     007CF722  6a00                     push     0
     007CF724  ff36                     push     dword ptr [esi]
     007CF726  ffd7                     call     edi
     007CF728  ff7604                   push     dword ptr [esi + 4]
     007CF72B  6a00                     push     0
     007CF72D  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CF733  ffd5                     call     ebp
     007CF735  83c614                   add      esi, 0x14
     007CF738  43                       inc      ebx
  >> 007CF739  3b1d948bb700             cmp      ebx, dword ptr [0xb78b94]
     007CF73F  7cce                     jl       0x7cf70f
     007CF741  5f                       pop      edi
     007CF742  5e                       pop      esi
     007CF743  ff35988bb700             push     dword ptr [0xb78b98]
     007CF749  6a00                     push     0
     007CF74B  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CF751  ffd5                     call     ebp
     007CF753  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CF759  ff1590117e00             call     dword ptr [0x7e1190]
     007CF75F  5d                       pop      ebp
     007CF760  5b                       pop      ebx
     007CF761  c3                       ret      
  nearest_preceding_ret_int3=0x007CF6EC
  nearest_following_ret_int3=0x007CF761
HIT addr=0x007CF743 target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32
     007CF724  ff36                     push     dword ptr [esi]
     007CF726  ffd7                     call     edi
     007CF728  ff7604                   push     dword ptr [esi + 4]
     007CF72B  6a00                     push     0
     007CF72D  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CF733  ffd5                     call     ebp
     007CF735  83c614                   add      esi, 0x14
     007CF738  43                       inc      ebx
     007CF739  3b1d948bb700             cmp      ebx, dword ptr [0xb78b94]
     007CF73F  7cce                     jl       0x7cf70f
     007CF741  5f                       pop      edi
     007CF742  5e                       pop      esi
  >> 007CF743  ff35988bb700             push     dword ptr [0xb78b98]
     007CF749  6a00                     push     0
     007CF74B  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CF751  ffd5                     call     ebp
     007CF753  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CF759  ff1590117e00             call     dword ptr [0x7e1190]
     007CF75F  5d                       pop      ebp
     007CF760  5b                       pop      ebx
     007CF761  c3                       ret      
     007CF762  a184c58700               mov      eax, dword ptr [0x87c584]
     007CF767  c3                       ret      
     007CF768  8b442404                 mov      eax, dword ptr [esp + 4]
     007CF76C  3df8030000               cmp      eax, 0x3f8
  nearest_preceding_ret_int3=0x007CF6EC
  nearest_following_ret_int3=0x007CF761
HIT addr=0x007CF74B target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32
     007CF728  ff7604                   push     dword ptr [esi + 4]
     007CF72B  6a00                     push     0
     007CF72D  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CF733  ffd5                     call     ebp
     007CF735  83c614                   add      esi, 0x14
     007CF738  43                       inc      ebx
     007CF739  3b1d948bb700             cmp      ebx, dword ptr [0xb78b94]
     007CF73F  7cce                     jl       0x7cf70f
     007CF741  5f                       pop      edi
     007CF742  5e                       pop      esi
     007CF743  ff35988bb700             push     dword ptr [0xb78b98]
     007CF749  6a00                     push     0
  >> 007CF74B  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CF751  ffd5                     call     ebp
     007CF753  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CF759  ff1590117e00             call     dword ptr [0x7e1190]
     007CF75F  5d                       pop      ebp
     007CF760  5b                       pop      ebx
     007CF761  c3                       ret      
     007CF762  a184c58700               mov      eax, dword ptr [0x87c584]
     007CF767  c3                       ret      
     007CF768  8b442404                 mov      eax, dword ptr [esp + 4]
     007CF76C  3df8030000               cmp      eax, 0x3f8
     007CF771  7603                     jbe      0x7cf776
     007CF773  33c0                     xor      eax, eax
  nearest_preceding_ret_int3=0x007CF6EC
  nearest_following_ret_int3=0x007CF761
HIT addr=0x007CF753 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32
     007CF72D  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CF733  ffd5                     call     ebp
     007CF735  83c614                   add      esi, 0x14
     007CF738  43                       inc      ebx
     007CF739  3b1d948bb700             cmp      ebx, dword ptr [0xb78b94]
     007CF73F  7cce                     jl       0x7cf70f
     007CF741  5f                       pop      edi
     007CF742  5e                       pop      esi
     007CF743  ff35988bb700             push     dword ptr [0xb78b98]
     007CF749  6a00                     push     0
     007CF74B  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CF751  ffd5                     call     ebp
  >> 007CF753  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CF759  ff1590117e00             call     dword ptr [0x7e1190]
     007CF75F  5d                       pop      ebp
     007CF760  5b                       pop      ebx
     007CF761  c3                       ret      
     007CF762  a184c58700               mov      eax, dword ptr [0x87c584]
     007CF767  c3                       ret      
     007CF768  8b442404                 mov      eax, dword ptr [esp + 4]
     007CF76C  3df8030000               cmp      eax, 0x3f8
     007CF771  7603                     jbe      0x7cf776
     007CF773  33c0                     xor      eax, eax
     007CF775  c3                       ret      
     007CF776  6a01                     push     1
  nearest_preceding_ret_int3=0x007CF6EC
  nearest_following_ret_int3=0x007CF761
HIT addr=0x007CF786 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32
     007CF767  c3                       ret      
     007CF768  8b442404                 mov      eax, dword ptr [esp + 4]
     007CF76C  3df8030000               cmp      eax, 0x3f8
     007CF771  7603                     jbe      0x7cf776
     007CF773  33c0                     xor      eax, eax
     007CF775  c3                       ret      
     007CF776  6a01                     push     1
     007CF778  a384c58700               mov      dword ptr [0x87c584], eax
     007CF77D  58                       pop      eax
     007CF77E  c3                       ret      
     007CF77F  6840010000               push     0x140
     007CF784  6a00                     push     0
  >> 007CF786  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CF78C  ff1578127e00             call     dword ptr [0x7e1278]
     007CF792  85c0                     test     eax, eax
     007CF794  a3988bb700               mov      dword ptr [0xb78b98], eax
     007CF799  7501                     jne      0x7cf79c
     007CF79B  c3                       ret      
     007CF79C  8325908bb70000           and      dword ptr [0xb78b90], 0
     007CF7A3  8325948bb70000           and      dword ptr [0xb78b94], 0
     007CF7AA  6a01                     push     1
     007CF7AC  a38c8bb700               mov      dword ptr [0xb78b8c], eax
     007CF7B1  c705848bb70010000000     mov      dword ptr [0xb78b84], 0x10
     007CF7BB  58                       pop      eax
     007CF7BC  c3                       ret      
  nearest_preceding_ret_int3=0x007CF77E
  nearest_following_ret_int3=0x007CF79B
HIT addr=0x007CF794 target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32
     007CF771  7603                     jbe      0x7cf776
     007CF773  33c0                     xor      eax, eax
     007CF775  c3                       ret      
     007CF776  6a01                     push     1
     007CF778  a384c58700               mov      dword ptr [0x87c584], eax
     007CF77D  58                       pop      eax
     007CF77E  c3                       ret      
     007CF77F  6840010000               push     0x140
     007CF784  6a00                     push     0
     007CF786  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CF78C  ff1578127e00             call     dword ptr [0x7e1278]
     007CF792  85c0                     test     eax, eax
  >> 007CF794  a3988bb700               mov      dword ptr [0xb78b98], eax
     007CF799  7501                     jne      0x7cf79c
     007CF79B  c3                       ret      
     007CF79C  8325908bb70000           and      dword ptr [0xb78b90], 0
     007CF7A3  8325948bb70000           and      dword ptr [0xb78b94], 0
     007CF7AA  6a01                     push     1
     007CF7AC  a38c8bb700               mov      dword ptr [0xb78b8c], eax
     007CF7B1  c705848bb70010000000     mov      dword ptr [0xb78b84], 0x10
     007CF7BB  58                       pop      eax
     007CF7BC  c3                       ret      
     007CF7BD  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007CF7C2  8d0c80                   lea      ecx, [eax + eax*4]
     007CF7C5  a1988bb700               mov      eax, dword ptr [0xb78b98]
  nearest_preceding_ret_int3=0x007CF77E
  nearest_following_ret_int3=0x007CF79B
HIT addr=0x007CF7A3 target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32
     007CF778  a384c58700               mov      dword ptr [0x87c584], eax
     007CF77D  58                       pop      eax
     007CF77E  c3                       ret      
     007CF77F  6840010000               push     0x140
     007CF784  6a00                     push     0
     007CF786  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CF78C  ff1578127e00             call     dword ptr [0x7e1278]
     007CF792  85c0                     test     eax, eax
     007CF794  a3988bb700               mov      dword ptr [0xb78b98], eax
     007CF799  7501                     jne      0x7cf79c
     007CF79B  c3                       ret      
     007CF79C  8325908bb70000           and      dword ptr [0xb78b90], 0
  >> 007CF7A3  8325948bb70000           and      dword ptr [0xb78b94], 0
     007CF7AA  6a01                     push     1
     007CF7AC  a38c8bb700               mov      dword ptr [0xb78b8c], eax
     007CF7B1  c705848bb70010000000     mov      dword ptr [0xb78b84], 0x10
     007CF7BB  58                       pop      eax
     007CF7BC  c3                       ret      
     007CF7BD  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007CF7C2  8d0c80                   lea      ecx, [eax + eax*4]
     007CF7C5  a1988bb700               mov      eax, dword ptr [0xb78b98]
     007CF7CA  8d0c88                   lea      ecx, [eax + ecx*4]
     007CF7CD  3bc1                     cmp      eax, ecx
     007CF7CF  7314                     jae      0x7cf7e5
     007CF7D1  8b542404                 mov      edx, dword ptr [esp + 4]
  nearest_preceding_ret_int3=0x007CF79B
  nearest_following_ret_int3=0x007CF7BC
HIT addr=0x007CF7BD target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32
     007CF78C  ff1578127e00             call     dword ptr [0x7e1278]
     007CF792  85c0                     test     eax, eax
     007CF794  a3988bb700               mov      dword ptr [0xb78b98], eax
     007CF799  7501                     jne      0x7cf79c
     007CF79B  c3                       ret      
     007CF79C  8325908bb70000           and      dword ptr [0xb78b90], 0
     007CF7A3  8325948bb70000           and      dword ptr [0xb78b94], 0
     007CF7AA  6a01                     push     1
     007CF7AC  a38c8bb700               mov      dword ptr [0xb78b8c], eax
     007CF7B1  c705848bb70010000000     mov      dword ptr [0xb78b84], 0x10
     007CF7BB  58                       pop      eax
     007CF7BC  c3                       ret      
  >> 007CF7BD  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007CF7C2  8d0c80                   lea      ecx, [eax + eax*4]
     007CF7C5  a1988bb700               mov      eax, dword ptr [0xb78b98]
     007CF7CA  8d0c88                   lea      ecx, [eax + ecx*4]
     007CF7CD  3bc1                     cmp      eax, ecx
     007CF7CF  7314                     jae      0x7cf7e5
     007CF7D1  8b542404                 mov      edx, dword ptr [esp + 4]
     007CF7D5  2b500c                   sub      edx, dword ptr [eax + 0xc]
     007CF7D8  81fa00001000             cmp      edx, 0x100000
     007CF7DE  7207                     jb       0x7cf7e7
     007CF7E0  83c014                   add      eax, 0x14
     007CF7E3  ebe8                     jmp      0x7cf7cd
     007CF7E5  33c0                     xor      eax, eax
  nearest_preceding_ret_int3=0x007CF7BC
  nearest_following_ret_int3=0x007CF7E7
HIT addr=0x007CF7C5 target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32
     007CF794  a3988bb700               mov      dword ptr [0xb78b98], eax
     007CF799  7501                     jne      0x7cf79c
     007CF79B  c3                       ret      
     007CF79C  8325908bb70000           and      dword ptr [0xb78b90], 0
     007CF7A3  8325948bb70000           and      dword ptr [0xb78b94], 0
     007CF7AA  6a01                     push     1
     007CF7AC  a38c8bb700               mov      dword ptr [0xb78b8c], eax
     007CF7B1  c705848bb70010000000     mov      dword ptr [0xb78b84], 0x10
     007CF7BB  58                       pop      eax
     007CF7BC  c3                       ret      
     007CF7BD  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007CF7C2  8d0c80                   lea      ecx, [eax + eax*4]
  >> 007CF7C5  a1988bb700               mov      eax, dword ptr [0xb78b98]
     007CF7CA  8d0c88                   lea      ecx, [eax + ecx*4]
     007CF7CD  3bc1                     cmp      eax, ecx
     007CF7CF  7314                     jae      0x7cf7e5
     007CF7D1  8b542404                 mov      edx, dword ptr [esp + 4]
     007CF7D5  2b500c                   sub      edx, dword ptr [eax + 0xc]
     007CF7D8  81fa00001000             cmp      edx, 0x100000
     007CF7DE  7207                     jb       0x7cf7e7
     007CF7E0  83c014                   add      eax, 0x14
     007CF7E3  ebe8                     jmp      0x7cf7cd
     007CF7E5  33c0                     xor      eax, eax
     007CF7E7  c3                       ret      
     007CF7E8  55                       push     ebp
  nearest_preceding_ret_int3=0x007CF7BC
  nearest_following_ret_int3=0x007CF7E7
HIT addr=0x007CFAA6 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32
     007CFA83  7509                     jne      0x7cfa8e
     007CFA85  836004fe                 and      dword ptr [eax + 4], 0xfffffffe
     007CFA89  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007CFA8E  837808ff                 cmp      dword ptr [eax + 8], -1
     007CFA92  756c                     jne      0x7cfb00
     007CFA94  53                       push     ebx
     007CFA95  6a00                     push     0
     007CFA97  ff700c                   push     dword ptr [eax + 0xc]
     007CFA9A  ffd7                     call     edi
     007CFA9C  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007CFAA1  ff7010                   push     dword ptr [eax + 0x10]
     007CFAA4  6a00                     push     0
  >> 007CFAA6  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CFAAC  ff157c127e00             call     dword ptr [0x7e127c]
     007CFAB2  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007CFAB7  8b15988bb700             mov      edx, dword ptr [0xb78b98]
     007CFABD  8d0480                   lea      eax, [eax + eax*4]
     007CFAC0  c1e002                   shl      eax, 2
     007CFAC3  8bc8                     mov      ecx, eax
     007CFAC5  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007CFACA  2bc8                     sub      ecx, eax
     007CFACC  8d4c11ec                 lea      ecx, [ecx + edx - 0x14]
     007CFAD0  51                       push     ecx
     007CFAD1  8d4814                   lea      ecx, [eax + 0x14]
     007CFAD4  51                       push     ecx
  nearest_preceding_ret_int3=0x007CF7E7
  nearest_following_ret_int3=0x007CFB12
HIT addr=0x007CFAB2 target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32
     007CFA89  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007CFA8E  837808ff                 cmp      dword ptr [eax + 8], -1
     007CFA92  756c                     jne      0x7cfb00
     007CFA94  53                       push     ebx
     007CFA95  6a00                     push     0
     007CFA97  ff700c                   push     dword ptr [eax + 0xc]
     007CFA9A  ffd7                     call     edi
     007CFA9C  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007CFAA1  ff7010                   push     dword ptr [eax + 0x10]
     007CFAA4  6a00                     push     0
     007CFAA6  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CFAAC  ff157c127e00             call     dword ptr [0x7e127c]
  >> 007CFAB2  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007CFAB7  8b15988bb700             mov      edx, dword ptr [0xb78b98]
     007CFABD  8d0480                   lea      eax, [eax + eax*4]
     007CFAC0  c1e002                   shl      eax, 2
     007CFAC3  8bc8                     mov      ecx, eax
     007CFAC5  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007CFACA  2bc8                     sub      ecx, eax
     007CFACC  8d4c11ec                 lea      ecx, [ecx + edx - 0x14]
     007CFAD0  51                       push     ecx
     007CFAD1  8d4814                   lea      ecx, [eax + 0x14]
     007CFAD4  51                       push     ecx
     007CFAD5  50                       push     eax
     007CFAD6  e8b5a5ffff               call     0x7ca090
  nearest_preceding_ret_int3=0x007CF7E7
  nearest_following_ret_int3=0x007CFB12
HIT addr=0x007CFAB7 target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32
     007CFA8E  837808ff                 cmp      dword ptr [eax + 8], -1
     007CFA92  756c                     jne      0x7cfb00
     007CFA94  53                       push     ebx
     007CFA95  6a00                     push     0
     007CFA97  ff700c                   push     dword ptr [eax + 0xc]
     007CFA9A  ffd7                     call     edi
     007CFA9C  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007CFAA1  ff7010                   push     dword ptr [eax + 0x10]
     007CFAA4  6a00                     push     0
     007CFAA6  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CFAAC  ff157c127e00             call     dword ptr [0x7e127c]
     007CFAB2  a1948bb700               mov      eax, dword ptr [0xb78b94]
  >> 007CFAB7  8b15988bb700             mov      edx, dword ptr [0xb78b98]
     007CFABD  8d0480                   lea      eax, [eax + eax*4]
     007CFAC0  c1e002                   shl      eax, 2
     007CFAC3  8bc8                     mov      ecx, eax
     007CFAC5  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007CFACA  2bc8                     sub      ecx, eax
     007CFACC  8d4c11ec                 lea      ecx, [ecx + edx - 0x14]
     007CFAD0  51                       push     ecx
     007CFAD1  8d4814                   lea      ecx, [eax + 0x14]
     007CFAD4  51                       push     ecx
     007CFAD5  50                       push     eax
     007CFAD6  e8b5a5ffff               call     0x7ca090
     007CFADB  8b4508                   mov      eax, dword ptr [ebp + 8]
  nearest_preceding_ret_int3=0x007CF7E7
  nearest_following_ret_int3=0x007CFB12
HIT addr=0x007CFAE1 target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32
     007CFAC0  c1e002                   shl      eax, 2
     007CFAC3  8bc8                     mov      ecx, eax
     007CFAC5  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007CFACA  2bc8                     sub      ecx, eax
     007CFACC  8d4c11ec                 lea      ecx, [ecx + edx - 0x14]
     007CFAD0  51                       push     ecx
     007CFAD1  8d4814                   lea      ecx, [eax + 0x14]
     007CFAD4  51                       push     ecx
     007CFAD5  50                       push     eax
     007CFAD6  e8b5a5ffff               call     0x7ca090
     007CFADB  8b4508                   mov      eax, dword ptr [ebp + 8]
     007CFADE  83c40c                   add      esp, 0xc
  >> 007CFAE1  ff0d948bb700             dec      dword ptr [0xb78b94]
     007CFAE7  3b05908bb700             cmp      eax, dword ptr [0xb78b90]
     007CFAED  7603                     jbe      0x7cfaf2
     007CFAEF  83e814                   sub      eax, 0x14
     007CFAF2  8b0d988bb700             mov      ecx, dword ptr [0xb78b98]
     007CFAF8  890d8c8bb700             mov      dword ptr [0xb78b8c], ecx
     007CFAFE  eb03                     jmp      0x7cfb03
     007CFB00  8b4508                   mov      eax, dword ptr [ebp + 8]
     007CFB03  a3908bb700               mov      dword ptr [0xb78b90], eax
     007CFB08  8935888bb700             mov      dword ptr [0xb78b88], esi
     007CFB0E  5f                       pop      edi
     007CFB0F  5e                       pop      esi
     007CFB10  5b                       pop      ebx
  nearest_preceding_ret_int3=0x007CF7E7
  nearest_following_ret_int3=0x007CFB12
HIT addr=0x007CFAF2 target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32
     007CFACC  8d4c11ec                 lea      ecx, [ecx + edx - 0x14]
     007CFAD0  51                       push     ecx
     007CFAD1  8d4814                   lea      ecx, [eax + 0x14]
     007CFAD4  51                       push     ecx
     007CFAD5  50                       push     eax
     007CFAD6  e8b5a5ffff               call     0x7ca090
     007CFADB  8b4508                   mov      eax, dword ptr [ebp + 8]
     007CFADE  83c40c                   add      esp, 0xc
     007CFAE1  ff0d948bb700             dec      dword ptr [0xb78b94]
     007CFAE7  3b05908bb700             cmp      eax, dword ptr [0xb78b90]
     007CFAED  7603                     jbe      0x7cfaf2
     007CFAEF  83e814                   sub      eax, 0x14
  >> 007CFAF2  8b0d988bb700             mov      ecx, dword ptr [0xb78b98]
     007CFAF8  890d8c8bb700             mov      dword ptr [0xb78b8c], ecx
     007CFAFE  eb03                     jmp      0x7cfb03
     007CFB00  8b4508                   mov      eax, dword ptr [ebp + 8]
     007CFB03  a3908bb700               mov      dword ptr [0xb78b90], eax
     007CFB08  8935888bb700             mov      dword ptr [0xb78b88], esi
     007CFB0E  5f                       pop      edi
     007CFB0F  5e                       pop      esi
     007CFB10  5b                       pop      ebx
     007CFB11  c9                       leave    
     007CFB12  c3                       ret      
     007CFB13  55                       push     ebp
     007CFB14  8bec                     mov      ebp, esp
  nearest_preceding_ret_int3=0x007CF7E7
  nearest_following_ret_int3=0x007CFB12
HIT addr=0x007CFB19 target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32
     007CFAFE  eb03                     jmp      0x7cfb03
     007CFB00  8b4508                   mov      eax, dword ptr [ebp + 8]
     007CFB03  a3908bb700               mov      dword ptr [0xb78b90], eax
     007CFB08  8935888bb700             mov      dword ptr [0xb78b88], esi
     007CFB0E  5f                       pop      edi
     007CFB0F  5e                       pop      esi
     007CFB10  5b                       pop      ebx
     007CFB11  c9                       leave    
     007CFB12  c3                       ret      
     007CFB13  55                       push     ebp
     007CFB14  8bec                     mov      ebp, esp
     007CFB16  83ec14                   sub      esp, 0x14
  >> 007CFB19  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007CFB1E  8b15988bb700             mov      edx, dword ptr [0xb78b98]
     007CFB24  53                       push     ebx
     007CFB25  56                       push     esi
     007CFB26  8d0480                   lea      eax, [eax + eax*4]
     007CFB29  57                       push     edi
     007CFB2A  8d3c82                   lea      edi, [edx + eax*4]
     007CFB2D  8b4508                   mov      eax, dword ptr [ebp + 8]
     007CFB30  897dfc                   mov      dword ptr [ebp - 4], edi
     007CFB33  8d4817                   lea      ecx, [eax + 0x17]
     007CFB36  83e1f0                   and      ecx, 0xfffffff0
     007CFB39  894df0                   mov      dword ptr [ebp - 0x10], ecx
     007CFB3C  c1f904                   sar      ecx, 4
  nearest_preceding_ret_int3=0x007CFB12
  nearest_following_ret_int3=0x007CFE1B
HIT addr=0x007CFB1E target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32
     007CFB00  8b4508                   mov      eax, dword ptr [ebp + 8]
     007CFB03  a3908bb700               mov      dword ptr [0xb78b90], eax
     007CFB08  8935888bb700             mov      dword ptr [0xb78b88], esi
     007CFB0E  5f                       pop      edi
     007CFB0F  5e                       pop      esi
     007CFB10  5b                       pop      ebx
     007CFB11  c9                       leave    
     007CFB12  c3                       ret      
     007CFB13  55                       push     ebp
     007CFB14  8bec                     mov      ebp, esp
     007CFB16  83ec14                   sub      esp, 0x14
     007CFB19  a1948bb700               mov      eax, dword ptr [0xb78b94]
  >> 007CFB1E  8b15988bb700             mov      edx, dword ptr [0xb78b98]
     007CFB24  53                       push     ebx
     007CFB25  56                       push     esi
     007CFB26  8d0480                   lea      eax, [eax + eax*4]
     007CFB29  57                       push     edi
     007CFB2A  8d3c82                   lea      edi, [edx + eax*4]
     007CFB2D  8b4508                   mov      eax, dword ptr [ebp + 8]
     007CFB30  897dfc                   mov      dword ptr [ebp - 4], edi
     007CFB33  8d4817                   lea      ecx, [eax + 0x17]
     007CFB36  83e1f0                   and      ecx, 0xfffffff0
     007CFB39  894df0                   mov      dword ptr [ebp - 0x10], ecx
     007CFB3C  c1f904                   sar      ecx, 4
     007CFB3F  49                       dec      ecx
  nearest_preceding_ret_int3=0x007CFB12
  nearest_following_ret_int3=0x007CFE1B
HIT addr=0x007CFE1C target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32
     007CFDFD  8b4dfc                   mov      ecx, dword ptr [ebp - 4]
     007CFE00  3b0d888bb700             cmp      ecx, dword ptr [0xb78b88]
     007CFE06  7507                     jne      0x7cfe0f
     007CFE08  8325908bb70000           and      dword ptr [0xb78b90], 0
     007CFE0F  8b4dfc                   mov      ecx, dword ptr [ebp - 4]
     007CFE12  8908                     mov      dword ptr [eax], ecx
     007CFE14  8d4204                   lea      eax, [edx + 4]
     007CFE17  5f                       pop      edi
     007CFE18  5e                       pop      esi
     007CFE19  5b                       pop      ebx
     007CFE1A  c9                       leave    
     007CFE1B  c3                       ret      
  >> 007CFE1C  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007CFE21  8b0d848bb700             mov      ecx, dword ptr [0xb78b84]
     007CFE27  56                       push     esi
     007CFE28  57                       push     edi
     007CFE29  33ff                     xor      edi, edi
     007CFE2B  3bc1                     cmp      eax, ecx
     007CFE2D  7530                     jne      0x7cfe5f
     007CFE2F  8d448950                 lea      eax, [ecx + ecx*4 + 0x50]
     007CFE33  c1e002                   shl      eax, 2
     007CFE36  50                       push     eax
     007CFE37  ff35988bb700             push     dword ptr [0xb78b98]
     007CFE3D  57                       push     edi
     007CFE3E  ff359c8bb700             push     dword ptr [0xb78b9c]
  nearest_preceding_ret_int3=0x007CFE1B
  nearest_following_ret_int3=0x007CFECC
HIT addr=0x007CFE37 target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32
     007CFE1A  c9                       leave    
     007CFE1B  c3                       ret      
     007CFE1C  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007CFE21  8b0d848bb700             mov      ecx, dword ptr [0xb78b84]
     007CFE27  56                       push     esi
     007CFE28  57                       push     edi
     007CFE29  33ff                     xor      edi, edi
     007CFE2B  3bc1                     cmp      eax, ecx
     007CFE2D  7530                     jne      0x7cfe5f
     007CFE2F  8d448950                 lea      eax, [ecx + ecx*4 + 0x50]
     007CFE33  c1e002                   shl      eax, 2
     007CFE36  50                       push     eax
  >> 007CFE37  ff35988bb700             push     dword ptr [0xb78b98]
     007CFE3D  57                       push     edi
     007CFE3E  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CFE44  ff15a4127e00             call     dword ptr [0x7e12a4]
     007CFE4A  3bc7                     cmp      eax, edi
     007CFE4C  7461                     je       0x7cfeaf
     007CFE4E  8305848bb70010           add      dword ptr [0xb78b84], 0x10
     007CFE55  a3988bb700               mov      dword ptr [0xb78b98], eax
     007CFE5A  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007CFE5F  8b0d988bb700             mov      ecx, dword ptr [0xb78b98]
     007CFE65  68c4410000               push     0x41c4
     007CFE6A  6a08                     push     8
     007CFE6C  8d0480                   lea      eax, [eax + eax*4]
  nearest_preceding_ret_int3=0x007CFE1B
  nearest_following_ret_int3=0x007CFECC
HIT addr=0x007CFE3E target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32
     007CFE1C  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007CFE21  8b0d848bb700             mov      ecx, dword ptr [0xb78b84]
     007CFE27  56                       push     esi
     007CFE28  57                       push     edi
     007CFE29  33ff                     xor      edi, edi
     007CFE2B  3bc1                     cmp      eax, ecx
     007CFE2D  7530                     jne      0x7cfe5f
     007CFE2F  8d448950                 lea      eax, [ecx + ecx*4 + 0x50]
     007CFE33  c1e002                   shl      eax, 2
     007CFE36  50                       push     eax
     007CFE37  ff35988bb700             push     dword ptr [0xb78b98]
     007CFE3D  57                       push     edi
  >> 007CFE3E  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CFE44  ff15a4127e00             call     dword ptr [0x7e12a4]
     007CFE4A  3bc7                     cmp      eax, edi
     007CFE4C  7461                     je       0x7cfeaf
     007CFE4E  8305848bb70010           add      dword ptr [0xb78b84], 0x10
     007CFE55  a3988bb700               mov      dword ptr [0xb78b98], eax
     007CFE5A  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007CFE5F  8b0d988bb700             mov      ecx, dword ptr [0xb78b98]
     007CFE65  68c4410000               push     0x41c4
     007CFE6A  6a08                     push     8
     007CFE6C  8d0480                   lea      eax, [eax + eax*4]
     007CFE6F  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CFE75  8d3481                   lea      esi, [ecx + eax*4]
  nearest_preceding_ret_int3=0x007CFE1B
  nearest_following_ret_int3=0x007CFECC
HIT addr=0x007CFE55 target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32
     007CFE2B  3bc1                     cmp      eax, ecx
     007CFE2D  7530                     jne      0x7cfe5f
     007CFE2F  8d448950                 lea      eax, [ecx + ecx*4 + 0x50]
     007CFE33  c1e002                   shl      eax, 2
     007CFE36  50                       push     eax
     007CFE37  ff35988bb700             push     dword ptr [0xb78b98]
     007CFE3D  57                       push     edi
     007CFE3E  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CFE44  ff15a4127e00             call     dword ptr [0x7e12a4]
     007CFE4A  3bc7                     cmp      eax, edi
     007CFE4C  7461                     je       0x7cfeaf
     007CFE4E  8305848bb70010           add      dword ptr [0xb78b84], 0x10
  >> 007CFE55  a3988bb700               mov      dword ptr [0xb78b98], eax
     007CFE5A  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007CFE5F  8b0d988bb700             mov      ecx, dword ptr [0xb78b98]
     007CFE65  68c4410000               push     0x41c4
     007CFE6A  6a08                     push     8
     007CFE6C  8d0480                   lea      eax, [eax + eax*4]
     007CFE6F  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CFE75  8d3481                   lea      esi, [ecx + eax*4]
     007CFE78  ff1578127e00             call     dword ptr [0x7e1278]
     007CFE7E  3bc7                     cmp      eax, edi
     007CFE80  894610                   mov      dword ptr [esi + 0x10], eax
     007CFE83  742a                     je       0x7cfeaf
     007CFE85  6a04                     push     4
  nearest_preceding_ret_int3=0x007CFE1B
  nearest_following_ret_int3=0x007CFECC
HIT addr=0x007CFE5A target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32
     007CFE2D  7530                     jne      0x7cfe5f
     007CFE2F  8d448950                 lea      eax, [ecx + ecx*4 + 0x50]
     007CFE33  c1e002                   shl      eax, 2
     007CFE36  50                       push     eax
     007CFE37  ff35988bb700             push     dword ptr [0xb78b98]
     007CFE3D  57                       push     edi
     007CFE3E  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CFE44  ff15a4127e00             call     dword ptr [0x7e12a4]
     007CFE4A  3bc7                     cmp      eax, edi
     007CFE4C  7461                     je       0x7cfeaf
     007CFE4E  8305848bb70010           add      dword ptr [0xb78b84], 0x10
     007CFE55  a3988bb700               mov      dword ptr [0xb78b98], eax
  >> 007CFE5A  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007CFE5F  8b0d988bb700             mov      ecx, dword ptr [0xb78b98]
     007CFE65  68c4410000               push     0x41c4
     007CFE6A  6a08                     push     8
     007CFE6C  8d0480                   lea      eax, [eax + eax*4]
     007CFE6F  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CFE75  8d3481                   lea      esi, [ecx + eax*4]
     007CFE78  ff1578127e00             call     dword ptr [0x7e1278]
     007CFE7E  3bc7                     cmp      eax, edi
     007CFE80  894610                   mov      dword ptr [esi + 0x10], eax
     007CFE83  742a                     je       0x7cfeaf
     007CFE85  6a04                     push     4
     007CFE87  6800200000               push     0x2000
  nearest_preceding_ret_int3=0x007CFE1B
  nearest_following_ret_int3=0x007CFECC
HIT addr=0x007CFE5F target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32
     007CFE2F  8d448950                 lea      eax, [ecx + ecx*4 + 0x50]
     007CFE33  c1e002                   shl      eax, 2
     007CFE36  50                       push     eax
     007CFE37  ff35988bb700             push     dword ptr [0xb78b98]
     007CFE3D  57                       push     edi
     007CFE3E  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CFE44  ff15a4127e00             call     dword ptr [0x7e12a4]
     007CFE4A  3bc7                     cmp      eax, edi
     007CFE4C  7461                     je       0x7cfeaf
     007CFE4E  8305848bb70010           add      dword ptr [0xb78b84], 0x10
     007CFE55  a3988bb700               mov      dword ptr [0xb78b98], eax
     007CFE5A  a1948bb700               mov      eax, dword ptr [0xb78b94]
  >> 007CFE5F  8b0d988bb700             mov      ecx, dword ptr [0xb78b98]
     007CFE65  68c4410000               push     0x41c4
     007CFE6A  6a08                     push     8
     007CFE6C  8d0480                   lea      eax, [eax + eax*4]
     007CFE6F  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CFE75  8d3481                   lea      esi, [ecx + eax*4]
     007CFE78  ff1578127e00             call     dword ptr [0x7e1278]
     007CFE7E  3bc7                     cmp      eax, edi
     007CFE80  894610                   mov      dword ptr [esi + 0x10], eax
     007CFE83  742a                     je       0x7cfeaf
     007CFE85  6a04                     push     4
     007CFE87  6800200000               push     0x2000
     007CFE8C  6800001000               push     0x100000
  nearest_preceding_ret_int3=0x007CFE1B
  nearest_following_ret_int3=0x007CFECC
HIT addr=0x007CFE6F target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32
     007CFE3D  57                       push     edi
     007CFE3E  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CFE44  ff15a4127e00             call     dword ptr [0x7e12a4]
     007CFE4A  3bc7                     cmp      eax, edi
     007CFE4C  7461                     je       0x7cfeaf
     007CFE4E  8305848bb70010           add      dword ptr [0xb78b84], 0x10
     007CFE55  a3988bb700               mov      dword ptr [0xb78b98], eax
     007CFE5A  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007CFE5F  8b0d988bb700             mov      ecx, dword ptr [0xb78b98]
     007CFE65  68c4410000               push     0x41c4
     007CFE6A  6a08                     push     8
     007CFE6C  8d0480                   lea      eax, [eax + eax*4]
  >> 007CFE6F  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CFE75  8d3481                   lea      esi, [ecx + eax*4]
     007CFE78  ff1578127e00             call     dword ptr [0x7e1278]
     007CFE7E  3bc7                     cmp      eax, edi
     007CFE80  894610                   mov      dword ptr [esi + 0x10], eax
     007CFE83  742a                     je       0x7cfeaf
     007CFE85  6a04                     push     4
     007CFE87  6800200000               push     0x2000
     007CFE8C  6800001000               push     0x100000
     007CFE91  57                       push     edi
     007CFE92  ff1594127e00             call     dword ptr [0x7e1294]
     007CFE98  3bc7                     cmp      eax, edi
     007CFE9A  89460c                   mov      dword ptr [esi + 0xc], eax
  nearest_preceding_ret_int3=0x007CFE1B
  nearest_following_ret_int3=0x007CFECC
HIT addr=0x007CFEA3 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32
     007CFE80  894610                   mov      dword ptr [esi + 0x10], eax
     007CFE83  742a                     je       0x7cfeaf
     007CFE85  6a04                     push     4
     007CFE87  6800200000               push     0x2000
     007CFE8C  6800001000               push     0x100000
     007CFE91  57                       push     edi
     007CFE92  ff1594127e00             call     dword ptr [0x7e1294]
     007CFE98  3bc7                     cmp      eax, edi
     007CFE9A  89460c                   mov      dword ptr [esi + 0xc], eax
     007CFE9D  7514                     jne      0x7cfeb3
     007CFE9F  ff7610                   push     dword ptr [esi + 0x10]
     007CFEA2  57                       push     edi
  >> 007CFEA3  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CFEA9  ff157c127e00             call     dword ptr [0x7e127c]
     007CFEAF  33c0                     xor      eax, eax
     007CFEB1  eb17                     jmp      0x7cfeca
     007CFEB3  834e08ff                 or       dword ptr [esi + 8], 0xffffffff
     007CFEB7  893e                     mov      dword ptr [esi], edi
     007CFEB9  897e04                   mov      dword ptr [esi + 4], edi
     007CFEBC  ff05948bb700             inc      dword ptr [0xb78b94]
     007CFEC2  8b4610                   mov      eax, dword ptr [esi + 0x10]
     007CFEC5  8308ff                   or       dword ptr [eax], 0xffffffff
     007CFEC8  8bc6                     mov      eax, esi
     007CFECA  5f                       pop      edi
     007CFECB  5e                       pop      esi
  nearest_preceding_ret_int3=0x007CFE1B
  nearest_following_ret_int3=0x007CFECC
HIT addr=0x007CFEBC target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32
     007CFE98  3bc7                     cmp      eax, edi
     007CFE9A  89460c                   mov      dword ptr [esi + 0xc], eax
     007CFE9D  7514                     jne      0x7cfeb3
     007CFE9F  ff7610                   push     dword ptr [esi + 0x10]
     007CFEA2  57                       push     edi
     007CFEA3  ff359c8bb700             push     dword ptr [0xb78b9c]
     007CFEA9  ff157c127e00             call     dword ptr [0x7e127c]
     007CFEAF  33c0                     xor      eax, eax
     007CFEB1  eb17                     jmp      0x7cfeca
     007CFEB3  834e08ff                 or       dword ptr [esi + 8], 0xffffffff
     007CFEB7  893e                     mov      dword ptr [esi], edi
     007CFEB9  897e04                   mov      dword ptr [esi + 4], edi
  >> 007CFEBC  ff05948bb700             inc      dword ptr [0xb78b94]
     007CFEC2  8b4610                   mov      eax, dword ptr [esi + 0x10]
     007CFEC5  8308ff                   or       dword ptr [eax], 0xffffffff
     007CFEC8  8bc6                     mov      eax, esi
     007CFECA  5f                       pop      edi
     007CFECB  5e                       pop      esi
     007CFECC  c3                       ret      
     007CFECD  55                       push     ebp
     007CFECE  8bec                     mov      ebp, esp
     007CFED0  51                       push     ecx
     007CFED1  8b4d08                   mov      ecx, dword ptr [ebp + 8]
     007CFED4  53                       push     ebx
     007CFED5  56                       push     esi
  nearest_preceding_ret_int3=0x007CFE1B
  nearest_following_ret_int3=0x007CFECC
HIT addr=0x007D033B target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32
     007D030B  83a488c400000000         and      dword ptr [eax + ecx*4 + 0xc4], 0
     007D0313  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007D0318  8b4010                   mov      eax, dword ptr [eax + 0x10]
     007D031B  fe4843                   dec      byte ptr [eax + 0x43]
     007D031E  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007D0323  8b4810                   mov      ecx, dword ptr [eax + 0x10]
     007D0326  80794300                 cmp      byte ptr [ecx + 0x43], 0
     007D032A  7509                     jne      0x7d0335
     007D032C  836004fe                 and      dword ptr [eax + 4], 0xfffffffe
     007D0330  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007D0335  837808ff                 cmp      dword ptr [eax + 8], -1
     007D0339  754c                     jne      0x7d0387
  >> 007D033B  833d948bb70001           cmp      dword ptr [0xb78b94], 1
     007D0342  7e43                     jle      0x7d0387
     007D0344  ff7010                   push     dword ptr [eax + 0x10]
     007D0347  6a00                     push     0
     007D0349  ff359c8bb700             push     dword ptr [0xb78b9c]
     007D034F  ff157c127e00             call     dword ptr [0x7e127c]
     007D0355  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007D035A  8b15988bb700             mov      edx, dword ptr [0xb78b98]
     007D0360  8d0480                   lea      eax, [eax + eax*4]
     007D0363  c1e002                   shl      eax, 2
     007D0366  8bc8                     mov      ecx, eax
     007D0368  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007D036D  2bc8                     sub      ecx, eax
  nearest_preceding_ret_int3=0x007D02BD
  nearest_following_ret_int3=0x007D038E
HIT addr=0x007D0349 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32
     007D031E  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007D0323  8b4810                   mov      ecx, dword ptr [eax + 0x10]
     007D0326  80794300                 cmp      byte ptr [ecx + 0x43], 0
     007D032A  7509                     jne      0x7d0335
     007D032C  836004fe                 and      dword ptr [eax + 4], 0xfffffffe
     007D0330  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007D0335  837808ff                 cmp      dword ptr [eax + 8], -1
     007D0339  754c                     jne      0x7d0387
     007D033B  833d948bb70001           cmp      dword ptr [0xb78b94], 1
     007D0342  7e43                     jle      0x7d0387
     007D0344  ff7010                   push     dword ptr [eax + 0x10]
     007D0347  6a00                     push     0
  >> 007D0349  ff359c8bb700             push     dword ptr [0xb78b9c]
     007D034F  ff157c127e00             call     dword ptr [0x7e127c]
     007D0355  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007D035A  8b15988bb700             mov      edx, dword ptr [0xb78b98]
     007D0360  8d0480                   lea      eax, [eax + eax*4]
     007D0363  c1e002                   shl      eax, 2
     007D0366  8bc8                     mov      ecx, eax
     007D0368  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007D036D  2bc8                     sub      ecx, eax
     007D036F  8d4c11ec                 lea      ecx, [ecx + edx - 0x14]
     007D0373  51                       push     ecx
     007D0374  8d4814                   lea      ecx, [eax + 0x14]
     007D0377  51                       push     ecx
  nearest_preceding_ret_int3=0x007D02BD
  nearest_following_ret_int3=0x007D038E
HIT addr=0x007D0355 target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32
     007D0326  80794300                 cmp      byte ptr [ecx + 0x43], 0
     007D032A  7509                     jne      0x7d0335
     007D032C  836004fe                 and      dword ptr [eax + 4], 0xfffffffe
     007D0330  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007D0335  837808ff                 cmp      dword ptr [eax + 8], -1
     007D0339  754c                     jne      0x7d0387
     007D033B  833d948bb70001           cmp      dword ptr [0xb78b94], 1
     007D0342  7e43                     jle      0x7d0387
     007D0344  ff7010                   push     dword ptr [eax + 0x10]
     007D0347  6a00                     push     0
     007D0349  ff359c8bb700             push     dword ptr [0xb78b9c]
     007D034F  ff157c127e00             call     dword ptr [0x7e127c]
  >> 007D0355  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007D035A  8b15988bb700             mov      edx, dword ptr [0xb78b98]
     007D0360  8d0480                   lea      eax, [eax + eax*4]
     007D0363  c1e002                   shl      eax, 2
     007D0366  8bc8                     mov      ecx, eax
     007D0368  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007D036D  2bc8                     sub      ecx, eax
     007D036F  8d4c11ec                 lea      ecx, [ecx + edx - 0x14]
     007D0373  51                       push     ecx
     007D0374  8d4814                   lea      ecx, [eax + 0x14]
     007D0377  51                       push     ecx
     007D0378  50                       push     eax
     007D0379  e8129dffff               call     0x7ca090
  nearest_preceding_ret_int3=0x007D02BD
  nearest_following_ret_int3=0x007D038E
HIT addr=0x007D035A target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32
     007D032A  7509                     jne      0x7d0335
     007D032C  836004fe                 and      dword ptr [eax + 4], 0xfffffffe
     007D0330  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007D0335  837808ff                 cmp      dword ptr [eax + 8], -1
     007D0339  754c                     jne      0x7d0387
     007D033B  833d948bb70001           cmp      dword ptr [0xb78b94], 1
     007D0342  7e43                     jle      0x7d0387
     007D0344  ff7010                   push     dword ptr [eax + 0x10]
     007D0347  6a00                     push     0
     007D0349  ff359c8bb700             push     dword ptr [0xb78b9c]
     007D034F  ff157c127e00             call     dword ptr [0x7e127c]
     007D0355  a1948bb700               mov      eax, dword ptr [0xb78b94]
  >> 007D035A  8b15988bb700             mov      edx, dword ptr [0xb78b98]
     007D0360  8d0480                   lea      eax, [eax + eax*4]
     007D0363  c1e002                   shl      eax, 2
     007D0366  8bc8                     mov      ecx, eax
     007D0368  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007D036D  2bc8                     sub      ecx, eax
     007D036F  8d4c11ec                 lea      ecx, [ecx + edx - 0x14]
     007D0373  51                       push     ecx
     007D0374  8d4814                   lea      ecx, [eax + 0x14]
     007D0377  51                       push     ecx
     007D0378  50                       push     eax
     007D0379  e8129dffff               call     0x7ca090
     007D037E  83c40c                   add      esp, 0xc
  nearest_preceding_ret_int3=0x007D02BD
  nearest_following_ret_int3=0x007D038E
HIT addr=0x007D0381 target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32
     007D0360  8d0480                   lea      eax, [eax + eax*4]
     007D0363  c1e002                   shl      eax, 2
     007D0366  8bc8                     mov      ecx, eax
     007D0368  a1908bb700               mov      eax, dword ptr [0xb78b90]
     007D036D  2bc8                     sub      ecx, eax
     007D036F  8d4c11ec                 lea      ecx, [ecx + edx - 0x14]
     007D0373  51                       push     ecx
     007D0374  8d4814                   lea      ecx, [eax + 0x14]
     007D0377  51                       push     ecx
     007D0378  50                       push     eax
     007D0379  e8129dffff               call     0x7ca090
     007D037E  83c40c                   add      esp, 0xc
  >> 007D0381  ff0d948bb700             dec      dword ptr [0xb78b94]
     007D0387  8325908bb70000           and      dword ptr [0xb78b90], 0
     007D038E  c3                       ret      
     007D038F  55                       push     ebp
     007D0390  8bec                     mov      ebp, esp
     007D0392  81ec3c010000             sub      esp, 0x13c
     007D0398  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007D039D  53                       push     ebx
     007D039E  56                       push     esi
     007D039F  57                       push     edi
     007D03A0  8d0480                   lea      eax, [eax + eax*4]
     007D03A3  c1e002                   shl      eax, 2
     007D03A6  50                       push     eax
  nearest_preceding_ret_int3=0x007D02BD
  nearest_following_ret_int3=0x007D038E
HIT addr=0x007D0398 target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32
     007D0373  51                       push     ecx
     007D0374  8d4814                   lea      ecx, [eax + 0x14]
     007D0377  51                       push     ecx
     007D0378  50                       push     eax
     007D0379  e8129dffff               call     0x7ca090
     007D037E  83c40c                   add      esp, 0xc
     007D0381  ff0d948bb700             dec      dword ptr [0xb78b94]
     007D0387  8325908bb70000           and      dword ptr [0xb78b90], 0
     007D038E  c3                       ret      
     007D038F  55                       push     ebp
     007D0390  8bec                     mov      ebp, esp
     007D0392  81ec3c010000             sub      esp, 0x13c
  >> 007D0398  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007D039D  53                       push     ebx
     007D039E  56                       push     esi
     007D039F  57                       push     edi
     007D03A0  8d0480                   lea      eax, [eax + eax*4]
     007D03A3  c1e002                   shl      eax, 2
     007D03A6  50                       push     eax
     007D03A7  ff35988bb700             push     dword ptr [0xb78b98]
     007D03AD  ff159c127e00             call     dword ptr [0x7e129c]
     007D03B3  85c0                     test     eax, eax
     007D03B5  7408                     je       0x7d03bf
     007D03B7  83c8ff                   or       eax, 0xffffffff
     007D03BA  e9bd020000               jmp      0x7d067c
  nearest_preceding_ret_int3=0x007D038E
  nearest_following_ret_int3=0x007D0680
HIT addr=0x007D03A7 target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32
     007D0387  8325908bb70000           and      dword ptr [0xb78b90], 0
     007D038E  c3                       ret      
     007D038F  55                       push     ebp
     007D0390  8bec                     mov      ebp, esp
     007D0392  81ec3c010000             sub      esp, 0x13c
     007D0398  a1948bb700               mov      eax, dword ptr [0xb78b94]
     007D039D  53                       push     ebx
     007D039E  56                       push     esi
     007D039F  57                       push     edi
     007D03A0  8d0480                   lea      eax, [eax + eax*4]
     007D03A3  c1e002                   shl      eax, 2
     007D03A6  50                       push     eax
  >> 007D03A7  ff35988bb700             push     dword ptr [0xb78b98]
     007D03AD  ff159c127e00             call     dword ptr [0x7e129c]
     007D03B3  85c0                     test     eax, eax
     007D03B5  7408                     je       0x7d03bf
     007D03B7  83c8ff                   or       eax, 0xffffffff
     007D03BA  e9bd020000               jmp      0x7d067c
     007D03BF  8b1d988bb700             mov      ebx, dword ptr [0xb78b98]
     007D03C5  33ff                     xor      edi, edi
     007D03C7  393d948bb700             cmp      dword ptr [0xb78b94], edi
     007D03CD  895dc8                   mov      dword ptr [ebp - 0x38], ebx
     007D03D0  897de0                   mov      dword ptr [ebp - 0x20], edi
     007D03D3  0f8ea1020000             jle      0x7d067a
     007D03D9  eb02                     jmp      0x7d03dd
  nearest_preceding_ret_int3=0x007D038E
  nearest_following_ret_int3=0x007D0680
HIT addr=0x007D03BF target=0x00B78B98 cls=CODE_REF refs=ABS_DISP32
     007D039D  53                       push     ebx
     007D039E  56                       push     esi
     007D039F  57                       push     edi
     007D03A0  8d0480                   lea      eax, [eax + eax*4]
     007D03A3  c1e002                   shl      eax, 2
     007D03A6  50                       push     eax
     007D03A7  ff35988bb700             push     dword ptr [0xb78b98]
     007D03AD  ff159c127e00             call     dword ptr [0x7e129c]
     007D03B3  85c0                     test     eax, eax
     007D03B5  7408                     je       0x7d03bf
     007D03B7  83c8ff                   or       eax, 0xffffffff
     007D03BA  e9bd020000               jmp      0x7d067c
  >> 007D03BF  8b1d988bb700             mov      ebx, dword ptr [0xb78b98]
     007D03C5  33ff                     xor      edi, edi
     007D03C7  393d948bb700             cmp      dword ptr [0xb78b94], edi
     007D03CD  895dc8                   mov      dword ptr [ebp - 0x38], ebx
     007D03D0  897de0                   mov      dword ptr [ebp - 0x20], edi
     007D03D3  0f8ea1020000             jle      0x7d067a
     007D03D9  eb02                     jmp      0x7d03dd
     007D03DB  33ff                     xor      edi, edi
     007D03DD  8b7310                   mov      esi, dword ptr [ebx + 0x10]
     007D03E0  68c4410000               push     0x41c4
     007D03E5  56                       push     esi
     007D03E6  ff159c127e00             call     dword ptr [0x7e129c]
     007D03EC  85c0                     test     eax, eax
  nearest_preceding_ret_int3=0x007D038E
  nearest_following_ret_int3=0x007D0680
HIT addr=0x007D03C7 target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32
     007D039F  57                       push     edi
     007D03A0  8d0480                   lea      eax, [eax + eax*4]
     007D03A3  c1e002                   shl      eax, 2
     007D03A6  50                       push     eax
     007D03A7  ff35988bb700             push     dword ptr [0xb78b98]
     007D03AD  ff159c127e00             call     dword ptr [0x7e129c]
     007D03B3  85c0                     test     eax, eax
     007D03B5  7408                     je       0x7d03bf
     007D03B7  83c8ff                   or       eax, 0xffffffff
     007D03BA  e9bd020000               jmp      0x7d067c
     007D03BF  8b1d988bb700             mov      ebx, dword ptr [0xb78b98]
     007D03C5  33ff                     xor      edi, edi
  >> 007D03C7  393d948bb700             cmp      dword ptr [0xb78b94], edi
     007D03CD  895dc8                   mov      dword ptr [ebp - 0x38], ebx
     007D03D0  897de0                   mov      dword ptr [ebp - 0x20], edi
     007D03D3  0f8ea1020000             jle      0x7d067a
     007D03D9  eb02                     jmp      0x7d03dd
     007D03DB  33ff                     xor      edi, edi
     007D03DD  8b7310                   mov      esi, dword ptr [ebx + 0x10]
     007D03E0  68c4410000               push     0x41c4
     007D03E5  56                       push     esi
     007D03E6  ff159c127e00             call     dword ptr [0x7e129c]
     007D03EC  85c0                     test     eax, eax
     007D03EE  0f858d020000             jne      0x7d0681
     007D03F4  8b430c                   mov      eax, dword ptr [ebx + 0xc]
  nearest_preceding_ret_int3=0x007D038E
  nearest_following_ret_int3=0x007D0680
HIT addr=0x007D066E target=0x00B78B94 cls=CODE_REF refs=ABS_DISP32
     007D064A  8975c4                   mov      dword ptr [ebp - 0x3c], esi
     007D064D  0f8ccafdffff             jl       0x7d041d
     007D0653  8b45d4                   mov      eax, dword ptr [ebp - 0x2c]
     007D0656  3b03                     cmp      eax, dword ptr [ebx]
     007D0658  755f                     jne      0x7d06b9
     007D065A  8b45e8                   mov      eax, dword ptr [ebp - 0x18]
     007D065D  3b4304                   cmp      eax, dword ptr [ebx + 4]
     007D0660  7557                     jne      0x7d06b9
     007D0662  83c314                   add      ebx, 0x14
     007D0665  ff45e0                   inc      dword ptr [ebp - 0x20]
     007D0668  8b45e0                   mov      eax, dword ptr [ebp - 0x20]
     007D066B  895dc8                   mov      dword ptr [ebp - 0x38], ebx
  >> 007D066E  3b05948bb700             cmp      eax, dword ptr [0xb78b94]
     007D0674  0f8c61fdffff             jl       0x7d03db
     007D067A  33c0                     xor      eax, eax
     007D067C  5f                       pop      edi
     007D067D  5e                       pop      esi
     007D067E  5b                       pop      ebx
     007D067F  c9                       leave    
     007D0680  c3                       ret      
     007D0681  6afe                     push     -2
     007D0683  eb36                     jmp      0x7d06bb
     007D0685  6afc                     push     -4
     007D0687  eb32                     jmp      0x7d06bb
     007D0689  6afa                     push     -6
  nearest_preceding_ret_int3=0x007D038E
  nearest_following_ret_int3=0x007D0680
HIT addr=0x007D0FF4 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32
     007D0FD8  e80be8ffff               call     0x7cf7e8
     007D0FDD  83c414                   add      esp, 0x14
     007D0FE0  85ff                     test     edi, edi
     007D0FE2  7540                     jne      0x7d1024
     007D0FE4  85f6                     test     esi, esi
     007D0FE6  7503                     jne      0x7d0feb
     007D0FE8  6a01                     push     1
     007D0FEA  5e                       pop      esi
     007D0FEB  83c60f                   add      esi, 0xf
     007D0FEE  83e6f0                   and      esi, 0xfffffff0
     007D0FF1  56                       push     esi
     007D0FF2  6a00                     push     0
  >> 007D0FF4  ff359c8bb700             push     dword ptr [0xb78b9c]
     007D0FFA  ff1578127e00             call     dword ptr [0x7e1278]
     007D1000  8bf8                     mov      edi, eax
     007D1002  85ff                     test     edi, edi
     007D1004  741e                     je       0x7d1024
     007D1006  8b43fc                   mov      eax, dword ptr [ebx - 4]
     007D1009  48                       dec      eax
     007D100A  3bc6                     cmp      eax, esi
     007D100C  7202                     jb       0x7d1010
     007D100E  8bc6                     mov      eax, esi
     007D1010  50                       push     eax
     007D1011  53                       push     ebx
     007D1012  57                       push     edi
  nearest_preceding_ret_int3=0x007D0F44
  nearest_following_ret_int3=0x007D107C
HIT addr=0x007D1047 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32
     007D102E  6a09                     push     9
     007D1030  e821caffff               call     0x7cda56
     007D1035  85f6                     test     esi, esi
     007D1037  59                       pop      ecx
     007D1038  7503                     jne      0x7d103d
     007D103A  6a01                     push     1
     007D103C  5e                       pop      esi
     007D103D  83c60f                   add      esi, 0xf
     007D1040  83e6f0                   and      esi, 0xfffffff0
     007D1043  56                       push     esi
     007D1044  53                       push     ebx
     007D1045  6a00                     push     0
  >> 007D1047  ff359c8bb700             push     dword ptr [0xb78b9c]
     007D104D  ff15a4127e00             call     dword ptr [0x7e12a4]
     007D1053  8bf8                     mov      edi, eax
     007D1055  85ff                     test     edi, edi
     007D1057  751d                     jne      0x7d1076
     007D1059  833dc482b70000           cmp      dword ptr [0xb782c4], 0
     007D1060  7414                     je       0x7d1076
     007D1062  56                       push     esi
     007D1063  e880f6ffff               call     0x7d06e8
     007D1068  85c0                     test     eax, eax
     007D106A  59                       pop      ecx
     007D106B  0f8504ffffff             jne      0x7d0f75
     007D1071  e9f8feffff               jmp      0x7d0f6e
  nearest_preceding_ret_int3=0x007D0F44
  nearest_following_ret_int3=0x007D107C
HIT addr=0x007D10B0 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32
     007D1093  7410                     je       0x7d10a5
     007D1095  8b76fc                   mov      esi, dword ptr [esi - 4]
     007D1098  6a09                     push     9
     007D109A  83ee09                   sub      esi, 9
     007D109D  e8b4c9ffff               call     0x7cda56
     007D10A2  59                       pop      ecx
     007D10A3  eb19                     jmp      0x7d10be
     007D10A5  6a09                     push     9
     007D10A7  e8aac9ffff               call     0x7cda56
     007D10AC  59                       pop      ecx
     007D10AD  56                       push     esi
     007D10AE  6a00                     push     0
  >> 007D10B0  ff359c8bb700             push     dword ptr [0xb78b9c]
     007D10B6  ff15a0127e00             call     dword ptr [0x7e12a0]
     007D10BC  8bf0                     mov      esi, eax
     007D10BE  8bc6                     mov      eax, esi
     007D10C0  5e                       pop      esi
     007D10C1  c3                       ret      
     007D10C2  55                       push     ebp
     007D10C3  8bec                     mov      ebp, esp
     007D10C5  6aff                     push     -1
     007D10C7  68f0987f00               push     0x7f98f0
     007D10CC  68d4c17c00               push     0x7cc1d4
     007D10D1  64a100000000             mov      eax, dword ptr fs:[0]
     007D10D7  50                       push     eax
  nearest_preceding_ret_int3=0x007D107C
  nearest_following_ret_int3=0x007D10C1
HIT addr=0x007D33C3 target=0x00B78B9C cls=CODE_REF refs=ABS_DISP32
     007D33A3  6a09                     push     9
     007D33A5  e84ba6ffff               call     0x7cd9f5
     007D33AA  53                       push     ebx
     007D33AB  e863c7ffff               call     0x7cfb13
     007D33B0  6a09                     push     9
     007D33B2  8bf8                     mov      edi, eax
     007D33B4  e89da6ffff               call     0x7cda56
     007D33B9  83c40c                   add      esp, 0xc
     007D33BC  85ff                     test     edi, edi
     007D33BE  752b                     jne      0x7d33eb
     007D33C0  56                       push     esi
     007D33C1  6a08                     push     8
  >> 007D33C3  ff359c8bb700             push     dword ptr [0xb78b9c]
     007D33C9  ff1578127e00             call     dword ptr [0x7e1278]
     007D33CF  8bf8                     mov      edi, eax
     007D33D1  85ff                     test     edi, edi
     007D33D3  7522                     jne      0x7d33f7
     007D33D5  833dc482b70000           cmp      dword ptr [0xb782c4], 0
     007D33DC  7419                     je       0x7d33f7
     007D33DE  56                       push     esi
     007D33DF  e804d3ffff               call     0x7d06e8
     007D33E4  85c0                     test     eax, eax
     007D33E6  59                       pop      ecx
     007D33E7  7414                     je       0x7d33fd
     007D33E9  eba9                     jmp      0x7d3394
  nearest_preceding_ret_int3=0x007D3373
  nearest_following_ret_int3=0x007D33FC

== E8/E9 CALL EDGES INTO HIT BODIES ==
total_E8_E9=90848
hit=0x007C9422 body=(0x007C9416,0x007C942F] incoming_E8_E9=0
hit=0x007C94AD body=(0x007C946D,0x007C94BB] incoming_E8_E9=1
  edge at 0x007C944D op=E8 dest=0x007C946E
hit=0x007CF6CA body=(0x007CF6B0,0x007CF6E8] incoming_E8_E9=1
  edge at 0x007CD868 op=E8 dest=0x007CF6B1
hit=0x007CF6DA body=(0x007CF6B0,0x007CF6E8] incoming_E8_E9=1
  edge at 0x007CD868 op=E8 dest=0x007CF6B1
hit=0x007CF6F0 body=(0x007CF6EC,0x007CF761] incoming_E8_E9=0
hit=0x007CF6FF body=(0x007CF6EC,0x007CF761] incoming_E8_E9=0
hit=0x007CF72D body=(0x007CF6EC,0x007CF761] incoming_E8_E9=0
hit=0x007CF739 body=(0x007CF6EC,0x007CF761] incoming_E8_E9=0
hit=0x007CF743 body=(0x007CF6EC,0x007CF761] incoming_E8_E9=0
hit=0x007CF74B body=(0x007CF6EC,0x007CF761] incoming_E8_E9=0
hit=0x007CF753 body=(0x007CF6EC,0x007CF761] incoming_E8_E9=0
hit=0x007CF786 body=(0x007CF77E,0x007CF79B] incoming_E8_E9=1
  edge at 0x007CF6D1 op=E8 dest=0x007CF77F
hit=0x007CF794 body=(0x007CF77E,0x007CF79B] incoming_E8_E9=1
  edge at 0x007CF6D1 op=E8 dest=0x007CF77F
hit=0x007CF7A3 body=(0x007CF79B,0x007CF7BC] incoming_E8_E9=0
hit=0x007CF7BD body=(0x007CF7BC,0x007CF7E7] incoming_E8_E9=3
  edge at 0x007C93F9 op=E8 dest=0x007CF7BD
  edge at 0x007D0F88 op=E8 dest=0x007CF7BD
  edge at 0x007D108A op=E8 dest=0x007CF7BD
hit=0x007CF7C5 body=(0x007CF7BC,0x007CF7E7] incoming_E8_E9=3
  edge at 0x007C93F9 op=E8 dest=0x007CF7BD
  edge at 0x007D0F88 op=E8 dest=0x007CF7BD
  edge at 0x007D108A op=E8 dest=0x007CF7BD
hit=0x007CFAA6 body=(0x007CF7E7,0x007CFB12] incoming_E8_E9=3
  edge at 0x007C9406 op=E8 dest=0x007CF7E8
  edge at 0x007D0FD8 op=E8 dest=0x007CF7E8
  edge at 0x007D101C op=E8 dest=0x007CF7E8
hit=0x007CFAB2 body=(0x007CF7E7,0x007CFB12] incoming_E8_E9=3
  edge at 0x007C9406 op=E8 dest=0x007CF7E8
  edge at 0x007D0FD8 op=E8 dest=0x007CF7E8
  edge at 0x007D101C op=E8 dest=0x007CF7E8
hit=0x007CFAB7 body=(0x007CF7E7,0x007CFB12] incoming_E8_E9=3
  edge at 0x007C9406 op=E8 dest=0x007CF7E8
  edge at 0x007D0FD8 op=E8 dest=0x007CF7E8
  edge at 0x007D101C op=E8 dest=0x007CF7E8
hit=0x007CFAE1 body=(0x007CF7E7,0x007CFB12] incoming_E8_E9=3
  edge at 0x007C9406 op=E8 dest=0x007CF7E8
  edge at 0x007D0FD8 op=E8 dest=0x007CF7E8
  edge at 0x007D101C op=E8 dest=0x007CF7E8
hit=0x007CFAF2 body=(0x007CF7E7,0x007CFB12] incoming_E8_E9=3
  edge at 0x007C9406 op=E8 dest=0x007CF7E8
  edge at 0x007D0FD8 op=E8 dest=0x007CF7E8
  edge at 0x007D101C op=E8 dest=0x007CF7E8
hit=0x007CFB19 body=(0x007CFB12,0x007CFE1B] incoming_E8_E9=4
  edge at 0x007C9484 op=E8 dest=0x007CFB13
  edge at 0x007CFC03 op=E9 dest=0x007CFE17
  edge at 0x007D0FB6 op=E8 dest=0x007CFB13
  edge at 0x007D33AB op=E8 dest=0x007CFB13
hit=0x007CFB1E body=(0x007CFB12,0x007CFE1B] incoming_E8_E9=4
  edge at 0x007C9484 op=E8 dest=0x007CFB13
  edge at 0x007CFC03 op=E9 dest=0x007CFE17
  edge at 0x007D0FB6 op=E8 dest=0x007CFB13
  edge at 0x007D33AB op=E8 dest=0x007CFB13
hit=0x007CFE1C body=(0x007CFE1B,0x007CFECC] incoming_E8_E9=1
  edge at 0x007CFBDF op=E8 dest=0x007CFE1C
hit=0x007CFE37 body=(0x007CFE1B,0x007CFECC] incoming_E8_E9=1
  edge at 0x007CFBDF op=E8 dest=0x007CFE1C
hit=0x007CFE3E body=(0x007CFE1B,0x007CFECC] incoming_E8_E9=1
  edge at 0x007CFBDF op=E8 dest=0x007CFE1C
hit=0x007CFE55 body=(0x007CFE1B,0x007CFECC] incoming_E8_E9=1
  edge at 0x007CFBDF op=E8 dest=0x007CFE1C
hit=0x007CFE5A body=(0x007CFE1B,0x007CFECC] incoming_E8_E9=1
  edge at 0x007CFBDF op=E8 dest=0x007CFE1C
hit=0x007CFE5F body=(0x007CFE1B,0x007CFECC] incoming_E8_E9=1
  edge at 0x007CFBDF op=E8 dest=0x007CFE1C
hit=0x007CFE6F body=(0x007CFE1B,0x007CFECC] incoming_E8_E9=1
  edge at 0x007CFBDF op=E8 dest=0x007CFE1C
hit=0x007CFEA3 body=(0x007CFE1B,0x007CFECC] incoming_E8_E9=1
  edge at 0x007CFBDF op=E8 dest=0x007CFE1C
hit=0x007CFEBC body=(0x007CFE1B,0x007CFECC] incoming_E8_E9=1
  edge at 0x007CFBDF op=E8 dest=0x007CFE1C
hit=0x007D033B body=(0x007D02BD,0x007D038E] incoming_E8_E9=0
hit=0x007D0349 body=(0x007D02BD,0x007D038E] incoming_E8_E9=0
hit=0x007D0355 body=(0x007D02BD,0x007D038E] incoming_E8_E9=0
hit=0x007D035A body=(0x007D02BD,0x007D038E] incoming_E8_E9=0
hit=0x007D0381 body=(0x007D02BD,0x007D038E] incoming_E8_E9=0
hit=0x007D0398 body=(0x007D038E,0x007D0680] incoming_E8_E9=1
  edge at 0x007D03BA op=E9 dest=0x007D067C
hit=0x007D03A7 body=(0x007D038E,0x007D0680] incoming_E8_E9=1
  edge at 0x007D03BA op=E9 dest=0x007D067C
hit=0x007D03BF body=(0x007D038E,0x007D0680] incoming_E8_E9=1
  edge at 0x007D03BA op=E9 dest=0x007D067C
hit=0x007D03C7 body=(0x007D038E,0x007D0680] incoming_E8_E9=1
  edge at 0x007D03BA op=E9 dest=0x007D067C
hit=0x007D066E body=(0x007D038E,0x007D0680] incoming_E8_E9=1
  edge at 0x007D03BA op=E9 dest=0x007D067C
hit=0x007D0FF4 body=(0x007D0F44,0x007D107C] incoming_E8_E9=6
  edge at 0x007C9745 op=E8 dest=0x007D0F45
  edge at 0x007D0F5B op=E9 dest=0x007D1078
  edge at 0x007D0F70 op=E9 dest=0x007D1078
  edge at 0x007D1071 op=E9 dest=0x007D0F6E
  edge at 0x007DAABA op=E8 dest=0x007D0F45
  edge at 0x007DAAE2 op=E8 dest=0x007D0F45
hit=0x007D1047 body=(0x007D0F44,0x007D107C] incoming_E8_E9=6
  edge at 0x007C9745 op=E8 dest=0x007D0F45
  edge at 0x007D0F5B op=E9 dest=0x007D1078
  edge at 0x007D0F70 op=E9 dest=0x007D1078
  edge at 0x007D1071 op=E9 dest=0x007D0F6E
  edge at 0x007DAABA op=E8 dest=0x007D0F45
  edge at 0x007DAAE2 op=E8 dest=0x007D0F45
hit=0x007D10B0 body=(0x007D107C,0x007D10C1] incoming_E8_E9=2
  edge at 0x007C9718 op=E8 dest=0x007D107D
  edge at 0x007C9736 op=E8 dest=0x007D107D
hit=0x007D33C3 body=(0x007D3373,0x007D33FC] incoming_E8_E9=6
  edge at 0x007CB35F op=E8 dest=0x007D3374
  edge at 0x007CB378 op=E8 dest=0x007D3374
  edge at 0x007D13A0 op=E8 dest=0x007D3374
  edge at 0x007D142B op=E8 dest=0x007D3374
  edge at 0x007D60C6 op=E8 dest=0x007D3374
  edge at 0x007D683E op=E8 dest=0x007D3374

== POSITIVE CONTROL ==
same_section=.data (target globals VA 0x00812000..0x00B79BE4)
A1_A3_8B05_8905_refs_to_.data=3
  addr=0x004020DA mov eax, dword ptr [0x87de30] bytes=a130de8700 global=0x0087DE30 in .data
  addr=0x004021EB mov eax, dword ptr [0x87de30] bytes=a130de8700 global=0x0087DE30 in .data
  addr=0x00402900 mov eax, dword ptr [0x87de2c] bytes=a12cde8700 global=0x0087DE2C in .data

== NEGATIVE CONTROL ==
nonmatching_disp=0x00B78B9D raw_count_in_text=0 classified_hits=0
acceptance_rule=exact_LE32_and_operand_IMM32_or_ABS_DISP32_equal_target; 0xB78B9D rejected by byte/operand equality

== VERDICT ==
targets_with_code_ref=0x00B78B94:16,0x00B78B98:13,0x00B78B9C:17
distinct_bodies=15
VERDICT=H2
reason=not all three globals have CODE_REF hits, or hits fall in distinct ret-bounded bodies / only data tables

== EVIDENCE SHA256 ==
lines=1551 sha256=f687a0f100cb85c097aa3b7c429a5565ed5810f1a0623d6e80f0542691552e41
