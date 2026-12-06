S453-R453-B  EAX definition-chain independent recheck for the two A3 writes to 0xB78B98

== 1. FILE / PE ==
file=/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
size=4825360 bytes
sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
sha256_match_expected=True
ImageBase=0x00400000
.text section: VA=0x00401000 rawOff=0x00001000 rawSize=0x3e0000 virtualSize=0x3df38d

== 2. BYTE PATTERN SEARCH (whole .text, pure byte scan, NO disassembly) ==
target pattern a3988bb700 (mov dword ptr [0xB78B98], eax) hits=2
  hit VA=0x007cf794 rawIdx=0x3ce794 bytes=a3988bb700
  hit VA=0x007cfe55 rawIdx=0x3cee55 bytes=a3988bb700
  control wrong_anchor_0xB78B95    pattern=a3958bb700 hits=0
  control wrong_anchor_0xB78B99    pattern=a3998bb700 hits=0
  control random_0xDEADBEEF        pattern=a3efbeadde hits=0
  distinct write VAs=0x007cf794,0x007cfe55

== 3/4. LOCAL WINDOW DISASM (detail=True ONLY on 0x60-byte windows) ==
NOTE: linear decode from window start may be misaligned; the ret-aligned body decode in sec 5 is authoritative.

--- write VA=0x007cf794, window=[0x007cf734,0x007cf794) ---
  decoded instructions=1
  0x007cf734  d583                 aad 0x83                            

--- write VA=0x007cfe55, window=[0x007cfdf5,0x007cfe55) ---
  decoded instructions=31
  0x007cfdf5  3b1d908bb700         cmp ebx, dword ptr [0xb78b90]       
  0x007cfdfb  7512                 jne 0x7cfe0f                        
  0x007cfdfd  8b4dfc               mov ecx, dword ptr [ebp - 4]        
  0x007cfe00  3b0d888bb700         cmp ecx, dword ptr [0xb78b88]       
  0x007cfe06  7507                 jne 0x7cfe0f                        
  0x007cfe08  8325908bb70000       and dword ptr [0xb78b90], 0         
  0x007cfe0f  8b4dfc               mov ecx, dword ptr [ebp - 4]        
  0x007cfe12  8908                 mov dword ptr [eax], ecx            
  0x007cfe14  8d4204               lea eax, [edx + 4]                    <== EAX-WRITE
  0x007cfe17  5f                   pop edi                             
  0x007cfe18  5e                   pop esi                             
  0x007cfe19  5b                   pop ebx                             
  0x007cfe1a  c9                   leave                               
  0x007cfe1b  c3                   ret                                 
  0x007cfe1c  a1948bb700           mov eax, dword ptr [0xb78b94]         <== EAX-WRITE
  0x007cfe21  8b0d848bb700         mov ecx, dword ptr [0xb78b84]       
  0x007cfe27  56                   push esi                            
  0x007cfe28  57                   push edi                            
  0x007cfe29  33ff                 xor edi, edi                        
  0x007cfe2b  3bc1                 cmp eax, ecx                        
  0x007cfe2d  7530                 jne 0x7cfe5f                        
  0x007cfe2f  8d448950             lea eax, [ecx + ecx*4 + 0x50]         <== EAX-WRITE
  0x007cfe33  c1e002               shl eax, 2                            <== EAX-WRITE
  0x007cfe36  50                   push eax                            
  0x007cfe37  ff35988bb700         push dword ptr [0xb78b98]           
  0x007cfe3d  57                   push edi                            
  0x007cfe3e  ff359c8bb700         push dword ptr [0xb78b9c]           
  0x007cfe44  ff15a4127e00         call dword ptr [0x7e12a4]           
  0x007cfe4a  3bc7                 cmp eax, edi                        
  0x007cfe4c  7461                 je 0x7cfeaf                         
  0x007cfe4e  8305848bb70010       add dword ptr [0xb78b84], 0x10      

== 5. FUNCTION BOUNDARY VIA NEAREST ret / ALL EAX DEFINITIONS IN BODY ==

--- write 0x007cf794 ---
  previous ret (function separator before write)=0x007cf77e
  function-end ret after write=0x007cf79b
  EAX definitions in [w-0x40,w):
    0x007cf754  359c8bb700           xor eax, 0xb78b9c                     <== EAX-WRITE   kind=explicit:xor eax, 0xb78b9c
    0x007cf759  ff1590117e00         call dword ptr [0x7e1190]              kind=call-return-EAX:dword ptr [0x7e1190]
    0x007cf762  a184c58700           mov eax, dword ptr [0x87c584]         <== EAX-WRITE   kind=explicit:mov eax, dword ptr [0x87c584]
    0x007cf768  8b442404             mov eax, dword ptr [esp + 4]          <== EAX-WRITE   kind=explicit:mov eax, dword ptr [esp + 4]
    0x007cf773  33c0                 xor eax, eax                          <== EAX-WRITE   kind=explicit:xor eax, eax
    0x007cf77d  58                   pop eax                               <== EAX-WRITE   kind=explicit:pop eax
    0x007cf78c  ff1578127e00         call dword ptr [0x7e1278]              kind=call-return-EAX:dword ptr [0x7e1278]
  LAST EAX definition before write: 0x007cf78c bytes=ff1578127e00 call dword ptr [0x7e1278] kind=call-return-EAX:dword ptr [0x7e1278] (dist=0x8)

--- write 0x007cfe55 ---
  previous ret (function separator before write)=0x007cfe1b
  function-end ret after write=0x007cfecc
  EAX definitions in [w-0x40,w):
    0x007cfe1c  a1948bb700           mov eax, dword ptr [0xb78b94]         <== EAX-WRITE   kind=explicit:mov eax, dword ptr [0xb78b94]
    0x007cfe2f  8d448950             lea eax, [ecx + ecx*4 + 0x50]         <== EAX-WRITE   kind=explicit:lea eax, [ecx + ecx*4 + 0x50]
    0x007cfe33  c1e002               shl eax, 2                            <== EAX-WRITE   kind=explicit:shl eax, 2
    0x007cfe44  ff15a4127e00         call dword ptr [0x7e12a4]              kind=call-return-EAX:dword ptr [0x7e12a4]
  LAST EAX definition before write: 0x007cfe44 bytes=ff15a4127e00 call dword ptr [0x7e12a4] kind=call-return-EAX:dword ptr [0x7e12a4] (dist=0x11)

== 6. NEAREST CALL BEFORE WRITE / RETURN-EAX SETTING ==

--- write 0x007cf794 ---
  nearest call: 0x007cf78c  ff1578127e00         call dword ptr [0x7e1278]           
  indirect call via memory/register: target VA NOT statically resolvable from opcode alone;
  cdecl/stdcall convention: EAX = return value; this IS the last EAX definition before the write.

--- write 0x007cfe55 ---
  nearest call: 0x007cfe44  ff15a4127e00         call dword ptr [0x7e12a4]           
  indirect call via memory/register: target VA NOT statically resolvable from opcode alone;
  cdecl/stdcall convention: EAX = return value; this IS the last EAX definition before the write.

== 7. CONTROLS / VERDICT ==
positive control: A3-to-0xB78B98 writes scanned = 2 (expected 2) -> PASS
negative control: wrong anchors 0xB78B95 / 0xB78B99 and random 0xDEADBEEF all 0 hits -> see section 2
separator evidence: w0 has ret at 0x007cf79b after write; w1 lies after 0x007cfe1b ret of preceding function
w0 last EAX def: call-return-EAX:dword ptr [0x7e1278] @0x007cf78c
w1 last EAX def: call-return-EAX:dword ptr [0x7e12a4] @0x007cfe44
VERDICT=H2
reason=two writes separated by an intervening ret (different function bodies) and their nearest EAX definitions are different (call-return from distinct IAT calls); same global address written from independent contexts = shared global, not one object state

note: writing the same global address 0xB78B98 from two function contexts does NOT prove object identity;
      H2 = shared global variable written independently; H1 would require the same computed EAX value lineage in one frame.
