# S428-R428-A 静态取证证据

## 0. 输入、哈希与段表
- EXE: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- file_size: 4825360 bytes
- sha256_measured: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- sha256_expected: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- HASH_MATCH: True
- ImageBase: 0x00400000
- 段表 (name / VA / VSize / raw_ptr / raw_size / characteristics):
  - `.text` VA=0x00401000 VSize=0x3df38d raw=0x1000 RSize=0x3e0000 char=0x60000020
  - `.rdata` VA=0x007e1000 VSize=0x30074 raw=0x3e1000 RSize=0x31000 char=0x40000040
  - `.data` VA=0x00812000 VSize=0x367be4 raw=0x412000 RSize=0x6c000 char=0xc0000040
  - `.rsrc` VA=0x00b7a000 VSize=0x18128 raw=0x47e000 RSize=0x19000 char=0x40000040
  - `.detour` VA=0x00b93000 VSize=0x2718 raw=0x497000 RSize=0x3000 char=0xc0000040
- .text: VA=0x00401000 raw=0x1000 len=0x3e0000 (4063232 bytes)

## 1. 全 .text 指向 0x47a9d0 的 E8 rel32 直接调用点
- E8 byte occurrences scanned in .text: 81715
- raw E8 rel32 targets == 0x47a9d0: 13
- candidate VAs: 0x00764a33, 0x00764daa, 0x00778756, 0x00778a3d, 0x00779740, 0x00779843, 0x00779950, 0x00779a53, 0x00779b63, 0x00779ca3, 0x00779de3, 0x00779f23, 0x0077a0f7
- lite-disasm start index: 1964 instruction starts from 13 windows of <=0x500 bytes each (detail=False, absolute VA)
  - 0x00764a33: in_starts=True single_insn_call=True rel32_target_ok=True opstr=0x47a9d0 bytes=e8985fd1ff
  - 0x00764daa: in_starts=True single_insn_call=True rel32_target_ok=True opstr=0x47a9d0 bytes=e8215cd1ff
  - 0x00778756: in_starts=True single_insn_call=True rel32_target_ok=True opstr=0x47a9d0 bytes=e87522d0ff
  - 0x00778a3d: in_starts=True single_insn_call=True rel32_target_ok=True opstr=0x47a9d0 bytes=e88e1fd0ff
  - 0x00779740: in_starts=True single_insn_call=True rel32_target_ok=True opstr=0x47a9d0 bytes=e88b12d0ff
  - 0x00779843: in_starts=True single_insn_call=True rel32_target_ok=True opstr=0x47a9d0 bytes=e88811d0ff
  - 0x00779950: in_starts=True single_insn_call=True rel32_target_ok=True opstr=0x47a9d0 bytes=e87b10d0ff
  - 0x00779a53: in_starts=True single_insn_call=True rel32_target_ok=True opstr=0x47a9d0 bytes=e8780fd0ff
  - 0x00779b63: in_starts=True single_insn_call=True rel32_target_ok=True opstr=0x47a9d0 bytes=e8680ed0ff
  - 0x00779ca3: in_starts=True single_insn_call=True rel32_target_ok=True opstr=0x47a9d0 bytes=e8280dd0ff
  - 0x00779de3: in_starts=True single_insn_call=True rel32_target_ok=True opstr=0x47a9d0 bytes=e8e80bd0ff
  - 0x00779f23: in_starts=True single_insn_call=True rel32_target_ok=True opstr=0x47a9d0 bytes=e8a80ad0ff
  - 0x0077a0f7: in_starts=True single_insn_call=True rel32_target_ok=True opstr=0x47a9d0 bytes=e8d408d0ff

## 2. 0x47ae10 函数体内 [ebx+disp] 读集合
- decoded from 0x0047ae10: 82 instructions, ends at 0x0047aeed (ret 4), window cap=0x2000 bytes
- [ebx+disp] READ disp set  : ['0x0', '0x54']
- [ebx+disp] WRITE disp set : []
- [ebx+disp] ALL disp set   : ['0x0', '0x54']

## 3. 逐点 ecx 来源 / 写偏移交集 / 判定

### call 0x00764a33
- before window 0x00764833..0x00764a33: 229 ins, aligned_start=0x00764833, decoded=True
- after  window 0x00764a33..0x00764b33: 73 ins, aligned_start=0x00764a33, decoded=True
- ecx writes (4):
  - 0x00764979: [8d0c00] lea ecx, [eax + eax]  => cat=lea, expr=ecx, [eax + eax]
  - 0x007649a6: [8d0c8500000000] lea ecx, [eax*4]  => cat=lea, expr=ecx, [eax*4]
  - 0x007649c5: [59] pop ecx  => cat=stack, expr=pop ecx
  - 0x00764a2f: [8d4c2450] lea ecx, [esp + 0x50]  => cat=lea, expr=ecx, [esp + 0x50]
- earliest direct ecx constant anchor: NOT_FOUND
- propagated ecx at call: kind=U val=- defsite=0x764a2f in_table=False
- last control transfer before call: 0x764a19; cross_block=False
- post-call [reg+disp] WRITE disp set: ['0x10', '0x14', '0x18', '0x1c', '0x3c', '0x40', '0x44', '0x48', '0x4c', '0x50']
- intersection with 0x47ae10 [ebx+disp] READ set: NOT_FOUND
- VERDICT: H2

### call 0x00764daa
- before window 0x00764baa..0x00764daa: 142 ins, aligned_start=0x00764baa, decoded=True
- after  window 0x00764daa..0x00764eaa: 72 ins, aligned_start=0x00764daa, decoded=True
- ecx writes (23):
  - 0x00764bc5: [8bcf] mov ecx, edi  => cat=reg, expr=edi
  - 0x00764bd9: [8bcd] mov ecx, ebp  => cat=reg, expr=ebp
  - 0x00764be7: [8bcf] mov ecx, edi  => cat=reg, expr=edi
  - 0x00764c07: [8d4e48] lea ecx, [esi + 0x48]  => cat=lea, expr=ecx, [esi + 0x48]
  - 0x00764c16: [33c9] xor ecx, ecx  => cat=reg, expr=ecx
  - 0x00764c29: [8b4b04] mov ecx, dword ptr [ebx + 4]  => cat=memreg, expr=ecx, dword ptr [ebx + 4]
  - 0x00764c45: [8bcd] mov ecx, ebp  => cat=reg, expr=ebp
  - 0x00764c58: [8bcd] mov ecx, ebp  => cat=reg, expr=ebp
  - 0x00764c67: [8b4c2430] mov ecx, dword ptr [esp + 0x30]  => cat=stack, expr=ecx, dword ptr [esp + 0x30]
  - 0x00764c93: [8d4c241c] lea ecx, [esp + 0x1c]  => cat=lea, expr=ecx, [esp + 0x1c]
  - 0x00764cb8: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x00764ccd: [8d4c2418] lea ecx, [esp + 0x18]  => cat=lea, expr=ecx, [esp + 0x18]
  - 0x00764ce7: [8d4c241c] lea ecx, [esp + 0x1c]  => cat=lea, expr=ecx, [esp + 0x1c]
  - 0x00764d0d: [8d4c2424] lea ecx, [esp + 0x24]  => cat=lea, expr=ecx, [esp + 0x24]
  - 0x00764d16: [8b4f08] mov ecx, dword ptr [edi + 8]  => cat=memreg, expr=ecx, dword ptr [edi + 8]
  - 0x00764d39: [8bcf] mov ecx, edi  => cat=reg, expr=edi
  - 0x00764d4a: [8d4801] lea ecx, [eax + 1]  => cat=lea, expr=ecx, [eax + 1]
  - 0x00764d50: [8b4f04] mov ecx, dword ptr [edi + 4]  => cat=memreg, expr=ecx, dword ptr [edi + 4]
  - 0x00764d53: [8d0cc1] lea ecx, [ecx + eax*8]  => cat=lea, expr=ecx, [ecx + eax*8]
  - 0x00764d5b: [8d4c2424] lea ecx, [esp + 0x24]  => cat=lea, expr=ecx, [esp + 0x24]
  - 0x00764d6c: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x00764d90: [8d4c242c] lea ecx, [esp + 0x2c]  => cat=lea, expr=ecx, [esp + 0x2c]
  - 0x00764da6: [8d4c2478] lea ecx, [esp + 0x78]  => cat=lea, expr=ecx, [esp + 0x78]
- earliest direct ecx constant anchor: NOT_FOUND
- propagated ecx at call: kind=U val=- defsite=0x764da6 in_table=False
- last control transfer before call: 0x764d9c; cross_block=False
- post-call [reg+disp] WRITE disp set: ['0x30', '0x38', '0x3c', '0x48', '0x64', '0x68', '0x6c', '0x70', '0x74', '0x78']
- intersection with 0x47ae10 [ebx+disp] READ set: NOT_FOUND
- VERDICT: H2

### call 0x00778756
- before window 0x00778556..0x00778756: 220 ins, aligned_start=0x00778556, decoded=True
- after  window 0x00778756..0x00778856: 65 ins, aligned_start=0x00778756, decoded=True
- ecx writes (11):
  - 0x00778639: [8d0c00] lea ecx, [eax + eax]  => cat=lea, expr=ecx, [eax + eax]
  - 0x00778666: [8d0c8500000000] lea ecx, [eax*4]  => cat=lea, expr=ecx, [eax*4]
  - 0x00778685: [59] pop ecx  => cat=stack, expr=pop ecx
  - 0x007786e5: [b99035b700] mov ecx, 0xb73590  => cat=imm, expr=0xb73590
  - 0x007786f9: [59] pop ecx  => cat=stack, expr=pop ecx
  - 0x00778700: [b99035b700] mov ecx, 0xb73590  => cat=imm, expr=0xb73590
  - 0x0077871e: [8d4c2418] lea ecx, [esp + 0x18]  => cat=lea, expr=ecx, [esp + 0x18]
  - 0x0077872c: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x0077873b: [8d4c241c] lea ecx, [esp + 0x1c]  => cat=lea, expr=ecx, [esp + 0x1c]
  - 0x00778744: [8d4c2420] lea ecx, [esp + 0x20]  => cat=lea, expr=ecx, [esp + 0x20]
  - 0x0077874d: [8d4c2468] lea ecx, [esp + 0x68]  => cat=lea, expr=ecx, [esp + 0x68]
- earliest direct ecx constant anchor: NOT_FOUND
- propagated ecx at call: kind=U val=- defsite=0x77874d in_table=False
- last control transfer before call: 0x778748; cross_block=False
- post-call [reg+disp] WRITE disp set: ['0x2c', '0x30', '0x34', '0x38', '0x58', '0x5c', '0x60', '0x64', '0x68', '0x6c']
- intersection with 0x47ae10 [ebx+disp] READ set: NOT_FOUND
- VERDICT: H2

### call 0x00778a3d
- before window 0x0077883d..0x00778a3d: 152 ins, aligned_start=0x0077883d, decoded=True
- after  window 0x00778a3d..0x00778b3d: 59 ins, aligned_start=0x00778a3d, decoded=True
- ecx writes (37):
  - 0x00778840: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x0077884b: [8d4c2438] lea ecx, [esp + 0x38]  => cat=lea, expr=ecx, [esp + 0x38]
  - 0x00778854: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x0077885d: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x0077886f: [8d4c2428] lea ecx, [esp + 0x28]  => cat=lea, expr=ecx, [esp + 0x28]
  - 0x0077887f: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x0077888a: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x0077889c: [8d4c2428] lea ecx, [esp + 0x28]  => cat=lea, expr=ecx, [esp + 0x28]
  - 0x007788ad: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x007788b8: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x007788c6: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x007788d2: [8d4c2434] lea ecx, [esp + 0x34]  => cat=lea, expr=ecx, [esp + 0x34]
  - 0x007788db: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x007788e6: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x007788fd: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x00778908: [8d4c2438] lea ecx, [esp + 0x38]  => cat=lea, expr=ecx, [esp + 0x38]
  - 0x00778911: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x0077891e: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x00778927: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x00778930: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x00778947: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x00778952: [8d4c2438] lea ecx, [esp + 0x38]  => cat=lea, expr=ecx, [esp + 0x38]
  - 0x0077895b: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x00778964: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x0077896d: [8bc8] mov ecx, eax  => cat=reg, expr=eax
  - 0x00778974: [8d4c2420] lea ecx, [esp + 0x20]  => cat=lea, expr=ecx, [esp + 0x20]
  - 0x0077897e: [8d4c2428] lea ecx, [esp + 0x28]  => cat=lea, expr=ecx, [esp + 0x28]
  - 0x00778999: [8d4c2420] lea ecx, [esp + 0x20]  => cat=lea, expr=ecx, [esp + 0x20]
  - 0x007789b5: [8bc8] mov ecx, eax  => cat=reg, expr=eax
  - 0x007789c6: [8bcf] mov ecx, edi  => cat=reg, expr=edi
  - 0x007789cd: [8bcf] mov ecx, edi  => cat=reg, expr=edi
  - 0x007789db: [8d4c2468] lea ecx, [esp + 0x68]  => cat=lea, expr=ecx, [esp + 0x68]
  - 0x007789ec: [8d4c2420] lea ecx, [esp + 0x20]  => cat=lea, expr=ecx, [esp + 0x20]
  - 0x007789f5: [8d4c241c] lea ecx, [esp + 0x1c]  => cat=lea, expr=ecx, [esp + 0x1c]
  - 0x007789fe: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x00778a07: [8d4c2418] lea ecx, [esp + 0x18]  => cat=lea, expr=ecx, [esp + 0x18]
  - 0x00778a32: [8d8c2488000000] lea ecx, [esp + 0x88]  => cat=lea, expr=ecx, [esp + 0x88]
- earliest direct ecx constant anchor: NOT_FOUND
- propagated ecx at call: kind=U val=- defsite=0x778a32 in_table=False
- last control transfer before call: 0x778a1c; cross_block=False
- post-call [reg+disp] WRITE disp set: ['0x28', '0x2c', '0x30', '0x34', '0x38', '0x3c', '0x54', '0x58', '0x5c', '0x60', '0x64', '0x68', '0x84']
- intersection with 0x47ae10 [ebx+disp] READ set: 0x54
- VERDICT: H2

### call 0x00779740
- before window 0x00779540..0x00779740: 176 ins, aligned_start=0x00779540, decoded=True
- after  window 0x00779740..0x00779840: 74 ins, aligned_start=0x00779740, decoded=True
- ecx writes (29):
  - 0x00779549: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779571: [b90ca08400] mov ecx, 0x84a00c  => cat=imm, expr=0x84a00c
  - 0x0077957b: [8d4c240c] lea ecx, [esp + 0xc]  => cat=lea, expr=ecx, [esp + 0xc]
  - 0x00779591: [b9f49f8400] mov ecx, 0x849ff4  => cat=imm, expr=0x849ff4
  - 0x0077959b: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x007795c3: [b9f49f8400] mov ecx, 0x849ff4  => cat=imm, expr=0x849ff4
  - 0x007795cd: [8d4c240c] lea ecx, [esp + 0xc]  => cat=lea, expr=ecx, [esp + 0xc]
  - 0x007795e3: [b9dc9f8400] mov ecx, 0x849fdc  => cat=imm, expr=0x849fdc
  - 0x007795ed: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779615: [b9dc9f8400] mov ecx, 0x849fdc  => cat=imm, expr=0x849fdc
  - 0x0077961f: [8d4c240c] lea ecx, [esp + 0xc]  => cat=lea, expr=ecx, [esp + 0xc]
  - 0x00779629: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779632: [8bc8] mov ecx, eax  => cat=reg, expr=eax
  - 0x00779639: [8bcf] mov ecx, edi  => cat=reg, expr=edi
  - 0x00779641: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x0077964c: [59] pop ecx  => cat=stack, expr=pop ecx
  - 0x00779658: [8bc8] mov ecx, eax  => cat=reg, expr=eax
  - 0x0077965f: [8bce] mov ecx, esi  => cat=reg, expr=esi
  - 0x00779678: [8bc8] mov ecx, eax  => cat=reg, expr=eax
  - 0x0077967f: [8bce] mov ecx, esi  => cat=reg, expr=esi
  - 0x0077969f: [8d4e0c] lea ecx, [esi + 0xc]  => cat=lea, expr=ecx, [esi + 0xc]
  - 0x007796ae: [8b4c240c] mov ecx, dword ptr [esp + 0xc]  => cat=stack, expr=ecx, dword ptr [esp + 0xc]
  - 0x007796bd: [8b4c2418] mov ecx, dword ptr [esp + 0x18]  => cat=stack, expr=ecx, dword ptr [esp + 0x18]
  - 0x007796d2: [8b4c2424] mov ecx, dword ptr [esp + 0x24]  => cat=stack, expr=ecx, dword ptr [esp + 0x24]
  - 0x007796e7: [8b4c2430] mov ecx, dword ptr [esp + 0x30]  => cat=stack, expr=ecx, dword ptr [esp + 0x30]
  - 0x007796fd: [8d4e3c] lea ecx, [esi + 0x3c]  => cat=lea, expr=ecx, [esi + 0x3c]
  - 0x00779708: [8b4c2438] mov ecx, dword ptr [esp + 0x38]  => cat=stack, expr=ecx, dword ptr [esp + 0x38]
  - 0x0077970d: [8d4e40] lea ecx, [esi + 0x40]  => cat=lea, expr=ecx, [esi + 0x40]
  - 0x00779736: [8d4c2440] lea ecx, [esp + 0x40]  => cat=lea, expr=ecx, [esp + 0x40]
- earliest direct ecx constant anchor: NOT_FOUND
- propagated ecx at call: kind=U val=- defsite=0x779736 in_table=False
- last control transfer before call: 0x77971e; cross_block=False
- post-call [reg+disp] WRITE disp set: ['0x10', '0x14', '0x1c', '0x20', '0x28', '0x2c', '0x34', '0x38', '0x3c', '0x40', '0x44', '0x48', '0x8', '0xc']
- intersection with 0x47ae10 [ebx+disp] READ set: NOT_FOUND
- VERDICT: H2

### call 0x00779843
- before window 0x00779643..0x00779843: 179 ins, aligned_start=0x00779643, decoded=True
- after  window 0x00779843..0x00779943: 67 ins, aligned_start=0x00779843, decoded=True
- ecx writes (24):
  - 0x0077964c: [59] pop ecx  => cat=stack, expr=pop ecx
  - 0x00779658: [8bc8] mov ecx, eax  => cat=reg, expr=eax
  - 0x0077965f: [8bce] mov ecx, esi  => cat=reg, expr=esi
  - 0x00779678: [8bc8] mov ecx, eax  => cat=reg, expr=eax
  - 0x0077967f: [8bce] mov ecx, esi  => cat=reg, expr=esi
  - 0x0077969f: [8d4e0c] lea ecx, [esi + 0xc]  => cat=lea, expr=ecx, [esi + 0xc]
  - 0x007796ae: [8b4c240c] mov ecx, dword ptr [esp + 0xc]  => cat=stack, expr=ecx, dword ptr [esp + 0xc]
  - 0x007796bd: [8b4c2418] mov ecx, dword ptr [esp + 0x18]  => cat=stack, expr=ecx, dword ptr [esp + 0x18]
  - 0x007796d2: [8b4c2424] mov ecx, dword ptr [esp + 0x24]  => cat=stack, expr=ecx, dword ptr [esp + 0x24]
  - 0x007796e7: [8b4c2430] mov ecx, dword ptr [esp + 0x30]  => cat=stack, expr=ecx, dword ptr [esp + 0x30]
  - 0x007796fd: [8d4e3c] lea ecx, [esi + 0x3c]  => cat=lea, expr=ecx, [esi + 0x3c]
  - 0x00779708: [8b4c2438] mov ecx, dword ptr [esp + 0x38]  => cat=stack, expr=ecx, dword ptr [esp + 0x38]
  - 0x0077970d: [8d4e40] lea ecx, [esi + 0x40]  => cat=lea, expr=ecx, [esi + 0x40]
  - 0x00779736: [8d4c2440] lea ecx, [esp + 0x40]  => cat=lea, expr=ecx, [esp + 0x40]
  - 0x00779747: [8d4c2444] lea ecx, [esp + 0x44]  => cat=lea, expr=ecx, [esp + 0x44]
  - 0x00779755: [8d4c2444] lea ecx, [esp + 0x44]  => cat=lea, expr=ecx, [esp + 0x44]
  - 0x00779775: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x007797ab: [8d4c2444] lea ecx, [esp + 0x44]  => cat=lea, expr=ecx, [esp + 0x44]
  - 0x007797b9: [8d4c240c] lea ecx, [esp + 0xc]  => cat=lea, expr=ecx, [esp + 0xc]
  - 0x007797e2: [8d4c2444] lea ecx, [esp + 0x44]  => cat=lea, expr=ecx, [esp + 0x44]
  - 0x007797eb: [8d4c2404] lea ecx, [esp + 4]  => cat=lea, expr=ecx, [esp + 4]
  - 0x00779800: [8d4c2404] lea ecx, [esp + 4]  => cat=lea, expr=ecx, [esp + 4]
  - 0x0077980b: [8d4c2444] lea ecx, [esp + 0x44]  => cat=lea, expr=ecx, [esp + 0x44]
  - 0x0077983f: [8d4c244c] lea ecx, [esp + 0x4c]  => cat=lea, expr=ecx, [esp + 0x4c]
- earliest direct ecx constant anchor: NOT_FOUND
- propagated ecx at call: kind=U val=- defsite=0x77983f in_table=False
- last control transfer before call: 0x779825; cross_block=False
- post-call [reg+disp] WRITE disp set: ['0x14', '0x18', '0x20', '0x24', '0x2c', '0x30', '0x34', '0x38', '0x3c', '0x40', '0x44', '0x48', '0xc']
- intersection with 0x47ae10 [ebx+disp] READ set: NOT_FOUND
- VERDICT: H2

### call 0x00779950
- before window 0x00779750..0x00779950: 138 ins, aligned_start=0x00779750, decoded=True
- after  window 0x00779950..0x00779a50: 74 ins, aligned_start=0x00779950, decoded=True
- ecx writes (21):
  - 0x00779775: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x007797ab: [8d4c2444] lea ecx, [esp + 0x44]  => cat=lea, expr=ecx, [esp + 0x44]
  - 0x007797b9: [8d4c240c] lea ecx, [esp + 0xc]  => cat=lea, expr=ecx, [esp + 0xc]
  - 0x007797e2: [8d4c2444] lea ecx, [esp + 0x44]  => cat=lea, expr=ecx, [esp + 0x44]
  - 0x007797eb: [8d4c2404] lea ecx, [esp + 4]  => cat=lea, expr=ecx, [esp + 4]
  - 0x00779800: [8d4c2404] lea ecx, [esp + 4]  => cat=lea, expr=ecx, [esp + 4]
  - 0x0077980b: [8d4c2444] lea ecx, [esp + 0x44]  => cat=lea, expr=ecx, [esp + 0x44]
  - 0x0077983f: [8d4c244c] lea ecx, [esp + 0x4c]  => cat=lea, expr=ecx, [esp + 0x4c]
  - 0x0077984a: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x00779858: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x00779861: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x0077986a: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x0077987f: [8d4c2418] lea ecx, [esp + 0x18]  => cat=lea, expr=ecx, [esp + 0x18]
  - 0x007798b5: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x007798eb: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x007798f1: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x007798fa: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779912: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x0077991c: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779925: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x00779946: [8d4c2440] lea ecx, [esp + 0x40]  => cat=lea, expr=ecx, [esp + 0x40]
- earliest direct ecx constant anchor: NOT_FOUND
- propagated ecx at call: kind=U val=- defsite=0x779946 in_table=False
- last control transfer before call: 0x77993e; cross_block=False
- post-call [reg+disp] WRITE disp set: ['0x10', '0x14', '0x1c', '0x20', '0x28', '0x2c', '0x34', '0x38', '0x3c', '0x40', '0x44', '0x48', '0x8', '0xc']
- intersection with 0x47ae10 [ebx+disp] READ set: NOT_FOUND
- VERDICT: H2

### call 0x00779a53
- before window 0x00779853..0x00779a53: 138 ins, aligned_start=0x00779853, decoded=True
- after  window 0x00779a53..0x00779b53: 67 ins, aligned_start=0x00779a53, decoded=True
- ecx writes (21):
  - 0x00779861: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x0077986a: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x0077987f: [8d4c2418] lea ecx, [esp + 0x18]  => cat=lea, expr=ecx, [esp + 0x18]
  - 0x007798b5: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x007798eb: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x007798f1: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x007798fa: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779912: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x0077991c: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779925: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x00779946: [8d4c2440] lea ecx, [esp + 0x40]  => cat=lea, expr=ecx, [esp + 0x40]
  - 0x00779957: [8d4c2444] lea ecx, [esp + 0x44]  => cat=lea, expr=ecx, [esp + 0x44]
  - 0x00779965: [8d4c2444] lea ecx, [esp + 0x44]  => cat=lea, expr=ecx, [esp + 0x44]
  - 0x00779985: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x007799bb: [8d4c2444] lea ecx, [esp + 0x44]  => cat=lea, expr=ecx, [esp + 0x44]
  - 0x007799c9: [8d4c240c] lea ecx, [esp + 0xc]  => cat=lea, expr=ecx, [esp + 0xc]
  - 0x007799f2: [8d4c2444] lea ecx, [esp + 0x44]  => cat=lea, expr=ecx, [esp + 0x44]
  - 0x007799fb: [8d4c2404] lea ecx, [esp + 4]  => cat=lea, expr=ecx, [esp + 4]
  - 0x00779a10: [8d4c2404] lea ecx, [esp + 4]  => cat=lea, expr=ecx, [esp + 4]
  - 0x00779a1b: [8d4c2444] lea ecx, [esp + 0x44]  => cat=lea, expr=ecx, [esp + 0x44]
  - 0x00779a4f: [8d4c244c] lea ecx, [esp + 0x4c]  => cat=lea, expr=ecx, [esp + 0x4c]
- earliest direct ecx constant anchor: NOT_FOUND
- propagated ecx at call: kind=U val=- defsite=0x779a4f in_table=False
- last control transfer before call: 0x779a35; cross_block=False
- post-call [reg+disp] WRITE disp set: ['0x14', '0x18', '0x20', '0x24', '0x2c', '0x30', '0x34', '0x38', '0x3c', '0x40', '0x44', '0x48', '0xc']
- intersection with 0x47ae10 [ebx+disp] READ set: NOT_FOUND
- VERDICT: H2

### call 0x00779b63
- before window 0x00779963..0x00779b63: 140 ins, aligned_start=0x00779963, decoded=True
- after  window 0x00779b63..0x00779c63: 67 ins, aligned_start=0x00779b63, decoded=True
- ecx writes (22):
  - 0x00779965: [8d4c2444] lea ecx, [esp + 0x44]  => cat=lea, expr=ecx, [esp + 0x44]
  - 0x00779985: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x007799bb: [8d4c2444] lea ecx, [esp + 0x44]  => cat=lea, expr=ecx, [esp + 0x44]
  - 0x007799c9: [8d4c240c] lea ecx, [esp + 0xc]  => cat=lea, expr=ecx, [esp + 0xc]
  - 0x007799f2: [8d4c2444] lea ecx, [esp + 0x44]  => cat=lea, expr=ecx, [esp + 0x44]
  - 0x007799fb: [8d4c2404] lea ecx, [esp + 4]  => cat=lea, expr=ecx, [esp + 4]
  - 0x00779a10: [8d4c2404] lea ecx, [esp + 4]  => cat=lea, expr=ecx, [esp + 4]
  - 0x00779a1b: [8d4c2444] lea ecx, [esp + 0x44]  => cat=lea, expr=ecx, [esp + 0x44]
  - 0x00779a4f: [8d4c244c] lea ecx, [esp + 0x4c]  => cat=lea, expr=ecx, [esp + 0x4c]
  - 0x00779a5a: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x00779a68: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x00779a71: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x00779a7a: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x00779a8f: [8d4c2418] lea ecx, [esp + 0x18]  => cat=lea, expr=ecx, [esp + 0x18]
  - 0x00779ac5: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x00779afb: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x00779b01: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x00779b0a: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779b22: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779b2c: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779b35: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x00779b5f: [8d4c2458] lea ecx, [esp + 0x58]  => cat=lea, expr=ecx, [esp + 0x58]
- earliest direct ecx constant anchor: NOT_FOUND
- propagated ecx at call: kind=U val=- defsite=0x779b5f in_table=False
- last control transfer before call: 0x779b4e; cross_block=False
- post-call [reg+disp] WRITE disp set: ['0x18', '0x1c', '0x20', '0x24', '0x2c', '0x30', '0x38', '0x3c', '0x44', '0x48', '0x4c', '0x50', '0x54', '0x58']
- intersection with 0x47ae10 [ebx+disp] READ set: 0x54
- VERDICT: H2

### call 0x00779ca3
- before window 0x00779aa3..0x00779ca3: 137 ins, aligned_start=0x00779aa3, decoded=True
- after  window 0x00779ca3..0x00779da3: 67 ins, aligned_start=0x00779ca3, decoded=True
- ecx writes (26):
  - 0x00779ac5: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x00779afb: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x00779b01: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x00779b0a: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779b22: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779b2c: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779b35: [8d4c2448] lea ecx, [esp + 0x48]  => cat=lea, expr=ecx, [esp + 0x48]
  - 0x00779b5f: [8d4c2458] lea ecx, [esp + 0x58]  => cat=lea, expr=ecx, [esp + 0x58]
  - 0x00779b6a: [8d4c2454] lea ecx, [esp + 0x54]  => cat=lea, expr=ecx, [esp + 0x54]
  - 0x00779b79: [8bce] mov ecx, esi  => cat=reg, expr=esi
  - 0x00779b8a: [8d4c2424] lea ecx, [esp + 0x24]  => cat=lea, expr=ecx, [esp + 0x24]
  - 0x00779bc0: [8d4c2454] lea ecx, [esp + 0x54]  => cat=lea, expr=ecx, [esp + 0x54]
  - 0x00779bce: [8d4c241c] lea ecx, [esp + 0x1c]  => cat=lea, expr=ecx, [esp + 0x1c]
  - 0x00779bf7: [8d4c2454] lea ecx, [esp + 0x54]  => cat=lea, expr=ecx, [esp + 0x54]
  - 0x00779c00: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779c09: [8d4c240c] lea ecx, [esp + 0xc]  => cat=lea, expr=ecx, [esp + 0xc]
  - 0x00779c17: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x00779c2e: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x00779c39: [8d4c2424] lea ecx, [esp + 0x24]  => cat=lea, expr=ecx, [esp + 0x24]
  - 0x00779c42: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x00779c4b: [8d4c240c] lea ecx, [esp + 0xc]  => cat=lea, expr=ecx, [esp + 0xc]
  - 0x00779c58: [8bce] mov ecx, esi  => cat=reg, expr=esi
  - 0x00779c60: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779c69: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x00779c72: [8d4c2454] lea ecx, [esp + 0x54]  => cat=lea, expr=ecx, [esp + 0x54]
  - 0x00779c9f: [8d4c2454] lea ecx, [esp + 0x54]  => cat=lea, expr=ecx, [esp + 0x54]
- earliest direct ecx constant anchor: NOT_FOUND
- propagated ecx at call: kind=U val=- defsite=0x779c9f in_table=False
- last control transfer before call: 0x779c8d; cross_block=False
- post-call [reg+disp] WRITE disp set: ['0x14', '0x1c', '0x20', '0x28', '0x2c', '0x34', '0x38', '0x3c', '0x40', '0x44', '0x48', '0x4c', '0x50']
- intersection with 0x47ae10 [ebx+disp] READ set: NOT_FOUND
- VERDICT: H2

### call 0x00779de3
- before window 0x00779be3..0x00779de3: 139 ins, aligned_start=0x00779be3, decoded=True
- after  window 0x00779de3..0x00779ee3: 67 ins, aligned_start=0x00779de3, decoded=True
- ecx writes (31):
  - 0x00779bf7: [8d4c2454] lea ecx, [esp + 0x54]  => cat=lea, expr=ecx, [esp + 0x54]
  - 0x00779c00: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779c09: [8d4c240c] lea ecx, [esp + 0xc]  => cat=lea, expr=ecx, [esp + 0xc]
  - 0x00779c17: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x00779c2e: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x00779c39: [8d4c2424] lea ecx, [esp + 0x24]  => cat=lea, expr=ecx, [esp + 0x24]
  - 0x00779c42: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x00779c4b: [8d4c240c] lea ecx, [esp + 0xc]  => cat=lea, expr=ecx, [esp + 0xc]
  - 0x00779c58: [8bce] mov ecx, esi  => cat=reg, expr=esi
  - 0x00779c60: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779c69: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x00779c72: [8d4c2454] lea ecx, [esp + 0x54]  => cat=lea, expr=ecx, [esp + 0x54]
  - 0x00779c9f: [8d4c2454] lea ecx, [esp + 0x54]  => cat=lea, expr=ecx, [esp + 0x54]
  - 0x00779caa: [8d4c2450] lea ecx, [esp + 0x50]  => cat=lea, expr=ecx, [esp + 0x50]
  - 0x00779cb8: [8d4c2450] lea ecx, [esp + 0x50]  => cat=lea, expr=ecx, [esp + 0x50]
  - 0x00779cc1: [8d4c2450] lea ecx, [esp + 0x50]  => cat=lea, expr=ecx, [esp + 0x50]
  - 0x00779cca: [8d4c2450] lea ecx, [esp + 0x50]  => cat=lea, expr=ecx, [esp + 0x50]
  - 0x00779cdf: [8d4c2420] lea ecx, [esp + 0x20]  => cat=lea, expr=ecx, [esp + 0x20]
  - 0x00779d15: [8d4c2450] lea ecx, [esp + 0x50]  => cat=lea, expr=ecx, [esp + 0x50]
  - 0x00779d4b: [8d4c2450] lea ecx, [esp + 0x50]  => cat=lea, expr=ecx, [esp + 0x50]
  - 0x00779d51: [8d4c2418] lea ecx, [esp + 0x18]  => cat=lea, expr=ecx, [esp + 0x18]
  - 0x00779d5a: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779d68: [8d4c240c] lea ecx, [esp + 0xc]  => cat=lea, expr=ecx, [esp + 0xc]
  - 0x00779d81: [8d4c241c] lea ecx, [esp + 0x1c]  => cat=lea, expr=ecx, [esp + 0x1c]
  - 0x00779d8a: [8d4c240c] lea ecx, [esp + 0xc]  => cat=lea, expr=ecx, [esp + 0xc]
  - 0x00779d93: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779d9c: [8d4c2450] lea ecx, [esp + 0x50]  => cat=lea, expr=ecx, [esp + 0x50]
  - 0x00779da1: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x00779daa: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x00779db3: [8d4c2450] lea ecx, [esp + 0x50]  => cat=lea, expr=ecx, [esp + 0x50]
  - 0x00779ddf: [8d4c2458] lea ecx, [esp + 0x58]  => cat=lea, expr=ecx, [esp + 0x58]
- earliest direct ecx constant anchor: NOT_FOUND
- propagated ecx at call: kind=U val=- defsite=0x779ddf in_table=False
- last control transfer before call: 0x779dcc; cross_block=False
- post-call [reg+disp] WRITE disp set: ['0x18', '0x1c', '0x20', '0x24', '0x2c', '0x30', '0x38', '0x3c', '0x44', '0x48', '0x4c', '0x50', '0x54', '0x58']
- intersection with 0x47ae10 [ebx+disp] READ set: 0x54
- VERDICT: H2

### call 0x00779f23
- before window 0x00779d23..0x00779f23: 141 ins, aligned_start=0x00779d23, decoded=True
- after  window 0x00779f23..0x0077a023: 67 ins, aligned_start=0x00779f23, decoded=True
- ecx writes (30):
  - 0x00779d4b: [8d4c2450] lea ecx, [esp + 0x50]  => cat=lea, expr=ecx, [esp + 0x50]
  - 0x00779d51: [8d4c2418] lea ecx, [esp + 0x18]  => cat=lea, expr=ecx, [esp + 0x18]
  - 0x00779d5a: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779d68: [8d4c240c] lea ecx, [esp + 0xc]  => cat=lea, expr=ecx, [esp + 0xc]
  - 0x00779d81: [8d4c241c] lea ecx, [esp + 0x1c]  => cat=lea, expr=ecx, [esp + 0x1c]
  - 0x00779d8a: [8d4c240c] lea ecx, [esp + 0xc]  => cat=lea, expr=ecx, [esp + 0xc]
  - 0x00779d93: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779d9c: [8d4c2450] lea ecx, [esp + 0x50]  => cat=lea, expr=ecx, [esp + 0x50]
  - 0x00779da1: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x00779daa: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x00779db3: [8d4c2450] lea ecx, [esp + 0x50]  => cat=lea, expr=ecx, [esp + 0x50]
  - 0x00779ddf: [8d4c2458] lea ecx, [esp + 0x58]  => cat=lea, expr=ecx, [esp + 0x58]
  - 0x00779dea: [8d4c2454] lea ecx, [esp + 0x54]  => cat=lea, expr=ecx, [esp + 0x54]
  - 0x00779df9: [8bce] mov ecx, esi  => cat=reg, expr=esi
  - 0x00779e0a: [8d4c2424] lea ecx, [esp + 0x24]  => cat=lea, expr=ecx, [esp + 0x24]
  - 0x00779e40: [8d4c2454] lea ecx, [esp + 0x54]  => cat=lea, expr=ecx, [esp + 0x54]
  - 0x00779e4e: [8d4c241c] lea ecx, [esp + 0x1c]  => cat=lea, expr=ecx, [esp + 0x1c]
  - 0x00779e77: [8d4c2454] lea ecx, [esp + 0x54]  => cat=lea, expr=ecx, [esp + 0x54]
  - 0x00779e80: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779e89: [8d4c240c] lea ecx, [esp + 0xc]  => cat=lea, expr=ecx, [esp + 0xc]
  - 0x00779e97: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x00779eae: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x00779eb9: [8d4c2424] lea ecx, [esp + 0x24]  => cat=lea, expr=ecx, [esp + 0x24]
  - 0x00779ec2: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x00779ecb: [8d4c240c] lea ecx, [esp + 0xc]  => cat=lea, expr=ecx, [esp + 0xc]
  - 0x00779ed8: [8bce] mov ecx, esi  => cat=reg, expr=esi
  - 0x00779ee0: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779ee9: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x00779ef2: [8d4c2454] lea ecx, [esp + 0x54]  => cat=lea, expr=ecx, [esp + 0x54]
  - 0x00779f1f: [8d4c2454] lea ecx, [esp + 0x54]  => cat=lea, expr=ecx, [esp + 0x54]
- earliest direct ecx constant anchor: NOT_FOUND
- propagated ecx at call: kind=U val=- defsite=0x779f1f in_table=False
- last control transfer before call: 0x779f0d; cross_block=False
- post-call [reg+disp] WRITE disp set: ['0x14', '0x1c', '0x20', '0x28', '0x2c', '0x34', '0x38', '0x3c', '0x40', '0x44', '0x48', '0x4c', '0x50']
- intersection with 0x47ae10 [ebx+disp] READ set: NOT_FOUND
- VERDICT: H2

### call 0x0077a0f7
- before window 0x00779ef7..0x0077a0f7: 146 ins, aligned_start=0x00779ef7, decoded=True
- after  window 0x0077a0f7..0x0077a1f7: 67 ins, aligned_start=0x0077a0f7, decoded=True
- ecx writes (29):
  - 0x00779f1f: [8d4c2454] lea ecx, [esp + 0x54]  => cat=lea, expr=ecx, [esp + 0x54]
  - 0x00779f2a: [8d4c2450] lea ecx, [esp + 0x50]  => cat=lea, expr=ecx, [esp + 0x50]
  - 0x00779f38: [8d4c2450] lea ecx, [esp + 0x50]  => cat=lea, expr=ecx, [esp + 0x50]
  - 0x00779f41: [8d4c2450] lea ecx, [esp + 0x50]  => cat=lea, expr=ecx, [esp + 0x50]
  - 0x00779f4a: [8d4c2450] lea ecx, [esp + 0x50]  => cat=lea, expr=ecx, [esp + 0x50]
  - 0x00779f5f: [8d4c2420] lea ecx, [esp + 0x20]  => cat=lea, expr=ecx, [esp + 0x20]
  - 0x00779f95: [8d4c2450] lea ecx, [esp + 0x50]  => cat=lea, expr=ecx, [esp + 0x50]
  - 0x00779fcb: [8d4c2450] lea ecx, [esp + 0x50]  => cat=lea, expr=ecx, [esp + 0x50]
  - 0x00779fd1: [8d4c2418] lea ecx, [esp + 0x18]  => cat=lea, expr=ecx, [esp + 0x18]
  - 0x00779fda: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x00779fe8: [8d4c240c] lea ecx, [esp + 0xc]  => cat=lea, expr=ecx, [esp + 0xc]
  - 0x0077a001: [8d4c241c] lea ecx, [esp + 0x1c]  => cat=lea, expr=ecx, [esp + 0x1c]
  - 0x0077a00a: [8d4c240c] lea ecx, [esp + 0xc]  => cat=lea, expr=ecx, [esp + 0xc]
  - 0x0077a013: [8d4c2408] lea ecx, [esp + 8]  => cat=lea, expr=ecx, [esp + 8]
  - 0x0077a01c: [8d4c2450] lea ecx, [esp + 0x50]  => cat=lea, expr=ecx, [esp + 0x50]
  - 0x0077a021: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x0077a02a: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x0077a033: [8d4c2450] lea ecx, [esp + 0x50]  => cat=lea, expr=ecx, [esp + 0x50]
  - 0x0077a053: [8d4e40] lea ecx, [esi + 0x40]  => cat=lea, expr=ecx, [esi + 0x40]
  - 0x0077a061: [8d4e3c] lea ecx, [esi + 0x3c]  => cat=lea, expr=ecx, [esi + 0x3c]
  - 0x0077a069: [8d4e0c] lea ecx, [esi + 0xc]  => cat=lea, expr=ecx, [esi + 0xc]
  - 0x0077a071: [8bce] mov ecx, esi  => cat=reg, expr=esi
  - 0x0077a08c: [8d4c2454] lea ecx, [esp + 0x54]  => cat=lea, expr=ecx, [esp + 0x54]
  - 0x0077a0af: [8d4c2414] lea ecx, [esp + 0x14]  => cat=lea, expr=ecx, [esp + 0x14]
  - 0x0077a0b8: [8bcf] mov ecx, edi  => cat=reg, expr=edi
  - 0x0077a0c9: [8d4c2410] lea ecx, [esp + 0x10]  => cat=lea, expr=ecx, [esp + 0x10]
  - 0x0077a0d4: [8d4c240c] lea ecx, [esp + 0xc]  => cat=lea, expr=ecx, [esp + 0xc]
  - 0x0077a0dd: [8d4c2454] lea ecx, [esp + 0x54]  => cat=lea, expr=ecx, [esp + 0x54]
  - 0x0077a0f3: [8d4c2460] lea ecx, [esp + 0x60]  => cat=lea, expr=ecx, [esp + 0x60]
- earliest direct ecx constant anchor: NOT_FOUND
- propagated ecx at call: kind=U val=- defsite=0x77a0f3 in_table=False
- last control transfer before call: 0x77a0e8; cross_block=False
- post-call [reg+disp] WRITE disp set: ['0x18', '0x1c', '0x20', '0x24', '0x28', '0x2c', '0x30', '0x38', '0x3c', '0x44', '0x48', '0x4c', '0x50', '0x54', '0x58']
- intersection with 0x47ae10 [ebx+disp] READ set: 0x54
- VERDICT: H2

## 4. 正反控 (同命令输出)
- disasm 0x47a9d0..0x47a9d0+0x40 (29 ins):
  - 0x0047a9d0 56               push esi
  - 0x0047a9d1 8bf1             mov esi, ecx
  - 0x0047a9d3 e84871fbff       call 0x431b20
  - 0x0047a9d8 8b442408         mov eax, dword ptr [esp + 8]
  - 0x0047a9dc 8bce             mov ecx, esi
  - 0x0047a9de 50               push eax
  - 0x0047a9df c6465400         mov byte ptr [esi + 0x54], 0
  - 0x0047a9e3 c70668167e00     mov dword ptr [esi], 0x7e1668
  - 0x0047a9e9 e822040000       call 0x47ae10
  - 0x0047a9ee 8bc6             mov eax, esi
  - 0x0047a9f0 5e               pop esi
  - 0x0047a9f1 c20400           ret 4
  - 0x0047a9f4 90               nop 
  - 0x0047a9f5 90               nop 
  - 0x0047a9f6 90               nop 
  - 0x0047a9f7 90               nop 
  - 0x0047a9f8 90               nop 
  - 0x0047a9f9 90               nop 
  - 0x0047a9fa 90               nop 
  - 0x0047a9fb 90               nop 
  - 0x0047a9fc 90               nop 
  - 0x0047a9fd 90               nop 
  - 0x0047a9fe 90               nop 
  - 0x0047a9ff 90               nop 
  - 0x0047aa00 56               push esi
  - 0x0047aa01 8bf1             mov esi, ecx
  - 0x0047aa03 e81871fbff       call 0x431b20
  - 0x0047aa08 8b4c2408         mov ecx, dword ptr [esp + 8]
  - 0x0047aa0c c6465400         mov byte ptr [esi + 0x54], 0
- POS control @0x47a9e9: bytes=e822040000 ins=`call 0x47ae10`
  - call target = 0x0047ae10 (expected 0x0047ae10)
- POS control mov eax,esi (89 f0) occurrences in window: 0x0047a9ee bytes=8bc6
- neg control 0x47a9d1 in instruction-start index: False
- neg control bytes @0x47a9d1: 8bf1e84871
- neg control ret-padding region: 0x007c60b7 bytes=c3cccccccccccccc ins=32 first='ret '
- neg control ecx-CONSTANT-write count in that region: 0 (expected 0)

## 5. 聚合结论表
| call VA | anchor | disp∩READ | verdict | first undecidable |
|---|---|---|---|---|
| 0x00764a33 | NOT_FOUND | NOT_FOUND | H2 | - |
| 0x00764daa | NOT_FOUND | NOT_FOUND | H2 | - |
| 0x00778756 | NOT_FOUND | NOT_FOUND | H2 | - |
| 0x00778a3d | NOT_FOUND | 0x54 | H2 | - |
| 0x00779740 | NOT_FOUND | NOT_FOUND | H2 | - |
| 0x00779843 | NOT_FOUND | NOT_FOUND | H2 | - |
| 0x00779950 | NOT_FOUND | NOT_FOUND | H2 | - |
| 0x00779a53 | NOT_FOUND | NOT_FOUND | H2 | - |
| 0x00779b63 | NOT_FOUND | 0x54 | H2 | - |
| 0x00779ca3 | NOT_FOUND | NOT_FOUND | H2 | - |
| 0x00779de3 | NOT_FOUND | 0x54 | H2 | - |
| 0x00779f23 | NOT_FOUND | NOT_FOUND | H2 | - |
| 0x0077a0f7 | NOT_FOUND | 0x54 | H2 | - |
- aggregate: H1=0 H2=13 H3=0 total=13
- hash_match=True, e8_candidates=13, verified_calls=13
- 仍缺证据清单:
  - 未启动 gamemd.exe，未做运行期采样；this 的运行时值、表项实际内容未取证。
  - 跨块 ecx 定义（jcc/call 之后）未做路径敏感合并，仅按线性窗口+控制流标记不可判。
  - 寄存器别名仅按静态文本匹配，未做语义等价；[ebx+disp] 读集不覆盖非 ebx 基址。
  - 不把数据等价升格为函数指针语义；不把调用约定推测当事实（call 后寄存器按控制流转移置不可判）。
  - 0x47ae10 函数体以首个 ret 截断，若存在尾部可达块未纳入。

## 6. 回填占位字段
| 字段 | 值 |
|---|---|
| 实际轮次 |  |
| 耗时 |  (script wall measured: 1.45s) |
| 是否 OVERTIME |  |
- script_wall_seconds_measured: 1.45

## 附录 A. 逐点线性反汇编窗口全文

#### call 0x00764a33 -- before 0x00764833..0x00764a33
0x00764833  17                   pop ss
0x00764834  7e00                 jle 0x764836
0x00764836  dd0508177e00         fld qword ptr [0x7e1708]
0x0076483c  e86f470600           call 0x7c8fb0
0x00764841  dcc0                 fadd st(0), st(0)
0x00764843  83ec08               sub esp, 8
0x00764846  dd1c24               fstp qword ptr [esp]
0x00764849  e8f263d6ff           call 0x4cac40
0x0076484e  dd1d9026b700         fstp qword ptr [0xb72690]
0x00764854  83c408               add esp, 8
0x00764857  c3                   ret 
0x00764858  90                   nop 
0x00764859  90                   nop 
0x0076485a  90                   nop 
0x0076485b  90                   nop 
0x0076485c  90                   nop 
0x0076485d  90                   nop 
0x0076485e  90                   nop 
0x0076485f  90                   nop 
0x00764860  dd059026b700         fld qword ptr [0xb72690]
0x00764866  dc35106f7f00         fdiv qword ptr [0x7f6f10]
0x0076486c  dd1de026b700         fstp qword ptr [0xb726e0]
0x00764872  c3                   ret 
0x00764873  90                   nop 
0x00764874  90                   nop 
0x00764875  90                   nop 
0x00764876  90                   nop 
0x00764877  90                   nop 
0x00764878  90                   nop 
0x00764879  90                   nop 
0x0076487a  90                   nop 
0x0076487b  90                   nop 
0x0076487c  90                   nop 
0x0076487d  90                   nop 
0x0076487e  90                   nop 
0x0076487f  90                   nop 
0x00764880  dd0518177e00         fld qword ptr [0x7e1718]
0x00764886  dc35e026b700         fdiv qword ptr [0xb726e0]
0x0076488c  dd1dc826b700         fstp qword ptr [0xb726c8]
0x00764892  c3                   ret 
0x00764893  90                   nop 
0x00764894  90                   nop 
0x00764895  90                   nop 
0x00764896  90                   nop 
0x00764897  90                   nop 
0x00764898  90                   nop 
0x00764899  90                   nop 
0x0076489a  90                   nop 
0x0076489b  90                   nop 
0x0076489c  90                   nop 
0x0076489d  90                   nop 
0x0076489e  90                   nop 
0x0076489f  90                   nop 
0x007648a0  dd05186f7f00         fld qword ptr [0x7f6f18]
0x007648a6  dc0d20177e00         fmul qword ptr [0x7e1720]
0x007648ac  dd1dc026b700         fstp qword ptr [0xb726c0]
0x007648b2  c3                   ret 
0x007648b3  90                   nop 
0x007648b4  90                   nop 
0x007648b5  90                   nop 
0x007648b6  90                   nop 
0x007648b7  90                   nop 
0x007648b8  90                   nop 
0x007648b9  90                   nop 
0x007648ba  90                   nop 
0x007648bb  90                   nop 
0x007648bc  90                   nop 
0x007648bd  90                   nop 
0x007648be  90                   nop 
0x007648bf  90                   nop 
0x007648c0  dd05186f7f00         fld qword ptr [0x7f6f18]
0x007648c6  dc0d28177e00         fmul qword ptr [0x7e1728]
0x007648cc  dd1d9826b700         fstp qword ptr [0xb72698]
0x007648d2  c3                   ret 
0x007648d3  90                   nop 
0x007648d4  90                   nop 
0x007648d5  90                   nop 
0x007648d6  90                   nop 
0x007648d7  90                   nop 
0x007648d8  90                   nop 
0x007648d9  90                   nop 
0x007648da  90                   nop 
0x007648db  90                   nop 
0x007648dc  90                   nop 
0x007648dd  90                   nop 
0x007648de  90                   nop 
0x007648df  90                   nop 
0x007648e0  dd05186f7f00         fld qword ptr [0x7f6f18]
0x007648e6  dc0d30177e00         fmul qword ptr [0x7e1730]
0x007648ec  dd1d7026b700         fstp qword ptr [0xb72670]
0x007648f2  c3                   ret 
0x007648f3  90                   nop 
0x007648f4  90                   nop 
0x007648f5  90                   nop 
0x007648f6  90                   nop 
0x007648f7  90                   nop 
0x007648f8  90                   nop 
0x007648f9  90                   nop 
0x007648fa  90                   nop 
0x007648fb  90                   nop 
0x007648fc  90                   nop 
0x007648fd  90                   nop 
0x007648fe  90                   nop 
0x007648ff  90                   nop 
0x00764900  dd057026b700         fld qword ptr [0xb72670]
0x00764906  dc259826b700         fsub qword ptr [0xb72698]
0x0076490c  83ec08               sub esp, 8
0x0076490f  dd1c24               fstp qword ptr [esp]
0x00764912  e83964d6ff           call 0x4cad50
0x00764917  dc0d9026b700         fmul qword ptr [0xb72690]
0x0076491d  83c408               add esp, 8
0x00764920  dc0d38177e00         fmul qword ptr [0x7e1738]
0x00764926  e8d5150600           call 0x7c5f00
0x0076492b  a3e826b700           mov dword ptr [0xb726e8], eax
0x00764930  c3                   ret 
0x00764931  90                   nop 
0x00764932  90                   nop 
0x00764933  90                   nop 
0x00764934  90                   nop 
0x00764935  90                   nop 
0x00764936  90                   nop 
0x00764937  90                   nop 
0x00764938  90                   nop 
0x00764939  90                   nop 
0x0076493a  90                   nop 
0x0076493b  90                   nop 
0x0076493c  90                   nop 
0x0076493d  90                   nop 
0x0076493e  90                   nop 
0x0076493f  90                   nop 
0x00764940  db05e826b700         fild dword ptr [0xb726e8]
0x00764946  83ec08               sub esp, 8
0x00764949  dc0d40177e00         fmul qword ptr [0x7e1740]
0x0076494f  dd1c24               fstp qword ptr [esp]
0x00764952  e88964d6ff           call 0x4cade0
0x00764957  dd1da026b700         fstp qword ptr [0xb726a0]
0x0076495d  83c408               add esp, 8
0x00764960  c3                   ret 
0x00764961  90                   nop 
0x00764962  90                   nop 
0x00764963  90                   nop 
0x00764964  90                   nop 
0x00764965  90                   nop 
0x00764966  90                   nop 
0x00764967  90                   nop 
0x00764968  90                   nop 
0x00764969  90                   nop 
0x0076496a  90                   nop 
0x0076496b  90                   nop 
0x0076496c  90                   nop 
0x0076496d  90                   nop 
0x0076496e  90                   nop 
0x0076496f  90                   nop 
0x00764970  51                   push ecx
0x00764971  a1e826b700           mov eax, dword ptr [0xb726e8]
0x00764976  83ec08               sub esp, 8
0x00764979  8d0c00               lea ecx, [eax + eax]
0x0076497c  894c2408             mov dword ptr [esp + 8], ecx
0x00764980  db442408             fild dword ptr [esp + 8]
0x00764984  dc359026b700         fdiv qword ptr [0xb72690]
0x0076498a  dd1c24               fstp qword ptr [esp]
0x0076498d  e84e64d6ff           call 0x4cade0
0x00764992  dd1db826b700         fstp qword ptr [0xb726b8]
0x00764998  83c40c               add esp, 0xc
0x0076499b  c3                   ret 
0x0076499c  90                   nop 
0x0076499d  90                   nop 
0x0076499e  90                   nop 
0x0076499f  90                   nop 
0x007649a0  51                   push ecx
0x007649a1  a1e826b700           mov eax, dword ptr [0xb726e8]
0x007649a6  8d0c8500000000       lea ecx, [eax*4]
0x007649ad  894c2400             mov dword ptr [esp], ecx
0x007649b1  db442400             fild dword ptr [esp]
0x007649b5  dc0538177e00         fadd qword ptr [0x7e1738]
0x007649bb  e840150600           call 0x7c5f00
0x007649c0  a3dc26b700           mov dword ptr [0xb726dc], eax
0x007649c5  59                   pop ecx
0x007649c6  c3                   ret 
0x007649c7  90                   nop 
0x007649c8  90                   nop 
0x007649c9  90                   nop 
0x007649ca  90                   nop 
0x007649cb  90                   nop 
0x007649cc  90                   nop 
0x007649cd  90                   nop 
0x007649ce  90                   nop 
0x007649cf  90                   nop 
0x007649d0  33c0                 xor eax, eax
0x007649d2  66a38826b700         mov word ptr [0xb72688], ax
0x007649d8  66a38a26b700         mov word ptr [0xb7268a], ax
0x007649de  c3                   ret 
0x007649df  90                   nop 
0x007649e0  33c0                 xor eax, eax
0x007649e2  a3a826b700           mov dword ptr [0xb726a8], eax
0x007649e7  a3ac26b700           mov dword ptr [0xb726ac], eax
0x007649ec  a3b026b700           mov dword ptr [0xb726b0], eax
0x007649f1  c3                   ret 
0x007649f2  90                   nop 
0x007649f3  90                   nop 
0x007649f4  90                   nop 
0x007649f5  90                   nop 
0x007649f6  90                   nop 
0x007649f7  90                   nop 
0x007649f8  90                   nop 
0x007649f9  90                   nop 
0x007649fa  90                   nop 
0x007649fb  90                   nop 
0x007649fc  90                   nop 
0x007649fd  90                   nop 
0x007649fe  90                   nop 
0x007649ff  90                   nop 
0x00764a00  b880000000           mov eax, 0x80
0x00764a05  c705d826b70000000000 mov dword ptr [0xb726d8], 0
0x00764a0f  a3d026b700           mov dword ptr [0xb726d0], eax
0x00764a14  a3d426b700           mov dword ptr [0xb726d4], eax
0x00764a19  c3                   ret 
0x00764a1a  90                   nop 
0x00764a1b  90                   nop 
0x00764a1c  90                   nop 
0x00764a1d  90                   nop 
0x00764a1e  90                   nop 
0x00764a1f  90                   nop 
0x00764a20  81ec9c000000         sub esp, 0x9c
0x00764a26  53                   push ebx
0x00764a27  56                   push esi
0x00764a28  8bf1                 mov esi, ecx
0x00764a2a  68dc7f8400           push 0x847fdc
0x00764a2f  8d4c2450             lea ecx, [esp + 0x50]

#### call 0x00764a33 -- after 0x00764a33..0x00764b33
0x00764a33  e8985fd1ff           call 0x47a9d0
0x00764a38  33db                 xor ebx, ebx
0x00764a3a  8d4c244c             lea ecx, [esp + 0x4c]
0x00764a3e  53                   push ebx
0x00764a3f  e8ccd4ccff           call 0x431f10
0x00764a44  84c0                 test al, al
0x00764a46  0f84bf000000         je 0x764b0b
0x00764a4c  8d4c241c             lea ecx, [esp + 0x1c]
0x00764a50  895c2410             mov dword ptr [esp + 0x10], ebx
0x00764a54  895c2414             mov dword ptr [esp + 0x14], ebx
0x00764a58  e8c398caff           call 0x40e320
0x00764a5d  8d4c2428             lea ecx, [esp + 0x28]
0x00764a61  e8ba98caff           call 0x40e320
0x00764a66  8d442428             lea eax, [esp + 0x28]
0x00764a6a  8d4c241c             lea ecx, [esp + 0x1c]
0x00764a6e  50                   push eax
0x00764a6f  c744241c041b7e00     mov dword ptr [esp + 0x1c], 0x7e1b04
0x00764a77  e8c498caff           call 0x40e340
0x00764a7c  8d4c244c             lea ecx, [esp + 0x4c]
0x00764a80  c7442418fc1a7e00     mov dword ptr [esp + 0x18], 0x7e1afc
0x00764a88  53                   push ebx
0x00764a89  51                   push ecx
0x00764a8a  8d4c2414             lea ecx, [esp + 0x14]
0x00764a8e  895c243c             mov dword ptr [esp + 0x3c], ebx
0x00764a92  895c2440             mov dword ptr [esp + 0x40], ebx
0x00764a96  895c2444             mov dword ptr [esp + 0x44], ebx
0x00764a9a  885c2448             mov byte ptr [esp + 0x48], bl
0x00764a9e  895c244c             mov dword ptr [esp + 0x4c], ebx
0x00764aa2  895c2450             mov dword ptr [esp + 0x50], ebx
0x00764aa6  c7442414f4a57e00     mov dword ptr [esp + 0x14], 0x7ea5f4
0x00764aae  e85d0fdcff           call 0x525a10
0x00764ab3  8d4c244c             lea ecx, [esp + 0x4c]
0x00764ab7  e804dbccff           call 0x4325c0
0x00764abc  8d4c2408             lea ecx, [esp + 8]
0x00764ac0  68d07f8400           push 0x847fd0
0x00764ac5  e866fb0400           call 0x7b4630
0x00764aca  8d542408             lea edx, [esp + 8]
0x00764ace  8d4c240c             lea ecx, [esp + 0xc]
0x00764ad2  6aff                 push -1
0x00764ad4  52                   push edx
0x00764ad5  56                   push esi
0x00764ad6  e8152edcff           call 0x5278f0
0x00764adb  8d4c2408             lea ecx, [esp + 8]
0x00764adf  8bf0                 mov esi, eax
0x00764ae1  e80afc0400           call 0x7b46f0
0x00764ae6  8d4c240c             lea ecx, [esp + 0xc]
0x00764aea  e8010cdcff           call 0x5256f0
0x00764aef  8d4c244c             lea ecx, [esp + 0x4c]
0x00764af3  c744244c68167e00     mov dword ptr [esp + 0x4c], 0x7e1668
0x00764afb  e880d0ccff           call 0x431b80
0x00764b00  8bc6                 mov eax, esi
0x00764b02  5e                   pop esi
0x00764b03  5b                   pop ebx
0x00764b04  81c49c000000         add esp, 0x9c
0x00764b0a  c3                   ret 
0x00764b0b  8d4c244c             lea ecx, [esp + 0x4c]
0x00764b0f  c744244c68167e00     mov dword ptr [esp + 0x4c], 0x7e1668
0x00764b17  e864d0ccff           call 0x431b80
0x00764b1c  83c8ff               or eax, 0xffffffff
0x00764b1f  5e                   pop esi
0x00764b20  5b                   pop ebx
0x00764b21  81c49c000000         add esp, 0x9c
0x00764b27  c3                   ret 
0x00764b28  90                   nop 
0x00764b29  90                   nop 
0x00764b2a  90                   nop 
0x00764b2b  90                   nop 
0x00764b2c  90                   nop 
0x00764b2d  90                   nop 
0x00764b2e  90                   nop 
0x00764b2f  90                   nop 
0x00764b30  53                   push ebx
0x00764b31  8b5c2408             mov ebx, dword ptr [esp + 8]

#### call 0x00764daa -- before 0x00764baa..0x00764daa
0x00764baa  894604               mov dword ptr [esi + 4], eax
0x00764bad  c70654097f00         mov dword ptr [esi], 0x7f0954
0x00764bb3  e87888efff           call 0x65d430
0x00764bb8  8b9c24d8000000       mov ebx, dword ptr [esp + 0xd8]
0x00764bbf  c7076c6f7f00         mov dword ptr [edi], 0x7f6f6c
0x00764bc5  8bcf                 mov ecx, edi
0x00764bc7  8b4304               mov eax, dword ptr [ebx + 4]
0x00764bca  50                   push eax
0x00764bcb  e8b088efff           call 0x65d480
0x00764bd0  8b5304               mov edx, dword ptr [ebx + 4]
0x00764bd3  8d6e10               lea ebp, [esi + 0x10]
0x00764bd6  83c208               add edx, 8
0x00764bd9  8bcd                 mov ecx, ebp
0x00764bdb  e8202f0000           call 0x767b00
0x00764be0  8d7e18               lea edi, [esi + 0x18]
0x00764be3  6a00                 push 0
0x00764be5  6a04                 push 4
0x00764be7  8bcf                 mov ecx, edi
0x00764be9  e8a2100000           call 0x765c90
0x00764bee  8b9424d4000000       mov edx, dword ptr [esp + 0xd4]
0x00764bf5  33c0                 xor eax, eax
0x00764bf7  c7074c6f7f00         mov dword ptr [edi], 0x7f6f4c
0x00764bfd  c747140a000000       mov dword ptr [edi + 0x14], 0xa
0x00764c04  894710               mov dword ptr [edi + 0x10], eax
0x00764c07  8d4e48               lea ecx, [esi + 0x48]
0x00764c0a  52                   push edx
0x00764c0b  894644               mov dword ptr [esi + 0x44], eax
0x00764c0e  e87dfa0400           call 0x7b4690
0x00764c13  8d4634               lea eax, [esi + 0x34]
0x00764c16  33c9                 xor ecx, ecx
0x00764c18  c7063c6f7f00         mov dword ptr [esi], 0x7f6f3c
0x00764c1e  8908                 mov dword ptr [eax], ecx
0x00764c20  894804               mov dword ptr [eax + 4], ecx
0x00764c23  894808               mov dword ptr [eax + 8], ecx
0x00764c26  89480c               mov dword ptr [eax + 0xc], ecx
0x00764c29  8b4b04               mov ecx, dword ptr [ebx + 4]
0x00764c2c  8b410c               mov eax, dword ptr [ecx + 0xc]
0x00764c2f  85c0                 test eax, eax
0x00764c31  0f846a010000         je 0x764da1
0x00764c37  8b6d04               mov ebp, dword ptr [ebp + 4]
0x00764c3a  e8a1730000           call 0x76bfe0
0x00764c3f  8d54242c             lea edx, [esp + 0x2c]
0x00764c43  50                   push eax
0x00764c44  52                   push edx
0x00764c45  8bcd                 mov ecx, ebp
0x00764c47  e8642f0000           call 0x767bb0
0x00764c4c  8b4304               mov eax, dword ptr [ebx + 4]
0x00764c4f  83c008               add eax, 8
0x00764c52  8b4004               mov eax, dword ptr [eax + 4]
0x00764c55  8b6820               mov ebp, dword ptr [eax + 0x20]
0x00764c58  8bcd                 mov ecx, ebp
0x00764c5a  4d                   dec ebp
0x00764c5b  85c9                 test ecx, ecx
0x00764c5d  896c2410             mov dword ptr [esp + 0x10], ebp
0x00764c61  0f8429010000         je 0x764d90
0x00764c67  8b4c2430             mov ecx, dword ptr [esp + 0x30]
0x00764c6b  55                   push ebp
0x00764c6c  e88fa90000           call 0x76f600
0x00764c71  83f801               cmp eax, 1
0x00764c74  0f8507010000         jne 0x764d81
0x00764c7a  8b4304               mov eax, dword ptr [ebx + 4]
0x00764c7d  83c008               add eax, 8
0x00764c80  8b4004               mov eax, dword ptr [eax + 4]
0x00764c83  83c02c               add eax, 0x2c
0x00764c86  3b6810               cmp ebp, dword ptr [eax + 0x10]
0x00764c89  7308                 jae 0x764c93
0x00764c8b  8b5004               mov edx, dword ptr [eax + 4]
0x00764c8e  8d2cea               lea ebp, [edx + ebp*8]
0x00764c91  eb25                 jmp 0x764cb8
0x00764c93  8d4c241c             lea ecx, [esp + 0x1c]
0x00764c97  e89487efff           call 0x65d430
0x00764c9c  8b8424cc000000       mov eax, dword ptr [esp + 0xcc]
0x00764ca3  c744241ca4bf7e00     mov dword ptr [esp + 0x1c], 0x7ebfa4
0x00764cab  0c01                 or al, 1
0x00764cad  8d6c241c             lea ebp, [esp + 0x1c]
0x00764cb1  898424cc000000       mov dword ptr [esp + 0xcc], eax
0x00764cb8  8d4c2414             lea ecx, [esp + 0x14]
0x00764cbc  e86f87efff           call 0x65d430
0x00764cc1  c7442414a4bf7e00     mov dword ptr [esp + 0x14], 0x7ebfa4
0x00764cc9  8b4504               mov eax, dword ptr [ebp + 4]
0x00764ccc  50                   push eax
0x00764ccd  8d4c2418             lea ecx, [esp + 0x18]
0x00764cd1  e8aa87efff           call 0x65d480
0x00764cd6  f68424cc00000001     test byte ptr [esp + 0xcc], 1
0x00764cde  7421                 je 0x764d01
0x00764ce0  8b8424cc000000       mov eax, dword ptr [esp + 0xcc]
0x00764ce7  8d4c241c             lea ecx, [esp + 0x1c]
0x00764ceb  24fe                 and al, 0xfe
0x00764ced  c744241ca4bf7e00     mov dword ptr [esp + 0x1c], 0x7ebfa4
0x00764cf5  898424cc000000       mov dword ptr [esp + 0xcc], eax
0x00764cfc  e85f87efff           call 0x65d460
0x00764d01  8b442418             mov eax, dword ptr [esp + 0x18]
0x00764d05  85c0                 test eax, eax
0x00764d07  7463                 je 0x764d6c
0x00764d09  8d542414             lea edx, [esp + 0x14]
0x00764d0d  8d4c2424             lea ecx, [esp + 0x24]
0x00764d11  e84a120000           call 0x765f60
0x00764d16  8b4f08               mov ecx, dword ptr [edi + 8]
0x00764d19  8b4710               mov eax, dword ptr [edi + 0x10]
0x00764d1c  3bc1                 cmp eax, ecx
0x00764d1e  7c22                 jl 0x764d42
0x00764d20  8a470d               mov al, byte ptr [edi + 0xd]
0x00764d23  84c0                 test al, al
0x00764d25  7504                 jne 0x764d2b
0x00764d27  85c9                 test ecx, ecx
0x00764d29  7530                 jne 0x764d5b
0x00764d2b  8b4714               mov eax, dword ptr [edi + 0x14]
0x00764d2e  85c0                 test eax, eax
0x00764d30  7e29                 jle 0x764d5b
0x00764d32  8b17                 mov edx, dword ptr [edi]
0x00764d34  03c1                 add eax, ecx
0x00764d36  6a00                 push 0
0x00764d38  50                   push eax
0x00764d39  8bcf                 mov ecx, edi
0x00764d3b  ff5208               call dword ptr [edx + 8]
0x00764d3e  84c0                 test al, al
0x00764d40  7419                 je 0x764d5b
0x00764d42  8b4710               mov eax, dword ptr [edi + 0x10]
0x00764d45  8b542428             mov edx, dword ptr [esp + 0x28]
0x00764d49  52                   push edx
0x00764d4a  8d4801               lea ecx, [eax + 1]
0x00764d4d  894f10               mov dword ptr [edi + 0x10], ecx
0x00764d50  8b4f04               mov ecx, dword ptr [edi + 4]
0x00764d53  8d0cc1               lea ecx, [ecx + eax*8]
0x00764d56  e82587efff           call 0x65d480
0x00764d5b  8d4c2424             lea ecx, [esp + 0x24]
0x00764d5f  c7442424346f7f00     mov dword ptr [esp + 0x24], 0x7f6f34
0x00764d67  e8f486efff           call 0x65d460
0x00764d6c  8d4c2414             lea ecx, [esp + 0x14]
0x00764d70  c7442414a4bf7e00     mov dword ptr [esp + 0x14], 0x7ebfa4
0x00764d78  e8e386efff           call 0x65d460
0x00764d7d  8b6c2410             mov ebp, dword ptr [esp + 0x10]
0x00764d81  8bd5                 mov edx, ebp
0x00764d83  4d                   dec ebp
0x00764d84  85d2                 test edx, edx
0x00764d86  896c2410             mov dword ptr [esp + 0x10], ebp
0x00764d8a  0f85d7feffff         jne 0x764c67
0x00764d90  8d4c242c             lea ecx, [esp + 0x2c]
0x00764d94  c744242c2c6f7f00     mov dword ptr [esp + 0x2c], 0x7f6f2c
0x00764d9c  e8bf86efff           call 0x65d460
0x00764da1  68dc7f8400           push 0x847fdc
0x00764da6  8d4c2478             lea ecx, [esp + 0x78]

#### call 0x00764daa -- after 0x00764daa..0x00764eaa
0x00764daa  e8215cd1ff           call 0x47a9d0
0x00764daf  33ff                 xor edi, edi
0x00764db1  8d4c2474             lea ecx, [esp + 0x74]
0x00764db5  57                   push edi
0x00764db6  e855d1ccff           call 0x431f10
0x00764dbb  84c0                 test al, al
0x00764dbd  0f8447010000         je 0x764f0a
0x00764dc3  8d4c2440             lea ecx, [esp + 0x40]
0x00764dc7  897c2438             mov dword ptr [esp + 0x38], edi
0x00764dcb  897c243c             mov dword ptr [esp + 0x3c], edi
0x00764dcf  e80c5fdcff           call 0x52ace0
0x00764dd4  8d442474             lea eax, [esp + 0x74]
0x00764dd8  57                   push edi
0x00764dd9  50                   push eax
0x00764dda  8d4c243c             lea ecx, [esp + 0x3c]
0x00764dde  c7442448fc1a7e00     mov dword ptr [esp + 0x48], 0x7e1afc
0x00764de6  897c2464             mov dword ptr [esp + 0x64], edi
0x00764dea  897c2468             mov dword ptr [esp + 0x68], edi
0x00764dee  897c246c             mov dword ptr [esp + 0x6c], edi
0x00764df2  c644247000           mov byte ptr [esp + 0x70], 0
0x00764df7  897c2474             mov dword ptr [esp + 0x74], edi
0x00764dfb  897c2478             mov dword ptr [esp + 0x78], edi
0x00764dff  c744243cf4a57e00     mov dword ptr [esp + 0x3c], 0x7ea5f4
0x00764e07  e8040cdcff           call 0x525a10
0x00764e0c  8d4c2474             lea ecx, [esp + 0x74]
0x00764e10  e8abd7ccff           call 0x4325c0
0x00764e15  68d07f8400           push 0x847fd0
0x00764e1a  8d4c2414             lea ecx, [esp + 0x14]
0x00764e1e  e80df80400           call 0x7b4630
0x00764e23  8d4c2410             lea ecx, [esp + 0x10]
0x00764e27  6aff                 push -1
0x00764e29  8d4648               lea eax, [esi + 0x48]
0x00764e2c  51                   push ecx
0x00764e2d  50                   push eax
0x00764e2e  8d4c2440             lea ecx, [esp + 0x40]
0x00764e32  e8b92adcff           call 0x5278f0
0x00764e37  8d4c2410             lea ecx, [esp + 0x10]
0x00764e3b  8be8                 mov ebp, eax
0x00764e3d  e8aef80400           call 0x7b46f0
0x00764e42  33d2                 xor edx, edx
0x00764e44  3bef                 cmp ebp, edi
0x00764e46  0f9cc2               setl dl
0x00764e49  4a                   dec edx
0x00764e4a  23d5                 and edx, ebp
0x00764e4c  895630               mov dword ptr [esi + 0x30], edx
0x00764e4f  8b4b04               mov ecx, dword ptr [ebx + 4]
0x00764e52  e849710000           call 0x76bfa0
0x00764e57  394630               cmp dword ptr [esi + 0x30], eax
0x00764e5a  0f8593000000         jne 0x764ef3
0x00764e60  8d6e34               lea ebp, [esi + 0x34]
0x00764e63  8bcf                 mov ecx, edi
0x00764e65  e866a50400           call 0x7af3d0
0x00764e6a  50                   push eax
0x00764e6b  8d442414             lea eax, [esp + 0x14]
0x00764e6f  50                   push eax
0x00764e70  68ac818400           push 0x8481ac
0x00764e75  8d4c2420             lea ecx, [esp + 0x20]
0x00764e79  e8b2f70400           call 0x7b4630
0x00764e7e  8bc8                 mov ecx, eax
0x00764e80  e84b000500           call 0x7b4ed0
0x00764e85  8d4c2414             lea ecx, [esp + 0x14]
0x00764e89  e862f80400           call 0x7b46f0
0x00764e8e  8d4c2410             lea ecx, [esp + 0x10]
0x00764e92  6a00                 push 0
0x00764e94  8d4648               lea eax, [esi + 0x48]
0x00764e97  51                   push ecx
0x00764e98  50                   push eax
0x00764e99  8d4c2440             lea ecx, [esp + 0x40]
0x00764e9d  e84e2adcff           call 0x5278f0
0x00764ea2  33d2                 xor edx, edx
0x00764ea4  8d4c2410             lea ecx, [esp + 0x10]
0x00764ea8  85c0                 test eax, eax

#### call 0x00778756 -- before 0x00778556..0x00778756
0x00778556  90                   nop 
0x00778557  90                   nop 
0x00778558  90                   nop 
0x00778559  90                   nop 
0x0077855a  90                   nop 
0x0077855b  90                   nop 
0x0077855c  90                   nop 
0x0077855d  90                   nop 
0x0077855e  90                   nop 
0x0077855f  90                   nop 
0x00778560  dd05e8747f00         fld qword ptr [0x7f74e8]
0x00778566  dc0d20177e00         fmul qword ptr [0x7e1720]
0x0077856c  dd1dc835b700         fstp qword ptr [0xb735c8]
0x00778572  c3                   ret 
0x00778573  90                   nop 
0x00778574  90                   nop 
0x00778575  90                   nop 
0x00778576  90                   nop 
0x00778577  90                   nop 
0x00778578  90                   nop 
0x00778579  90                   nop 
0x0077857a  90                   nop 
0x0077857b  90                   nop 
0x0077857c  90                   nop 
0x0077857d  90                   nop 
0x0077857e  90                   nop 
0x0077857f  90                   nop 
0x00778580  dd05e8747f00         fld qword ptr [0x7f74e8]
0x00778586  dc0d28177e00         fmul qword ptr [0x7e1728]
0x0077858c  dd1da035b700         fstp qword ptr [0xb735a0]
0x00778592  c3                   ret 
0x00778593  90                   nop 
0x00778594  90                   nop 
0x00778595  90                   nop 
0x00778596  90                   nop 
0x00778597  90                   nop 
0x00778598  90                   nop 
0x00778599  90                   nop 
0x0077859a  90                   nop 
0x0077859b  90                   nop 
0x0077859c  90                   nop 
0x0077859d  90                   nop 
0x0077859e  90                   nop 
0x0077859f  90                   nop 
0x007785a0  dd05e8747f00         fld qword ptr [0x7f74e8]
0x007785a6  dc0d30177e00         fmul qword ptr [0x7e1730]
0x007785ac  dd1d7835b700         fstp qword ptr [0xb73578]
0x007785b2  c3                   ret 
0x007785b3  90                   nop 
0x007785b4  90                   nop 
0x007785b5  90                   nop 
0x007785b6  90                   nop 
0x007785b7  90                   nop 
0x007785b8  90                   nop 
0x007785b9  90                   nop 
0x007785ba  90                   nop 
0x007785bb  90                   nop 
0x007785bc  90                   nop 
0x007785bd  90                   nop 
0x007785be  90                   nop 
0x007785bf  90                   nop 
0x007785c0  dd057835b700         fld qword ptr [0xb73578]
0x007785c6  dc25a035b700         fsub qword ptr [0xb735a0]
0x007785cc  83ec08               sub esp, 8
0x007785cf  dd1c24               fstp qword ptr [esp]
0x007785d2  e87927d5ff           call 0x4cad50
0x007785d7  dc0d9835b700         fmul qword ptr [0xb73598]
0x007785dd  83c408               add esp, 8
0x007785e0  dc0d38177e00         fmul qword ptr [0x7e1738]
0x007785e6  e815d90400           call 0x7c5f00
0x007785eb  a3f035b700           mov dword ptr [0xb735f0], eax
0x007785f0  c3                   ret 
0x007785f1  90                   nop 
0x007785f2  90                   nop 
0x007785f3  90                   nop 
0x007785f4  90                   nop 
0x007785f5  90                   nop 
0x007785f6  90                   nop 
0x007785f7  90                   nop 
0x007785f8  90                   nop 
0x007785f9  90                   nop 
0x007785fa  90                   nop 
0x007785fb  90                   nop 
0x007785fc  90                   nop 
0x007785fd  90                   nop 
0x007785fe  90                   nop 
0x007785ff  90                   nop 
0x00778600  db05f035b700         fild dword ptr [0xb735f0]
0x00778606  83ec08               sub esp, 8
0x00778609  dc0d40177e00         fmul qword ptr [0x7e1740]
0x0077860f  dd1c24               fstp qword ptr [esp]
0x00778612  e8c927d5ff           call 0x4cade0
0x00778617  dd1da835b700         fstp qword ptr [0xb735a8]
0x0077861d  83c408               add esp, 8
0x00778620  c3                   ret 
0x00778621  90                   nop 
0x00778622  90                   nop 
0x00778623  90                   nop 
0x00778624  90                   nop 
0x00778625  90                   nop 
0x00778626  90                   nop 
0x00778627  90                   nop 
0x00778628  90                   nop 
0x00778629  90                   nop 
0x0077862a  90                   nop 
0x0077862b  90                   nop 
0x0077862c  90                   nop 
0x0077862d  90                   nop 
0x0077862e  90                   nop 
0x0077862f  90                   nop 
0x00778630  51                   push ecx
0x00778631  a1f035b700           mov eax, dword ptr [0xb735f0]
0x00778636  83ec08               sub esp, 8
0x00778639  8d0c00               lea ecx, [eax + eax]
0x0077863c  894c2408             mov dword ptr [esp + 8], ecx
0x00778640  db442408             fild dword ptr [esp + 8]
0x00778644  dc359835b700         fdiv qword ptr [0xb73598]
0x0077864a  dd1c24               fstp qword ptr [esp]
0x0077864d  e88e27d5ff           call 0x4cade0
0x00778652  dd1dc035b700         fstp qword ptr [0xb735c0]
0x00778658  83c40c               add esp, 0xc
0x0077865b  c3                   ret 
0x0077865c  90                   nop 
0x0077865d  90                   nop 
0x0077865e  90                   nop 
0x0077865f  90                   nop 
0x00778660  51                   push ecx
0x00778661  a1f035b700           mov eax, dword ptr [0xb735f0]
0x00778666  8d0c8500000000       lea ecx, [eax*4]
0x0077866d  894c2400             mov dword ptr [esp], ecx
0x00778671  db442400             fild dword ptr [esp]
0x00778675  dc0538177e00         fadd qword ptr [0x7e1738]
0x0077867b  e880d80400           call 0x7c5f00
0x00778680  a3e435b700           mov dword ptr [0xb735e4], eax
0x00778685  59                   pop ecx
0x00778686  c3                   ret 
0x00778687  90                   nop 
0x00778688  90                   nop 
0x00778689  90                   nop 
0x0077868a  90                   nop 
0x0077868b  90                   nop 
0x0077868c  90                   nop 
0x0077868d  90                   nop 
0x0077868e  90                   nop 
0x0077868f  90                   nop 
0x00778690  33c0                 xor eax, eax
0x00778692  66a39435b700         mov word ptr [0xb73594], ax
0x00778698  66a39635b700         mov word ptr [0xb73596], ax
0x0077869e  c3                   ret 
0x0077869f  90                   nop 
0x007786a0  33c0                 xor eax, eax
0x007786a2  a3b035b700           mov dword ptr [0xb735b0], eax
0x007786a7  a3b435b700           mov dword ptr [0xb735b4], eax
0x007786ac  a3b835b700           mov dword ptr [0xb735b8], eax
0x007786b1  c3                   ret 
0x007786b2  90                   nop 
0x007786b3  90                   nop 
0x007786b4  90                   nop 
0x007786b5  90                   nop 
0x007786b6  90                   nop 
0x007786b7  90                   nop 
0x007786b8  90                   nop 
0x007786b9  90                   nop 
0x007786ba  90                   nop 
0x007786bb  90                   nop 
0x007786bc  90                   nop 
0x007786bd  90                   nop 
0x007786be  90                   nop 
0x007786bf  90                   nop 
0x007786c0  b880000000           mov eax, 0x80
0x007786c5  c705e035b70000000000 mov dword ptr [0xb735e0], 0
0x007786cf  a3d835b700           mov dword ptr [0xb735d8], eax
0x007786d4  a3dc35b700           mov dword ptr [0xb735dc], eax
0x007786d9  c3                   ret 
0x007786da  90                   nop 
0x007786db  90                   nop 
0x007786dc  90                   nop 
0x007786dd  90                   nop 
0x007786de  90                   nop 
0x007786df  90                   nop 
0x007786e0  68589f8400           push 0x849f58
0x007786e5  b99035b700           mov ecx, 0xb73590
0x007786ea  e841bf0300           call 0x7b4630
0x007786ef  6800877700           push 0x778700
0x007786f4  e891100500           call 0x7c978a
0x007786f9  59                   pop ecx
0x007786fa  c3                   ret 
0x007786fb  90                   nop 
0x007786fc  90                   nop 
0x007786fd  90                   nop 
0x007786fe  90                   nop 
0x007786ff  90                   nop 
0x00778700  b99035b700           mov ecx, 0xb73590
0x00778705  e9e6bf0300           jmp 0x7b46f0
0x0077870a  90                   nop 
0x0077870b  90                   nop 
0x0077870c  90                   nop 
0x0077870d  90                   nop 
0x0077870e  90                   nop 
0x0077870f  90                   nop 
0x00778710  81ecb0000000         sub esp, 0xb0
0x00778716  53                   push ebx
0x00778717  55                   push ebp
0x00778718  894c241c             mov dword ptr [esp + 0x1c], ecx
0x0077871c  56                   push esi
0x0077871d  57                   push edi
0x0077871e  8d4c2418             lea ecx, [esp + 0x18]
0x00778722  e8f9be0300           call 0x7b4620
0x00778727  bffeffffff           mov edi, 0xfffffffe
0x0077872c  8d4c2414             lea ecx, [esp + 0x14]
0x00778730  33db                 xor ebx, ebx
0x00778732  33f6                 xor esi, esi
0x00778734  8bef                 mov ebp, edi
0x00778736  e8e5be0300           call 0x7b4620
0x0077873b  8d4c241c             lea ecx, [esp + 0x1c]
0x0077873f  e87cdf0300           call 0x7b66c0
0x00778744  8d4c2420             lea ecx, [esp + 0x20]
0x00778748  e873df0300           call 0x7b66c0
0x0077874d  8d4c2468             lea ecx, [esp + 0x68]
0x00778751  688c9f8400           push 0x849f8c

#### call 0x00778756 -- after 0x00778756..0x00778856
0x00778756  e87522d0ff           call 0x47a9d0
0x0077875b  8d4c2468             lea ecx, [esp + 0x68]
0x0077875f  53                   push ebx
0x00778760  e8ab97cbff           call 0x431f10
0x00778765  84c0                 test al, al
0x00778767  7522                 jne 0x77878b
0x00778769  8d4c2468             lea ecx, [esp + 0x68]
0x0077876d  e8de49eeff           call 0x65d150
0x00778772  8d4c2468             lea ecx, [esp + 0x68]
0x00778776  e8459ecbff           call 0x4325c0
0x0077877b  8d4c2468             lea ecx, [esp + 0x68]
0x0077877f  6a01                 push 1
0x00778781  688c9f8400           push 0x849f8c
0x00778786  e88527d0ff           call 0x47af10
0x0077878b  53                   push ebx
0x0077878c  8d4c246c             lea ecx, [esp + 0x6c]
0x00778790  e87b97cbff           call 0x431f10
0x00778795  84c0                 test al, al
0x00778797  0f84ea010000         je 0x778987
0x0077879d  8d4c2438             lea ecx, [esp + 0x38]
0x007787a1  895c242c             mov dword ptr [esp + 0x2c], ebx
0x007787a5  895c2430             mov dword ptr [esp + 0x30], ebx
0x007787a9  e8725bc9ff           call 0x40e320
0x007787ae  8d4c2444             lea ecx, [esp + 0x44]
0x007787b2  e8695bc9ff           call 0x40e320
0x007787b7  8d442444             lea eax, [esp + 0x44]
0x007787bb  8d4c2438             lea ecx, [esp + 0x38]
0x007787bf  50                   push eax
0x007787c0  c7442438041b7e00     mov dword ptr [esp + 0x38], 0x7e1b04
0x007787c8  e8735bc9ff           call 0x40e340
0x007787cd  8d4c2468             lea ecx, [esp + 0x68]
0x007787d1  c7442434fc1a7e00     mov dword ptr [esp + 0x34], 0x7e1afc
0x007787d9  53                   push ebx
0x007787da  51                   push ecx
0x007787db  8d4c2430             lea ecx, [esp + 0x30]
0x007787df  895c2458             mov dword ptr [esp + 0x58], ebx
0x007787e3  895c245c             mov dword ptr [esp + 0x5c], ebx
0x007787e7  895c2460             mov dword ptr [esp + 0x60], ebx
0x007787eb  885c2464             mov byte ptr [esp + 0x64], bl
0x007787ef  895c2468             mov dword ptr [esp + 0x68], ebx
0x007787f3  895c246c             mov dword ptr [esp + 0x6c], ebx
0x007787f7  c7442430f4a57e00     mov dword ptr [esp + 0x30], 0x7ea5f4
0x007787ff  e80cd2daff           call 0x525a10
0x00778804  8d4c2468             lea ecx, [esp + 0x68]
0x00778808  e8b39dcbff           call 0x4325c0
0x0077880d  b99035b700           mov ecx, 0xb73590
0x00778812  e829cc0300           call 0x7b5440
0x00778817  8d4c2428             lea ecx, [esp + 0x28]
0x0077881b  50                   push eax
0x0077881c  e8efdfdaff           call 0x526810
0x00778821  85c0                 test eax, eax
0x00778823  0f8455010000         je 0x77897e
0x00778829  68849f8400           push 0x849f84
0x0077882e  8d4c2414             lea ecx, [esp + 0x14]
0x00778832  e8f9bd0300           call 0x7b4630
0x00778837  8d542418             lea edx, [esp + 0x18]
0x0077883b  8d442418             lea eax, [esp + 0x18]
0x0077883f  52                   push edx
0x00778840  8d4c2414             lea ecx, [esp + 0x14]
0x00778844  50                   push eax
0x00778845  51                   push ecx
0x00778846  689035b700           push 0xb73590
0x0077884b  8d4c2438             lea ecx, [esp + 0x38]
0x0077884f  e8ac03dbff           call 0x528c00
0x00778854  8d4c2410             lea ecx, [esp + 0x10]

#### call 0x00778a3d -- before 0x0077883d..0x00778a3d
0x0077883d  2418                 and al, 0x18
0x0077883f  52                   push edx
0x00778840  8d4c2414             lea ecx, [esp + 0x14]
0x00778844  50                   push eax
0x00778845  51                   push ecx
0x00778846  689035b700           push 0xb73590
0x0077884b  8d4c2438             lea ecx, [esp + 0x38]
0x0077884f  e8ac03dbff           call 0x528c00
0x00778854  8d4c2410             lea ecx, [esp + 0x10]
0x00778858  e893be0300           call 0x7b46f0
0x0077885d  8d4c2410             lea ecx, [esp + 0x10]
0x00778861  687c9f8400           push 0x849f7c
0x00778866  e8c5bd0300           call 0x7b4630
0x0077886b  8d542410             lea edx, [esp + 0x10]
0x0077886f  8d4c2428             lea ecx, [esp + 0x28]
0x00778873  53                   push ebx
0x00778874  52                   push edx
0x00778875  689035b700           push 0xb73590
0x0077887a  e871f0daff           call 0x5278f0
0x0077887f  8d4c2410             lea ecx, [esp + 0x10]
0x00778883  8bf0                 mov esi, eax
0x00778885  e866be0300           call 0x7b46f0
0x0077888a  8d4c2410             lea ecx, [esp + 0x10]
0x0077888e  684c4d8200           push 0x824d4c
0x00778893  e898bd0300           call 0x7b4630
0x00778898  8d442410             lea eax, [esp + 0x10]
0x0077889c  8d4c2428             lea ecx, [esp + 0x28]
0x007788a0  6afe                 push -2
0x007788a2  50                   push eax
0x007788a3  689035b700           push 0xb73590
0x007788a8  e843f0daff           call 0x5278f0
0x007788ad  8d4c2410             lea ecx, [esp + 0x10]
0x007788b1  8bf8                 mov edi, eax
0x007788b3  e838be0300           call 0x7b46f0
0x007788b8  8d4c2410             lea ecx, [esp + 0x10]
0x007788bc  6838b18100           push 0x81b138
0x007788c1  e86abd0300           call 0x7b4630
0x007788c6  8d4c2410             lea ecx, [esp + 0x10]
0x007788ca  6afe                 push -2
0x007788cc  51                   push ecx
0x007788cd  689035b700           push 0xb73590
0x007788d2  8d4c2434             lea ecx, [esp + 0x34]
0x007788d6  e815f0daff           call 0x5278f0
0x007788db  8d4c2410             lea ecx, [esp + 0x10]
0x007788df  8be8                 mov ebp, eax
0x007788e1  e80abe0300           call 0x7b46f0
0x007788e6  8d4c2410             lea ecx, [esp + 0x10]
0x007788ea  68709f8400           push 0x849f70
0x007788ef  e83cbd0300           call 0x7b4630
0x007788f4  8d542414             lea edx, [esp + 0x14]
0x007788f8  8d442414             lea eax, [esp + 0x14]
0x007788fc  52                   push edx
0x007788fd  8d4c2414             lea ecx, [esp + 0x14]
0x00778901  50                   push eax
0x00778902  51                   push ecx
0x00778903  689035b700           push 0xb73590
0x00778908  8d4c2438             lea ecx, [esp + 0x38]
0x0077890c  e8ef02dbff           call 0x528c00
0x00778911  8d4c2410             lea ecx, [esp + 0x10]
0x00778915  e8d6bd0300           call 0x7b46f0
0x0077891a  8d54241c             lea edx, [esp + 0x1c]
0x0077891e  8d4c2414             lea ecx, [esp + 0x14]
0x00778922  e809060000           call 0x778f30
0x00778927  8d4c2414             lea ecx, [esp + 0x14]
0x0077892b  e810ca0300           call 0x7b5340
0x00778930  8d4c2410             lea ecx, [esp + 0x10]
0x00778934  68649f8400           push 0x849f64
0x00778939  e8f2bc0300           call 0x7b4630
0x0077893e  8d542414             lea edx, [esp + 0x14]
0x00778942  8d442414             lea eax, [esp + 0x14]
0x00778946  52                   push edx
0x00778947  8d4c2414             lea ecx, [esp + 0x14]
0x0077894b  50                   push eax
0x0077894c  51                   push ecx
0x0077894d  689035b700           push 0xb73590
0x00778952  8d4c2438             lea ecx, [esp + 0x38]
0x00778956  e8a502dbff           call 0x528c00
0x0077895b  8d4c2410             lea ecx, [esp + 0x10]
0x0077895f  e88cbd0300           call 0x7b46f0
0x00778964  8d4c2414             lea ecx, [esp + 0x14]
0x00778968  e8d3ca0300           call 0x7b5440
0x0077896d  8bc8                 mov ecx, eax
0x0077896f  e8acc7fbff           call 0x735120
0x00778974  8d4c2420             lea ecx, [esp + 0x20]
0x00778978  50                   push eax
0x00778979  e882ec0300           call 0x7b7600
0x0077897e  8d4c2428             lea ecx, [esp + 0x28]
0x00778982  e869cddaff           call 0x5256f0
0x00778987  6a44                 push 0x44
0x00778989  e889040500           call 0x7c8e17
0x0077898e  83c404               add esp, 4
0x00778991  3bc3                 cmp eax, ebx
0x00778993  742b                 je 0x7789c0
0x00778995  8d54241c             lea edx, [esp + 0x1c]
0x00778999  8d4c2420             lea ecx, [esp + 0x20]
0x0077899d  52                   push edx
0x0077899e  51                   push ecx
0x0077899f  6a01                 push 1
0x007789a1  6aff                 push -1
0x007789a3  6aff                 push -1
0x007789a5  6aff                 push -1
0x007789a7  6aff                 push -1
0x007789a9  6aff                 push -1
0x007789ab  55                   push ebp
0x007789ac  57                   push edi
0x007789ad  53                   push ebx
0x007789ae  53                   push ebx
0x007789af  8d542448             lea edx, [esp + 0x48]
0x007789b3  56                   push esi
0x007789b4  52                   push edx
0x007789b5  8bc8                 mov ecx, eax
0x007789b7  e8d40c0000           call 0x779690
0x007789bc  8bf0                 mov esi, eax
0x007789be  eb02                 jmp 0x7789c2
0x007789c0  33f6                 xor esi, esi
0x007789c2  8b7c2424             mov edi, dword ptr [esp + 0x24]
0x007789c6  8bcf                 mov ecx, edi
0x007789c8  e8634aeeff           call 0x65d430
0x007789cd  8bcf                 mov ecx, edi
0x007789cf  c707443f7f00         mov dword ptr [edi], 0x7f3f44
0x007789d5  56                   push esi
0x007789d6  e8a54aeeff           call 0x65d480
0x007789db  8d4c2468             lea ecx, [esp + 0x68]
0x007789df  c744246868167e00     mov dword ptr [esp + 0x68], 0x7e1668
0x007789e7  e89491cbff           call 0x431b80
0x007789ec  8d4c2420             lea ecx, [esp + 0x20]
0x007789f0  e86bdd0300           call 0x7b6760
0x007789f5  8d4c241c             lea ecx, [esp + 0x1c]
0x007789f9  e862dd0300           call 0x7b6760
0x007789fe  8d4c2414             lea ecx, [esp + 0x14]
0x00778a02  e8e9bc0300           call 0x7b46f0
0x00778a07  8d4c2418             lea ecx, [esp + 0x18]
0x00778a0b  e8e0bc0300           call 0x7b46f0
0x00778a10  8bc7                 mov eax, edi
0x00778a12  5f                   pop edi
0x00778a13  5e                   pop esi
0x00778a14  5d                   pop ebp
0x00778a15  5b                   pop ebx
0x00778a16  81c4b0000000         add esp, 0xb0
0x00778a1c  c3                   ret 
0x00778a1d  90                   nop 
0x00778a1e  90                   nop 
0x00778a1f  90                   nop 
0x00778a20  81ecd0000000         sub esp, 0xd0
0x00778a26  53                   push ebx
0x00778a27  56                   push esi
0x00778a28  8bf1                 mov esi, ecx
0x00778a2a  57                   push edi
0x00778a2b  8bda                 mov ebx, edx
0x00778a2d  688c9f8400           push 0x849f8c
0x00778a32  8d8c2488000000       lea ecx, [esp + 0x88]
0x00778a39  89742478             mov dword ptr [esp + 0x78], esi

#### call 0x00778a3d -- after 0x00778a3d..0x00778b3d
0x00778a3d  e88e1fd0ff           call 0x47a9d0
0x00778a42  33ff                 xor edi, edi
0x00778a44  8d8c2484000000       lea ecx, [esp + 0x84]
0x00778a4b  57                   push edi
0x00778a4c  e8bf94cbff           call 0x431f10
0x00778a51  84c0                 test al, al
0x00778a53  752b                 jne 0x778a80
0x00778a55  8d8c2484000000       lea ecx, [esp + 0x84]
0x00778a5c  e8ef46eeff           call 0x65d150
0x00778a61  8d8c2484000000       lea ecx, [esp + 0x84]
0x00778a68  e8539bcbff           call 0x4325c0
0x00778a6d  8d8c2484000000       lea ecx, [esp + 0x84]
0x00778a74  6a01                 push 1
0x00778a76  688c9f8400           push 0x849f8c
0x00778a7b  e89024d0ff           call 0x47af10
0x00778a80  57                   push edi
0x00778a81  8d8c2488000000       lea ecx, [esp + 0x88]
0x00778a88  e88394cbff           call 0x431f10
0x00778a8d  84c0                 test al, al
0x00778a8f  752a                 jne 0x778abb
0x00778a91  8bce                 mov ecx, esi
0x00778a93  e878fcffff           call 0x778710
0x00778a98  8d8c2484000000       lea ecx, [esp + 0x84]
0x00778a9f  c784248400000068167e00 mov dword ptr [esp + 0x84], 0x7e1668
0x00778aaa  e8d190cbff           call 0x431b80
0x00778aaf  8bc6                 mov eax, esi
0x00778ab1  5f                   pop edi
0x00778ab2  5e                   pop esi
0x00778ab3  5b                   pop ebx
0x00778ab4  81c4d0000000         add esp, 0xd0
0x00778aba  c3                   ret 
0x00778abb  8d4c2440             lea ecx, [esp + 0x40]
0x00778abf  897c2428             mov dword ptr [esp + 0x28], edi
0x00778ac3  897c242c             mov dword ptr [esp + 0x2c], edi
0x00778ac7  897c2438             mov dword ptr [esp + 0x38], edi
0x00778acb  897c243c             mov dword ptr [esp + 0x3c], edi
0x00778acf  c74424340c1b7e00     mov dword ptr [esp + 0x34], 0x7e1b0c
0x00778ad7  e84458c9ff           call 0x40e320
0x00778adc  8d442440             lea eax, [esp + 0x40]
0x00778ae0  8d4c2434             lea ecx, [esp + 0x34]
0x00778ae4  50                   push eax
0x00778ae5  c7442434041b7e00     mov dword ptr [esp + 0x34], 0x7e1b04
0x00778aed  e84e58c9ff           call 0x40e340
0x00778af2  8d8c2484000000       lea ecx, [esp + 0x84]
0x00778af9  c7442430fc1a7e00     mov dword ptr [esp + 0x30], 0x7e1afc
0x00778b01  57                   push edi
0x00778b02  51                   push ecx
0x00778b03  8d4c242c             lea ecx, [esp + 0x2c]
0x00778b07  897c2454             mov dword ptr [esp + 0x54], edi
0x00778b0b  897c2458             mov dword ptr [esp + 0x58], edi
0x00778b0f  897c245c             mov dword ptr [esp + 0x5c], edi
0x00778b13  c644246000           mov byte ptr [esp + 0x60], 0
0x00778b18  897c2464             mov dword ptr [esp + 0x64], edi
0x00778b1c  897c2468             mov dword ptr [esp + 0x68], edi
0x00778b20  c744242cf4a57e00     mov dword ptr [esp + 0x2c], 0x7ea5f4
0x00778b28  e8e3cedaff           call 0x525a10
0x00778b2d  8d8c2484000000       lea ecx, [esp + 0x84]
0x00778b34  e8879acbff           call 0x4325c0
0x00778b39  8d4c2410             lea ecx, [esp + 0x10]

#### call 0x00779740 -- before 0x00779540..0x00779740
0x00779540  0ca0                 or al, 0xa0
0x00779542  8400                 test byte ptr [eax], al
0x00779544  e817b9fbff           call 0x734e60
0x00779549  8d4c2408             lea ecx, [esp + 8]
0x0077954d  50                   push eax
0x0077954e  e8addb0300           call 0x7b7100
0x00779553  50                   push eax
0x00779554  e829310500           call 0x7cc682
0x00779559  83c408               add esp, 8
0x0077955c  85c0                 test eax, eax
0x0077955e  7425                 je 0x779585
0x00779560  6818a08400           push 0x84a018
0x00779565  68db000000           push 0xdb
0x0077956a  68d0a08400           push 0x84a0d0
0x0077956f  33d2                 xor edx, edx
0x00779571  b90ca08400           mov ecx, 0x84a00c
0x00779576  e8e5b8fbff           call 0x734e60
0x0077957b  8d4c240c             lea ecx, [esp + 0xc]
0x0077957f  50                   push eax
0x00779580  e86bde0300           call 0x7b73f0
0x00779585  68dd000000           push 0xdd
0x0077958a  68d0a08400           push 0x84a0d0
0x0077958f  33d2                 xor edx, edx
0x00779591  b9f49f8400           mov ecx, 0x849ff4
0x00779596  e8c5b8fbff           call 0x734e60
0x0077959b  8d4c2408             lea ecx, [esp + 8]
0x0077959f  50                   push eax
0x007795a0  e85bdb0300           call 0x7b7100
0x007795a5  50                   push eax
0x007795a6  e8d7300500           call 0x7cc682
0x007795ab  83c408               add esp, 8
0x007795ae  85c0                 test eax, eax
0x007795b0  7425                 je 0x7795d7
0x007795b2  6804a08400           push 0x84a004
0x007795b7  68de000000           push 0xde
0x007795bc  68d0a08400           push 0x84a0d0
0x007795c1  33d2                 xor edx, edx
0x007795c3  b9f49f8400           mov ecx, 0x849ff4
0x007795c8  e893b8fbff           call 0x734e60
0x007795cd  8d4c240c             lea ecx, [esp + 0xc]
0x007795d1  50                   push eax
0x007795d2  e819de0300           call 0x7b73f0
0x007795d7  68e0000000           push 0xe0
0x007795dc  68d0a08400           push 0x84a0d0
0x007795e1  33d2                 xor edx, edx
0x007795e3  b9dc9f8400           mov ecx, 0x849fdc
0x007795e8  e873b8fbff           call 0x734e60
0x007795ed  8d4c2408             lea ecx, [esp + 8]
0x007795f1  50                   push eax
0x007795f2  e809db0300           call 0x7b7100
0x007795f7  50                   push eax
0x007795f8  e885300500           call 0x7cc682
0x007795fd  83c408               add esp, 8
0x00779600  85c0                 test eax, eax
0x00779602  7425                 je 0x779629
0x00779604  68ec9f8400           push 0x849fec
0x00779609  68e1000000           push 0xe1
0x0077960e  68d0a08400           push 0x84a0d0
0x00779613  33d2                 xor edx, edx
0x00779615  b9dc9f8400           mov ecx, 0x849fdc
0x0077961a  e841b8fbff           call 0x734e60
0x0077961f  8d4c240c             lea ecx, [esp + 0xc]
0x00779623  50                   push eax
0x00779624  e8c7dd0300           call 0x7b73f0
0x00779629  8d4c2408             lea ecx, [esp + 8]
0x0077962d  e8ceda0300           call 0x7b7100
0x00779632  8bc8                 mov ecx, eax
0x00779634  e887bafbff           call 0x7350c0
0x00779639  8bcf                 mov ecx, edi
0x0077963b  50                   push eax
0x0077963c  e8ffc30300           call 0x7b5a40
0x00779641  8d4c2408             lea ecx, [esp + 8]
0x00779645  e816d10300           call 0x7b6760
0x0077964a  5f                   pop edi
0x0077964b  5e                   pop esi
0x0077964c  59                   pop ecx
0x0077964d  c3                   ret 
0x0077964e  90                   nop 
0x0077964f  90                   nop 
0x00779650  56                   push esi
0x00779651  8bf2                 mov esi, edx
0x00779653  e8e8bd0300           call 0x7b5440
0x00779658  8bc8                 mov ecx, eax
0x0077965a  e8c1bafbff           call 0x735120
0x0077965f  8bce                 mov ecx, esi
0x00779661  50                   push eax
0x00779662  e899df0300           call 0x7b7600
0x00779667  5e                   pop esi
0x00779668  c3                   ret 
0x00779669  90                   nop 
0x0077966a  90                   nop 
0x0077966b  90                   nop 
0x0077966c  90                   nop 
0x0077966d  90                   nop 
0x0077966e  90                   nop 
0x0077966f  90                   nop 
0x00779670  56                   push esi
0x00779671  8bf2                 mov esi, edx
0x00779673  e8c8da0300           call 0x7b7140
0x00779678  8bc8                 mov ecx, eax
0x0077967a  e841bafbff           call 0x7350c0
0x0077967f  8bce                 mov ecx, esi
0x00779681  50                   push eax
0x00779682  e8b9c30300           call 0x7b5a40
0x00779687  5e                   pop esi
0x00779688  c3                   ret 
0x00779689  90                   nop 
0x0077968a  90                   nop 
0x0077968b  90                   nop 
0x0077968c  90                   nop 
0x0077968d  90                   nop 
0x0077968e  90                   nop 
0x0077968f  90                   nop 
0x00779690  56                   push esi
0x00779691  8bf1                 mov esi, ecx
0x00779693  33c0                 xor eax, eax
0x00779695  894604               mov dword ptr [esi + 4], eax
0x00779698  884608               mov byte ptr [esi + 8], al
0x0077969b  8b442408             mov eax, dword ptr [esp + 8]
0x0077969f  8d4e0c               lea ecx, [esi + 0xc]
0x007796a2  50                   push eax
0x007796a3  c70654097f00         mov dword ptr [esi], 0x7f0954
0x007796a9  e8e2af0300           call 0x7b4690
0x007796ae  8b4c240c             mov ecx, dword ptr [esp + 0xc]
0x007796b2  8b442414             mov eax, dword ptr [esp + 0x14]
0x007796b6  8a542410             mov dl, byte ptr [esp + 0x10]
0x007796ba  894e10               mov dword ptr [esi + 0x10], ecx
0x007796bd  8b4c2418             mov ecx, dword ptr [esp + 0x18]
0x007796c1  894618               mov dword ptr [esi + 0x18], eax
0x007796c4  8b442420             mov eax, dword ptr [esp + 0x20]
0x007796c8  885614               mov byte ptr [esi + 0x14], dl
0x007796cb  8b54241c             mov edx, dword ptr [esp + 0x1c]
0x007796cf  894e1c               mov dword ptr [esi + 0x1c], ecx
0x007796d2  8b4c2424             mov ecx, dword ptr [esp + 0x24]
0x007796d6  894624               mov dword ptr [esi + 0x24], eax
0x007796d9  8b44242c             mov eax, dword ptr [esp + 0x2c]
0x007796dd  895620               mov dword ptr [esi + 0x20], edx
0x007796e0  8b542428             mov edx, dword ptr [esp + 0x28]
0x007796e4  894e28               mov dword ptr [esi + 0x28], ecx
0x007796e7  8b4c2430             mov ecx, dword ptr [esp + 0x30]
0x007796eb  894630               mov dword ptr [esi + 0x30], eax
0x007796ee  8b44243c             mov eax, dword ptr [esp + 0x3c]
0x007796f2  89562c               mov dword ptr [esi + 0x2c], edx
0x007796f5  8a542434             mov dl, byte ptr [esp + 0x34]
0x007796f9  894e34               mov dword ptr [esi + 0x34], ecx
0x007796fc  50                   push eax
0x007796fd  8d4e3c               lea ecx, [esi + 0x3c]
0x00779700  885638               mov byte ptr [esi + 0x38], dl
0x00779703  e818d00300           call 0x7b6720
0x00779708  8b4c2438             mov ecx, dword ptr [esp + 0x38]
0x0077970c  51                   push ecx
0x0077970d  8d4e40               lea ecx, [esi + 0x40]
0x00779710  e80bd00300           call 0x7b6720
0x00779715  c706f4747f00         mov dword ptr [esi], 0x7f74f4
0x0077971b  8bc6                 mov eax, esi
0x0077971d  5e                   pop esi
0x0077971e  c23800               ret 0x38
0x00779721  90                   nop 
0x00779722  90                   nop 
0x00779723  90                   nop 
0x00779724  90                   nop 
0x00779725  90                   nop 
0x00779726  90                   nop 
0x00779727  90                   nop 
0x00779728  90                   nop 
0x00779729  90                   nop 
0x0077972a  90                   nop 
0x0077972b  90                   nop 
0x0077972c  90                   nop 
0x0077972d  90                   nop 
0x0077972e  90                   nop 
0x0077972f  90                   nop 
0x00779730  81ec98000000         sub esp, 0x98
0x00779736  8d4c2440             lea ecx, [esp + 0x40]
0x0077973a  53                   push ebx
0x0077973b  688c9f8400           push 0x849f8c

#### call 0x00779740 -- after 0x00779740..0x00779840
0x00779740  e88b12d0ff           call 0x47a9d0
0x00779745  33db                 xor ebx, ebx
0x00779747  8d4c2444             lea ecx, [esp + 0x44]
0x0077974b  53                   push ebx
0x0077974c  e8bf87cbff           call 0x431f10
0x00779751  84c0                 test al, al
0x00779753  751b                 jne 0x779770
0x00779755  8d4c2444             lea ecx, [esp + 0x44]
0x00779759  c744244468167e00     mov dword ptr [esp + 0x44], 0x7e1668
0x00779761  e81a84cbff           call 0x431b80
0x00779766  32c0                 xor al, al
0x00779768  5b                   pop ebx
0x00779769  81c498000000         add esp, 0x98
0x0077976f  c3                   ret 
0x00779770  b80c1b7e00           mov eax, 0x7e1b0c
0x00779775  8d4c2414             lea ecx, [esp + 0x14]
0x00779779  89442414             mov dword ptr [esp + 0x14], eax
0x0077977d  89442420             mov dword ptr [esp + 0x20], eax
0x00779781  8d442420             lea eax, [esp + 0x20]
0x00779785  895c2408             mov dword ptr [esp + 8], ebx
0x00779789  50                   push eax
0x0077978a  895c2410             mov dword ptr [esp + 0x10], ebx
0x0077978e  895c241c             mov dword ptr [esp + 0x1c], ebx
0x00779792  895c2420             mov dword ptr [esp + 0x20], ebx
0x00779796  895c2428             mov dword ptr [esp + 0x28], ebx
0x0077979a  895c242c             mov dword ptr [esp + 0x2c], ebx
0x0077979e  c7442414041b7e00     mov dword ptr [esp + 0x14], 0x7e1b04
0x007797a6  e8954bc9ff           call 0x40e340
0x007797ab  8d4c2444             lea ecx, [esp + 0x44]
0x007797af  c7442410fc1a7e00     mov dword ptr [esp + 0x10], 0x7e1afc
0x007797b7  53                   push ebx
0x007797b8  51                   push ecx
0x007797b9  8d4c240c             lea ecx, [esp + 0xc]
0x007797bd  895c2434             mov dword ptr [esp + 0x34], ebx
0x007797c1  895c2438             mov dword ptr [esp + 0x38], ebx
0x007797c5  895c243c             mov dword ptr [esp + 0x3c], ebx
0x007797c9  885c2440             mov byte ptr [esp + 0x40], bl
0x007797cd  895c2444             mov dword ptr [esp + 0x44], ebx
0x007797d1  895c2448             mov dword ptr [esp + 0x48], ebx
0x007797d5  c744240cf4a57e00     mov dword ptr [esp + 0xc], 0x7ea5f4
0x007797dd  e82ec2daff           call 0x525a10
0x007797e2  8d4c2444             lea ecx, [esp + 0x44]
0x007797e6  e8d58dcbff           call 0x4325c0
0x007797eb  8d4c2404             lea ecx, [esp + 4]
0x007797ef  6a01                 push 1
0x007797f1  6820a18400           push 0x84a120
0x007797f6  681ca18400           push 0x84a11c
0x007797fb  e8f0fddaff           call 0x5295f0
0x00779800  8d4c2404             lea ecx, [esp + 4]
0x00779804  8ad8                 mov bl, al
0x00779806  e8e5bedaff           call 0x5256f0
0x0077980b  8d4c2444             lea ecx, [esp + 0x44]
0x0077980f  c744244468167e00     mov dword ptr [esp + 0x44], 0x7e1668
0x00779817  e86483cbff           call 0x431b80
0x0077981c  8ac3                 mov al, bl
0x0077981e  5b                   pop ebx
0x0077981f  81c498000000         add esp, 0x98
0x00779825  c3                   ret 
0x00779826  90                   nop 
0x00779827  90                   nop 
0x00779828  90                   nop 
0x00779829  90                   nop 
0x0077982a  90                   nop 
0x0077982b  90                   nop 
0x0077982c  90                   nop 
0x0077982d  90                   nop 
0x0077982e  90                   nop 
0x0077982f  90                   nop 
0x00779830  81ec98000000         sub esp, 0x98
0x00779836  53                   push ebx
0x00779837  56                   push esi
0x00779838  8bf1                 mov esi, ecx
0x0077983a  688c9f8400           push 0x849f8c
0x0077983f  8d4c244c             lea ecx, [esp + 0x4c]

#### call 0x00779843 -- before 0x00779643..0x00779843
0x00779643  2408                 and al, 8
0x00779645  e816d10300           call 0x7b6760
0x0077964a  5f                   pop edi
0x0077964b  5e                   pop esi
0x0077964c  59                   pop ecx
0x0077964d  c3                   ret 
0x0077964e  90                   nop 
0x0077964f  90                   nop 
0x00779650  56                   push esi
0x00779651  8bf2                 mov esi, edx
0x00779653  e8e8bd0300           call 0x7b5440
0x00779658  8bc8                 mov ecx, eax
0x0077965a  e8c1bafbff           call 0x735120
0x0077965f  8bce                 mov ecx, esi
0x00779661  50                   push eax
0x00779662  e899df0300           call 0x7b7600
0x00779667  5e                   pop esi
0x00779668  c3                   ret 
0x00779669  90                   nop 
0x0077966a  90                   nop 
0x0077966b  90                   nop 
0x0077966c  90                   nop 
0x0077966d  90                   nop 
0x0077966e  90                   nop 
0x0077966f  90                   nop 
0x00779670  56                   push esi
0x00779671  8bf2                 mov esi, edx
0x00779673  e8c8da0300           call 0x7b7140
0x00779678  8bc8                 mov ecx, eax
0x0077967a  e841bafbff           call 0x7350c0
0x0077967f  8bce                 mov ecx, esi
0x00779681  50                   push eax
0x00779682  e8b9c30300           call 0x7b5a40
0x00779687  5e                   pop esi
0x00779688  c3                   ret 
0x00779689  90                   nop 
0x0077968a  90                   nop 
0x0077968b  90                   nop 
0x0077968c  90                   nop 
0x0077968d  90                   nop 
0x0077968e  90                   nop 
0x0077968f  90                   nop 
0x00779690  56                   push esi
0x00779691  8bf1                 mov esi, ecx
0x00779693  33c0                 xor eax, eax
0x00779695  894604               mov dword ptr [esi + 4], eax
0x00779698  884608               mov byte ptr [esi + 8], al
0x0077969b  8b442408             mov eax, dword ptr [esp + 8]
0x0077969f  8d4e0c               lea ecx, [esi + 0xc]
0x007796a2  50                   push eax
0x007796a3  c70654097f00         mov dword ptr [esi], 0x7f0954
0x007796a9  e8e2af0300           call 0x7b4690
0x007796ae  8b4c240c             mov ecx, dword ptr [esp + 0xc]
0x007796b2  8b442414             mov eax, dword ptr [esp + 0x14]
0x007796b6  8a542410             mov dl, byte ptr [esp + 0x10]
0x007796ba  894e10               mov dword ptr [esi + 0x10], ecx
0x007796bd  8b4c2418             mov ecx, dword ptr [esp + 0x18]
0x007796c1  894618               mov dword ptr [esi + 0x18], eax
0x007796c4  8b442420             mov eax, dword ptr [esp + 0x20]
0x007796c8  885614               mov byte ptr [esi + 0x14], dl
0x007796cb  8b54241c             mov edx, dword ptr [esp + 0x1c]
0x007796cf  894e1c               mov dword ptr [esi + 0x1c], ecx
0x007796d2  8b4c2424             mov ecx, dword ptr [esp + 0x24]
0x007796d6  894624               mov dword ptr [esi + 0x24], eax
0x007796d9  8b44242c             mov eax, dword ptr [esp + 0x2c]
0x007796dd  895620               mov dword ptr [esi + 0x20], edx
0x007796e0  8b542428             mov edx, dword ptr [esp + 0x28]
0x007796e4  894e28               mov dword ptr [esi + 0x28], ecx
0x007796e7  8b4c2430             mov ecx, dword ptr [esp + 0x30]
0x007796eb  894630               mov dword ptr [esi + 0x30], eax
0x007796ee  8b44243c             mov eax, dword ptr [esp + 0x3c]
0x007796f2  89562c               mov dword ptr [esi + 0x2c], edx
0x007796f5  8a542434             mov dl, byte ptr [esp + 0x34]
0x007796f9  894e34               mov dword ptr [esi + 0x34], ecx
0x007796fc  50                   push eax
0x007796fd  8d4e3c               lea ecx, [esi + 0x3c]
0x00779700  885638               mov byte ptr [esi + 0x38], dl
0x00779703  e818d00300           call 0x7b6720
0x00779708  8b4c2438             mov ecx, dword ptr [esp + 0x38]
0x0077970c  51                   push ecx
0x0077970d  8d4e40               lea ecx, [esi + 0x40]
0x00779710  e80bd00300           call 0x7b6720
0x00779715  c706f4747f00         mov dword ptr [esi], 0x7f74f4
0x0077971b  8bc6                 mov eax, esi
0x0077971d  5e                   pop esi
0x0077971e  c23800               ret 0x38
0x00779721  90                   nop 
0x00779722  90                   nop 
0x00779723  90                   nop 
0x00779724  90                   nop 
0x00779725  90                   nop 
0x00779726  90                   nop 
0x00779727  90                   nop 
0x00779728  90                   nop 
0x00779729  90                   nop 
0x0077972a  90                   nop 
0x0077972b  90                   nop 
0x0077972c  90                   nop 
0x0077972d  90                   nop 
0x0077972e  90                   nop 
0x0077972f  90                   nop 
0x00779730  81ec98000000         sub esp, 0x98
0x00779736  8d4c2440             lea ecx, [esp + 0x40]
0x0077973a  53                   push ebx
0x0077973b  688c9f8400           push 0x849f8c
0x00779740  e88b12d0ff           call 0x47a9d0
0x00779745  33db                 xor ebx, ebx
0x00779747  8d4c2444             lea ecx, [esp + 0x44]
0x0077974b  53                   push ebx
0x0077974c  e8bf87cbff           call 0x431f10
0x00779751  84c0                 test al, al
0x00779753  751b                 jne 0x779770
0x00779755  8d4c2444             lea ecx, [esp + 0x44]
0x00779759  c744244468167e00     mov dword ptr [esp + 0x44], 0x7e1668
0x00779761  e81a84cbff           call 0x431b80
0x00779766  32c0                 xor al, al
0x00779768  5b                   pop ebx
0x00779769  81c498000000         add esp, 0x98
0x0077976f  c3                   ret 
0x00779770  b80c1b7e00           mov eax, 0x7e1b0c
0x00779775  8d4c2414             lea ecx, [esp + 0x14]
0x00779779  89442414             mov dword ptr [esp + 0x14], eax
0x0077977d  89442420             mov dword ptr [esp + 0x20], eax
0x00779781  8d442420             lea eax, [esp + 0x20]
0x00779785  895c2408             mov dword ptr [esp + 8], ebx
0x00779789  50                   push eax
0x0077978a  895c2410             mov dword ptr [esp + 0x10], ebx
0x0077978e  895c241c             mov dword ptr [esp + 0x1c], ebx
0x00779792  895c2420             mov dword ptr [esp + 0x20], ebx
0x00779796  895c2428             mov dword ptr [esp + 0x28], ebx
0x0077979a  895c242c             mov dword ptr [esp + 0x2c], ebx
0x0077979e  c7442414041b7e00     mov dword ptr [esp + 0x14], 0x7e1b04
0x007797a6  e8954bc9ff           call 0x40e340
0x007797ab  8d4c2444             lea ecx, [esp + 0x44]
0x007797af  c7442410fc1a7e00     mov dword ptr [esp + 0x10], 0x7e1afc
0x007797b7  53                   push ebx
0x007797b8  51                   push ecx
0x007797b9  8d4c240c             lea ecx, [esp + 0xc]
0x007797bd  895c2434             mov dword ptr [esp + 0x34], ebx
0x007797c1  895c2438             mov dword ptr [esp + 0x38], ebx
0x007797c5  895c243c             mov dword ptr [esp + 0x3c], ebx
0x007797c9  885c2440             mov byte ptr [esp + 0x40], bl
0x007797cd  895c2444             mov dword ptr [esp + 0x44], ebx
0x007797d1  895c2448             mov dword ptr [esp + 0x48], ebx
0x007797d5  c744240cf4a57e00     mov dword ptr [esp + 0xc], 0x7ea5f4
0x007797dd  e82ec2daff           call 0x525a10
0x007797e2  8d4c2444             lea ecx, [esp + 0x44]
0x007797e6  e8d58dcbff           call 0x4325c0
0x007797eb  8d4c2404             lea ecx, [esp + 4]
0x007797ef  6a01                 push 1
0x007797f1  6820a18400           push 0x84a120
0x007797f6  681ca18400           push 0x84a11c
0x007797fb  e8f0fddaff           call 0x5295f0
0x00779800  8d4c2404             lea ecx, [esp + 4]
0x00779804  8ad8                 mov bl, al
0x00779806  e8e5bedaff           call 0x5256f0
0x0077980b  8d4c2444             lea ecx, [esp + 0x44]
0x0077980f  c744244468167e00     mov dword ptr [esp + 0x44], 0x7e1668
0x00779817  e86483cbff           call 0x431b80
0x0077981c  8ac3                 mov al, bl
0x0077981e  5b                   pop ebx
0x0077981f  81c498000000         add esp, 0x98
0x00779825  c3                   ret 
0x00779826  90                   nop 
0x00779827  90                   nop 
0x00779828  90                   nop 
0x00779829  90                   nop 
0x0077982a  90                   nop 
0x0077982b  90                   nop 
0x0077982c  90                   nop 
0x0077982d  90                   nop 
0x0077982e  90                   nop 
0x0077982f  90                   nop 
0x00779830  81ec98000000         sub esp, 0x98
0x00779836  53                   push ebx
0x00779837  56                   push esi
0x00779838  8bf1                 mov esi, ecx
0x0077983a  688c9f8400           push 0x849f8c
0x0077983f  8d4c244c             lea ecx, [esp + 0x4c]

#### call 0x00779843 -- after 0x00779843..0x00779943
0x00779843  e88811d0ff           call 0x47a9d0
0x00779848  33db                 xor ebx, ebx
0x0077984a  8d4c2448             lea ecx, [esp + 0x48]
0x0077984e  53                   push ebx
0x0077984f  e8bc86cbff           call 0x431f10
0x00779854  84c0                 test al, al
0x00779856  7522                 jne 0x77987a
0x00779858  8d4c2448             lea ecx, [esp + 0x48]
0x0077985c  e8ef38eeff           call 0x65d150
0x00779861  8d4c2448             lea ecx, [esp + 0x48]
0x00779865  e8568dcbff           call 0x4325c0
0x0077986a  8d4c2448             lea ecx, [esp + 0x48]
0x0077986e  6a01                 push 1
0x00779870  688c9f8400           push 0x849f8c
0x00779875  e89616d0ff           call 0x47af10
0x0077987a  b80c1b7e00           mov eax, 0x7e1b0c
0x0077987f  8d4c2418             lea ecx, [esp + 0x18]
0x00779883  89442418             mov dword ptr [esp + 0x18], eax
0x00779887  89442424             mov dword ptr [esp + 0x24], eax
0x0077988b  8d442424             lea eax, [esp + 0x24]
0x0077988f  895c240c             mov dword ptr [esp + 0xc], ebx
0x00779893  50                   push eax
0x00779894  895c2414             mov dword ptr [esp + 0x14], ebx
0x00779898  895c2420             mov dword ptr [esp + 0x20], ebx
0x0077989c  895c2424             mov dword ptr [esp + 0x24], ebx
0x007798a0  895c242c             mov dword ptr [esp + 0x2c], ebx
0x007798a4  895c2430             mov dword ptr [esp + 0x30], ebx
0x007798a8  c7442418041b7e00     mov dword ptr [esp + 0x18], 0x7e1b04
0x007798b0  e88b4ac9ff           call 0x40e340
0x007798b5  8d4c2448             lea ecx, [esp + 0x48]
0x007798b9  c7442414fc1a7e00     mov dword ptr [esp + 0x14], 0x7e1afc
0x007798c1  53                   push ebx
0x007798c2  895c2434             mov dword ptr [esp + 0x34], ebx
0x007798c6  895c2438             mov dword ptr [esp + 0x38], ebx
0x007798ca  895c243c             mov dword ptr [esp + 0x3c], ebx
0x007798ce  885c2440             mov byte ptr [esp + 0x40], bl
0x007798d2  895c2444             mov dword ptr [esp + 0x44], ebx
0x007798d6  895c2448             mov dword ptr [esp + 0x48], ebx
0x007798da  c744240cf4a57e00     mov dword ptr [esp + 0xc], 0x7ea5f4
0x007798e2  e82986cbff           call 0x431f10
0x007798e7  84c0                 test al, al
0x007798e9  7431                 je 0x77991c
0x007798eb  8d4c2448             lea ecx, [esp + 0x48]
0x007798ef  53                   push ebx
0x007798f0  51                   push ecx
0x007798f1  8d4c2410             lea ecx, [esp + 0x10]
0x007798f5  e816c1daff           call 0x525a10
0x007798fa  8d4c2408             lea ecx, [esp + 8]
0x007798fe  56                   push esi
0x007798ff  6820a18400           push 0x84a120
0x00779904  681ca18400           push 0x84a11c
0x00779909  e852fcdaff           call 0x529560
0x0077990e  8d542448             lea edx, [esp + 0x48]
0x00779912  8d4c2408             lea ecx, [esp + 8]
0x00779916  52                   push edx
0x00779917  e804cbdaff           call 0x526420
0x0077991c  8d4c2408             lea ecx, [esp + 8]
0x00779920  e8cbbddaff           call 0x5256f0
0x00779925  8d4c2448             lea ecx, [esp + 0x48]
0x00779929  c744244868167e00     mov dword ptr [esp + 0x48], 0x7e1668
0x00779931  e84a82cbff           call 0x431b80
0x00779936  5e                   pop esi
0x00779937  5b                   pop ebx
0x00779938  81c498000000         add esp, 0x98
0x0077993e  c3                   ret 
0x0077993f  90                   nop 
0x00779940  81ec98000000         sub esp, 0x98

#### call 0x00779950 -- before 0x00779750..0x00779950
0x00779750  ff84c0751b8d4c       inc dword ptr [eax + eax*8 + 0x4c8d1b75]
0x00779757  2444                 and al, 0x44
0x00779759  c744244468167e00     mov dword ptr [esp + 0x44], 0x7e1668
0x00779761  e81a84cbff           call 0x431b80
0x00779766  32c0                 xor al, al
0x00779768  5b                   pop ebx
0x00779769  81c498000000         add esp, 0x98
0x0077976f  c3                   ret 
0x00779770  b80c1b7e00           mov eax, 0x7e1b0c
0x00779775  8d4c2414             lea ecx, [esp + 0x14]
0x00779779  89442414             mov dword ptr [esp + 0x14], eax
0x0077977d  89442420             mov dword ptr [esp + 0x20], eax
0x00779781  8d442420             lea eax, [esp + 0x20]
0x00779785  895c2408             mov dword ptr [esp + 8], ebx
0x00779789  50                   push eax
0x0077978a  895c2410             mov dword ptr [esp + 0x10], ebx
0x0077978e  895c241c             mov dword ptr [esp + 0x1c], ebx
0x00779792  895c2420             mov dword ptr [esp + 0x20], ebx
0x00779796  895c2428             mov dword ptr [esp + 0x28], ebx
0x0077979a  895c242c             mov dword ptr [esp + 0x2c], ebx
0x0077979e  c7442414041b7e00     mov dword ptr [esp + 0x14], 0x7e1b04
0x007797a6  e8954bc9ff           call 0x40e340
0x007797ab  8d4c2444             lea ecx, [esp + 0x44]
0x007797af  c7442410fc1a7e00     mov dword ptr [esp + 0x10], 0x7e1afc
0x007797b7  53                   push ebx
0x007797b8  51                   push ecx
0x007797b9  8d4c240c             lea ecx, [esp + 0xc]
0x007797bd  895c2434             mov dword ptr [esp + 0x34], ebx
0x007797c1  895c2438             mov dword ptr [esp + 0x38], ebx
0x007797c5  895c243c             mov dword ptr [esp + 0x3c], ebx
0x007797c9  885c2440             mov byte ptr [esp + 0x40], bl
0x007797cd  895c2444             mov dword ptr [esp + 0x44], ebx
0x007797d1  895c2448             mov dword ptr [esp + 0x48], ebx
0x007797d5  c744240cf4a57e00     mov dword ptr [esp + 0xc], 0x7ea5f4
0x007797dd  e82ec2daff           call 0x525a10
0x007797e2  8d4c2444             lea ecx, [esp + 0x44]
0x007797e6  e8d58dcbff           call 0x4325c0
0x007797eb  8d4c2404             lea ecx, [esp + 4]
0x007797ef  6a01                 push 1
0x007797f1  6820a18400           push 0x84a120
0x007797f6  681ca18400           push 0x84a11c
0x007797fb  e8f0fddaff           call 0x5295f0
0x00779800  8d4c2404             lea ecx, [esp + 4]
0x00779804  8ad8                 mov bl, al
0x00779806  e8e5bedaff           call 0x5256f0
0x0077980b  8d4c2444             lea ecx, [esp + 0x44]
0x0077980f  c744244468167e00     mov dword ptr [esp + 0x44], 0x7e1668
0x00779817  e86483cbff           call 0x431b80
0x0077981c  8ac3                 mov al, bl
0x0077981e  5b                   pop ebx
0x0077981f  81c498000000         add esp, 0x98
0x00779825  c3                   ret 
0x00779826  90                   nop 
0x00779827  90                   nop 
0x00779828  90                   nop 
0x00779829  90                   nop 
0x0077982a  90                   nop 
0x0077982b  90                   nop 
0x0077982c  90                   nop 
0x0077982d  90                   nop 
0x0077982e  90                   nop 
0x0077982f  90                   nop 
0x00779830  81ec98000000         sub esp, 0x98
0x00779836  53                   push ebx
0x00779837  56                   push esi
0x00779838  8bf1                 mov esi, ecx
0x0077983a  688c9f8400           push 0x849f8c
0x0077983f  8d4c244c             lea ecx, [esp + 0x4c]
0x00779843  e88811d0ff           call 0x47a9d0
0x00779848  33db                 xor ebx, ebx
0x0077984a  8d4c2448             lea ecx, [esp + 0x48]
0x0077984e  53                   push ebx
0x0077984f  e8bc86cbff           call 0x431f10
0x00779854  84c0                 test al, al
0x00779856  7522                 jne 0x77987a
0x00779858  8d4c2448             lea ecx, [esp + 0x48]
0x0077985c  e8ef38eeff           call 0x65d150
0x00779861  8d4c2448             lea ecx, [esp + 0x48]
0x00779865  e8568dcbff           call 0x4325c0
0x0077986a  8d4c2448             lea ecx, [esp + 0x48]
0x0077986e  6a01                 push 1
0x00779870  688c9f8400           push 0x849f8c
0x00779875  e89616d0ff           call 0x47af10
0x0077987a  b80c1b7e00           mov eax, 0x7e1b0c
0x0077987f  8d4c2418             lea ecx, [esp + 0x18]
0x00779883  89442418             mov dword ptr [esp + 0x18], eax
0x00779887  89442424             mov dword ptr [esp + 0x24], eax
0x0077988b  8d442424             lea eax, [esp + 0x24]
0x0077988f  895c240c             mov dword ptr [esp + 0xc], ebx
0x00779893  50                   push eax
0x00779894  895c2414             mov dword ptr [esp + 0x14], ebx
0x00779898  895c2420             mov dword ptr [esp + 0x20], ebx
0x0077989c  895c2424             mov dword ptr [esp + 0x24], ebx
0x007798a0  895c242c             mov dword ptr [esp + 0x2c], ebx
0x007798a4  895c2430             mov dword ptr [esp + 0x30], ebx
0x007798a8  c7442418041b7e00     mov dword ptr [esp + 0x18], 0x7e1b04
0x007798b0  e88b4ac9ff           call 0x40e340
0x007798b5  8d4c2448             lea ecx, [esp + 0x48]
0x007798b9  c7442414fc1a7e00     mov dword ptr [esp + 0x14], 0x7e1afc
0x007798c1  53                   push ebx
0x007798c2  895c2434             mov dword ptr [esp + 0x34], ebx
0x007798c6  895c2438             mov dword ptr [esp + 0x38], ebx
0x007798ca  895c243c             mov dword ptr [esp + 0x3c], ebx
0x007798ce  885c2440             mov byte ptr [esp + 0x40], bl
0x007798d2  895c2444             mov dword ptr [esp + 0x44], ebx
0x007798d6  895c2448             mov dword ptr [esp + 0x48], ebx
0x007798da  c744240cf4a57e00     mov dword ptr [esp + 0xc], 0x7ea5f4
0x007798e2  e82986cbff           call 0x431f10
0x007798e7  84c0                 test al, al
0x007798e9  7431                 je 0x77991c
0x007798eb  8d4c2448             lea ecx, [esp + 0x48]
0x007798ef  53                   push ebx
0x007798f0  51                   push ecx
0x007798f1  8d4c2410             lea ecx, [esp + 0x10]
0x007798f5  e816c1daff           call 0x525a10
0x007798fa  8d4c2408             lea ecx, [esp + 8]
0x007798fe  56                   push esi
0x007798ff  6820a18400           push 0x84a120
0x00779904  681ca18400           push 0x84a11c
0x00779909  e852fcdaff           call 0x529560
0x0077990e  8d542448             lea edx, [esp + 0x48]
0x00779912  8d4c2408             lea ecx, [esp + 8]
0x00779916  52                   push edx
0x00779917  e804cbdaff           call 0x526420
0x0077991c  8d4c2408             lea ecx, [esp + 8]
0x00779920  e8cbbddaff           call 0x5256f0
0x00779925  8d4c2448             lea ecx, [esp + 0x48]
0x00779929  c744244868167e00     mov dword ptr [esp + 0x48], 0x7e1668
0x00779931  e84a82cbff           call 0x431b80
0x00779936  5e                   pop esi
0x00779937  5b                   pop ebx
0x00779938  81c498000000         add esp, 0x98
0x0077993e  c3                   ret 
0x0077993f  90                   nop 
0x00779940  81ec98000000         sub esp, 0x98
0x00779946  8d4c2440             lea ecx, [esp + 0x40]
0x0077994a  53                   push ebx
0x0077994b  688c9f8400           push 0x849f8c

#### call 0x00779950 -- after 0x00779950..0x00779a50
0x00779950  e87b10d0ff           call 0x47a9d0
0x00779955  33db                 xor ebx, ebx
0x00779957  8d4c2444             lea ecx, [esp + 0x44]
0x0077995b  53                   push ebx
0x0077995c  e8af85cbff           call 0x431f10
0x00779961  84c0                 test al, al
0x00779963  751b                 jne 0x779980
0x00779965  8d4c2444             lea ecx, [esp + 0x44]
0x00779969  c744244468167e00     mov dword ptr [esp + 0x44], 0x7e1668
0x00779971  e80a82cbff           call 0x431b80
0x00779976  32c0                 xor al, al
0x00779978  5b                   pop ebx
0x00779979  81c498000000         add esp, 0x98
0x0077997f  c3                   ret 
0x00779980  b80c1b7e00           mov eax, 0x7e1b0c
0x00779985  8d4c2414             lea ecx, [esp + 0x14]
0x00779989  89442414             mov dword ptr [esp + 0x14], eax
0x0077998d  89442420             mov dword ptr [esp + 0x20], eax
0x00779991  8d442420             lea eax, [esp + 0x20]
0x00779995  895c2408             mov dword ptr [esp + 8], ebx
0x00779999  50                   push eax
0x0077999a  895c2410             mov dword ptr [esp + 0x10], ebx
0x0077999e  895c241c             mov dword ptr [esp + 0x1c], ebx
0x007799a2  895c2420             mov dword ptr [esp + 0x20], ebx
0x007799a6  895c2428             mov dword ptr [esp + 0x28], ebx
0x007799aa  895c242c             mov dword ptr [esp + 0x2c], ebx
0x007799ae  c7442414041b7e00     mov dword ptr [esp + 0x14], 0x7e1b04
0x007799b6  e88549c9ff           call 0x40e340
0x007799bb  8d4c2444             lea ecx, [esp + 0x44]
0x007799bf  c7442410fc1a7e00     mov dword ptr [esp + 0x10], 0x7e1afc
0x007799c7  53                   push ebx
0x007799c8  51                   push ecx
0x007799c9  8d4c240c             lea ecx, [esp + 0xc]
0x007799cd  895c2434             mov dword ptr [esp + 0x34], ebx
0x007799d1  895c2438             mov dword ptr [esp + 0x38], ebx
0x007799d5  895c243c             mov dword ptr [esp + 0x3c], ebx
0x007799d9  885c2440             mov byte ptr [esp + 0x40], bl
0x007799dd  895c2444             mov dword ptr [esp + 0x44], ebx
0x007799e1  895c2448             mov dword ptr [esp + 0x48], ebx
0x007799e5  c744240cf4a57e00     mov dword ptr [esp + 0xc], 0x7ea5f4
0x007799ed  e81ec0daff           call 0x525a10
0x007799f2  8d4c2444             lea ecx, [esp + 0x44]
0x007799f6  e8c58bcbff           call 0x4325c0
0x007799fb  8d4c2404             lea ecx, [esp + 4]
0x007799ff  6a01                 push 1
0x00779a01  682ca18400           push 0x84a12c
0x00779a06  681ca18400           push 0x84a11c
0x00779a0b  e8e0fbdaff           call 0x5295f0
0x00779a10  8d4c2404             lea ecx, [esp + 4]
0x00779a14  8ad8                 mov bl, al
0x00779a16  e8d5bcdaff           call 0x5256f0
0x00779a1b  8d4c2444             lea ecx, [esp + 0x44]
0x00779a1f  c744244468167e00     mov dword ptr [esp + 0x44], 0x7e1668
0x00779a27  e85481cbff           call 0x431b80
0x00779a2c  8ac3                 mov al, bl
0x00779a2e  5b                   pop ebx
0x00779a2f  81c498000000         add esp, 0x98
0x00779a35  c3                   ret 
0x00779a36  90                   nop 
0x00779a37  90                   nop 
0x00779a38  90                   nop 
0x00779a39  90                   nop 
0x00779a3a  90                   nop 
0x00779a3b  90                   nop 
0x00779a3c  90                   nop 
0x00779a3d  90                   nop 
0x00779a3e  90                   nop 
0x00779a3f  90                   nop 
0x00779a40  81ec98000000         sub esp, 0x98
0x00779a46  53                   push ebx
0x00779a47  56                   push esi
0x00779a48  8bf1                 mov esi, ecx
0x00779a4a  688c9f8400           push 0x849f8c
0x00779a4f  8d4c244c             lea ecx, [esp + 0x4c]

#### call 0x00779a53 -- before 0x00779853..0x00779a53
0x00779853  ff84c075228d4c       inc dword ptr [eax + eax*8 + 0x4c8d2275]
0x0077985a  2448                 and al, 0x48
0x0077985c  e8ef38eeff           call 0x65d150
0x00779861  8d4c2448             lea ecx, [esp + 0x48]
0x00779865  e8568dcbff           call 0x4325c0
0x0077986a  8d4c2448             lea ecx, [esp + 0x48]
0x0077986e  6a01                 push 1
0x00779870  688c9f8400           push 0x849f8c
0x00779875  e89616d0ff           call 0x47af10
0x0077987a  b80c1b7e00           mov eax, 0x7e1b0c
0x0077987f  8d4c2418             lea ecx, [esp + 0x18]
0x00779883  89442418             mov dword ptr [esp + 0x18], eax
0x00779887  89442424             mov dword ptr [esp + 0x24], eax
0x0077988b  8d442424             lea eax, [esp + 0x24]
0x0077988f  895c240c             mov dword ptr [esp + 0xc], ebx
0x00779893  50                   push eax
0x00779894  895c2414             mov dword ptr [esp + 0x14], ebx
0x00779898  895c2420             mov dword ptr [esp + 0x20], ebx
0x0077989c  895c2424             mov dword ptr [esp + 0x24], ebx
0x007798a0  895c242c             mov dword ptr [esp + 0x2c], ebx
0x007798a4  895c2430             mov dword ptr [esp + 0x30], ebx
0x007798a8  c7442418041b7e00     mov dword ptr [esp + 0x18], 0x7e1b04
0x007798b0  e88b4ac9ff           call 0x40e340
0x007798b5  8d4c2448             lea ecx, [esp + 0x48]
0x007798b9  c7442414fc1a7e00     mov dword ptr [esp + 0x14], 0x7e1afc
0x007798c1  53                   push ebx
0x007798c2  895c2434             mov dword ptr [esp + 0x34], ebx
0x007798c6  895c2438             mov dword ptr [esp + 0x38], ebx
0x007798ca  895c243c             mov dword ptr [esp + 0x3c], ebx
0x007798ce  885c2440             mov byte ptr [esp + 0x40], bl
0x007798d2  895c2444             mov dword ptr [esp + 0x44], ebx
0x007798d6  895c2448             mov dword ptr [esp + 0x48], ebx
0x007798da  c744240cf4a57e00     mov dword ptr [esp + 0xc], 0x7ea5f4
0x007798e2  e82986cbff           call 0x431f10
0x007798e7  84c0                 test al, al
0x007798e9  7431                 je 0x77991c
0x007798eb  8d4c2448             lea ecx, [esp + 0x48]
0x007798ef  53                   push ebx
0x007798f0  51                   push ecx
0x007798f1  8d4c2410             lea ecx, [esp + 0x10]
0x007798f5  e816c1daff           call 0x525a10
0x007798fa  8d4c2408             lea ecx, [esp + 8]
0x007798fe  56                   push esi
0x007798ff  6820a18400           push 0x84a120
0x00779904  681ca18400           push 0x84a11c
0x00779909  e852fcdaff           call 0x529560
0x0077990e  8d542448             lea edx, [esp + 0x48]
0x00779912  8d4c2408             lea ecx, [esp + 8]
0x00779916  52                   push edx
0x00779917  e804cbdaff           call 0x526420
0x0077991c  8d4c2408             lea ecx, [esp + 8]
0x00779920  e8cbbddaff           call 0x5256f0
0x00779925  8d4c2448             lea ecx, [esp + 0x48]
0x00779929  c744244868167e00     mov dword ptr [esp + 0x48], 0x7e1668
0x00779931  e84a82cbff           call 0x431b80
0x00779936  5e                   pop esi
0x00779937  5b                   pop ebx
0x00779938  81c498000000         add esp, 0x98
0x0077993e  c3                   ret 
0x0077993f  90                   nop 
0x00779940  81ec98000000         sub esp, 0x98
0x00779946  8d4c2440             lea ecx, [esp + 0x40]
0x0077994a  53                   push ebx
0x0077994b  688c9f8400           push 0x849f8c
0x00779950  e87b10d0ff           call 0x47a9d0
0x00779955  33db                 xor ebx, ebx
0x00779957  8d4c2444             lea ecx, [esp + 0x44]
0x0077995b  53                   push ebx
0x0077995c  e8af85cbff           call 0x431f10
0x00779961  84c0                 test al, al
0x00779963  751b                 jne 0x779980
0x00779965  8d4c2444             lea ecx, [esp + 0x44]
0x00779969  c744244468167e00     mov dword ptr [esp + 0x44], 0x7e1668
0x00779971  e80a82cbff           call 0x431b80
0x00779976  32c0                 xor al, al
0x00779978  5b                   pop ebx
0x00779979  81c498000000         add esp, 0x98
0x0077997f  c3                   ret 
0x00779980  b80c1b7e00           mov eax, 0x7e1b0c
0x00779985  8d4c2414             lea ecx, [esp + 0x14]
0x00779989  89442414             mov dword ptr [esp + 0x14], eax
0x0077998d  89442420             mov dword ptr [esp + 0x20], eax
0x00779991  8d442420             lea eax, [esp + 0x20]
0x00779995  895c2408             mov dword ptr [esp + 8], ebx
0x00779999  50                   push eax
0x0077999a  895c2410             mov dword ptr [esp + 0x10], ebx
0x0077999e  895c241c             mov dword ptr [esp + 0x1c], ebx
0x007799a2  895c2420             mov dword ptr [esp + 0x20], ebx
0x007799a6  895c2428             mov dword ptr [esp + 0x28], ebx
0x007799aa  895c242c             mov dword ptr [esp + 0x2c], ebx
0x007799ae  c7442414041b7e00     mov dword ptr [esp + 0x14], 0x7e1b04
0x007799b6  e88549c9ff           call 0x40e340
0x007799bb  8d4c2444             lea ecx, [esp + 0x44]
0x007799bf  c7442410fc1a7e00     mov dword ptr [esp + 0x10], 0x7e1afc
0x007799c7  53                   push ebx
0x007799c8  51                   push ecx
0x007799c9  8d4c240c             lea ecx, [esp + 0xc]
0x007799cd  895c2434             mov dword ptr [esp + 0x34], ebx
0x007799d1  895c2438             mov dword ptr [esp + 0x38], ebx
0x007799d5  895c243c             mov dword ptr [esp + 0x3c], ebx
0x007799d9  885c2440             mov byte ptr [esp + 0x40], bl
0x007799dd  895c2444             mov dword ptr [esp + 0x44], ebx
0x007799e1  895c2448             mov dword ptr [esp + 0x48], ebx
0x007799e5  c744240cf4a57e00     mov dword ptr [esp + 0xc], 0x7ea5f4
0x007799ed  e81ec0daff           call 0x525a10
0x007799f2  8d4c2444             lea ecx, [esp + 0x44]
0x007799f6  e8c58bcbff           call 0x4325c0
0x007799fb  8d4c2404             lea ecx, [esp + 4]
0x007799ff  6a01                 push 1
0x00779a01  682ca18400           push 0x84a12c
0x00779a06  681ca18400           push 0x84a11c
0x00779a0b  e8e0fbdaff           call 0x5295f0
0x00779a10  8d4c2404             lea ecx, [esp + 4]
0x00779a14  8ad8                 mov bl, al
0x00779a16  e8d5bcdaff           call 0x5256f0
0x00779a1b  8d4c2444             lea ecx, [esp + 0x44]
0x00779a1f  c744244468167e00     mov dword ptr [esp + 0x44], 0x7e1668
0x00779a27  e85481cbff           call 0x431b80
0x00779a2c  8ac3                 mov al, bl
0x00779a2e  5b                   pop ebx
0x00779a2f  81c498000000         add esp, 0x98
0x00779a35  c3                   ret 
0x00779a36  90                   nop 
0x00779a37  90                   nop 
0x00779a38  90                   nop 
0x00779a39  90                   nop 
0x00779a3a  90                   nop 
0x00779a3b  90                   nop 
0x00779a3c  90                   nop 
0x00779a3d  90                   nop 
0x00779a3e  90                   nop 
0x00779a3f  90                   nop 
0x00779a40  81ec98000000         sub esp, 0x98
0x00779a46  53                   push ebx
0x00779a47  56                   push esi
0x00779a48  8bf1                 mov esi, ecx
0x00779a4a  688c9f8400           push 0x849f8c
0x00779a4f  8d4c244c             lea ecx, [esp + 0x4c]

#### call 0x00779a53 -- after 0x00779a53..0x00779b53
0x00779a53  e8780fd0ff           call 0x47a9d0
0x00779a58  33db                 xor ebx, ebx
0x00779a5a  8d4c2448             lea ecx, [esp + 0x48]
0x00779a5e  53                   push ebx
0x00779a5f  e8ac84cbff           call 0x431f10
0x00779a64  84c0                 test al, al
0x00779a66  7522                 jne 0x779a8a
0x00779a68  8d4c2448             lea ecx, [esp + 0x48]
0x00779a6c  e8df36eeff           call 0x65d150
0x00779a71  8d4c2448             lea ecx, [esp + 0x48]
0x00779a75  e8468bcbff           call 0x4325c0
0x00779a7a  8d4c2448             lea ecx, [esp + 0x48]
0x00779a7e  6a01                 push 1
0x00779a80  688c9f8400           push 0x849f8c
0x00779a85  e88614d0ff           call 0x47af10
0x00779a8a  b80c1b7e00           mov eax, 0x7e1b0c
0x00779a8f  8d4c2418             lea ecx, [esp + 0x18]
0x00779a93  89442418             mov dword ptr [esp + 0x18], eax
0x00779a97  89442424             mov dword ptr [esp + 0x24], eax
0x00779a9b  8d442424             lea eax, [esp + 0x24]
0x00779a9f  895c240c             mov dword ptr [esp + 0xc], ebx
0x00779aa3  50                   push eax
0x00779aa4  895c2414             mov dword ptr [esp + 0x14], ebx
0x00779aa8  895c2420             mov dword ptr [esp + 0x20], ebx
0x00779aac  895c2424             mov dword ptr [esp + 0x24], ebx
0x00779ab0  895c242c             mov dword ptr [esp + 0x2c], ebx
0x00779ab4  895c2430             mov dword ptr [esp + 0x30], ebx
0x00779ab8  c7442418041b7e00     mov dword ptr [esp + 0x18], 0x7e1b04
0x00779ac0  e87b48c9ff           call 0x40e340
0x00779ac5  8d4c2448             lea ecx, [esp + 0x48]
0x00779ac9  c7442414fc1a7e00     mov dword ptr [esp + 0x14], 0x7e1afc
0x00779ad1  53                   push ebx
0x00779ad2  895c2434             mov dword ptr [esp + 0x34], ebx
0x00779ad6  895c2438             mov dword ptr [esp + 0x38], ebx
0x00779ada  895c243c             mov dword ptr [esp + 0x3c], ebx
0x00779ade  885c2440             mov byte ptr [esp + 0x40], bl
0x00779ae2  895c2444             mov dword ptr [esp + 0x44], ebx
0x00779ae6  895c2448             mov dword ptr [esp + 0x48], ebx
0x00779aea  c744240cf4a57e00     mov dword ptr [esp + 0xc], 0x7ea5f4
0x00779af2  e81984cbff           call 0x431f10
0x00779af7  84c0                 test al, al
0x00779af9  7431                 je 0x779b2c
0x00779afb  8d4c2448             lea ecx, [esp + 0x48]
0x00779aff  53                   push ebx
0x00779b00  51                   push ecx
0x00779b01  8d4c2410             lea ecx, [esp + 0x10]
0x00779b05  e806bfdaff           call 0x525a10
0x00779b0a  8d4c2408             lea ecx, [esp + 8]
0x00779b0e  56                   push esi
0x00779b0f  682ca18400           push 0x84a12c
0x00779b14  681ca18400           push 0x84a11c
0x00779b19  e842fadaff           call 0x529560
0x00779b1e  8d542448             lea edx, [esp + 0x48]
0x00779b22  8d4c2408             lea ecx, [esp + 8]
0x00779b26  52                   push edx
0x00779b27  e8f4c8daff           call 0x526420
0x00779b2c  8d4c2408             lea ecx, [esp + 8]
0x00779b30  e8bbbbdaff           call 0x5256f0
0x00779b35  8d4c2448             lea ecx, [esp + 0x48]
0x00779b39  c744244868167e00     mov dword ptr [esp + 0x48], 0x7e1668
0x00779b41  e83a80cbff           call 0x431b80
0x00779b46  5e                   pop esi
0x00779b47  5b                   pop ebx
0x00779b48  81c498000000         add esp, 0x98
0x00779b4e  c3                   ret 
0x00779b4f  90                   nop 
0x00779b50  81eca4000000         sub esp, 0xa4

#### call 0x00779b63 -- before 0x00779963..0x00779b63
0x00779963  751b                 jne 0x779980
0x00779965  8d4c2444             lea ecx, [esp + 0x44]
0x00779969  c744244468167e00     mov dword ptr [esp + 0x44], 0x7e1668
0x00779971  e80a82cbff           call 0x431b80
0x00779976  32c0                 xor al, al
0x00779978  5b                   pop ebx
0x00779979  81c498000000         add esp, 0x98
0x0077997f  c3                   ret 
0x00779980  b80c1b7e00           mov eax, 0x7e1b0c
0x00779985  8d4c2414             lea ecx, [esp + 0x14]
0x00779989  89442414             mov dword ptr [esp + 0x14], eax
0x0077998d  89442420             mov dword ptr [esp + 0x20], eax
0x00779991  8d442420             lea eax, [esp + 0x20]
0x00779995  895c2408             mov dword ptr [esp + 8], ebx
0x00779999  50                   push eax
0x0077999a  895c2410             mov dword ptr [esp + 0x10], ebx
0x0077999e  895c241c             mov dword ptr [esp + 0x1c], ebx
0x007799a2  895c2420             mov dword ptr [esp + 0x20], ebx
0x007799a6  895c2428             mov dword ptr [esp + 0x28], ebx
0x007799aa  895c242c             mov dword ptr [esp + 0x2c], ebx
0x007799ae  c7442414041b7e00     mov dword ptr [esp + 0x14], 0x7e1b04
0x007799b6  e88549c9ff           call 0x40e340
0x007799bb  8d4c2444             lea ecx, [esp + 0x44]
0x007799bf  c7442410fc1a7e00     mov dword ptr [esp + 0x10], 0x7e1afc
0x007799c7  53                   push ebx
0x007799c8  51                   push ecx
0x007799c9  8d4c240c             lea ecx, [esp + 0xc]
0x007799cd  895c2434             mov dword ptr [esp + 0x34], ebx
0x007799d1  895c2438             mov dword ptr [esp + 0x38], ebx
0x007799d5  895c243c             mov dword ptr [esp + 0x3c], ebx
0x007799d9  885c2440             mov byte ptr [esp + 0x40], bl
0x007799dd  895c2444             mov dword ptr [esp + 0x44], ebx
0x007799e1  895c2448             mov dword ptr [esp + 0x48], ebx
0x007799e5  c744240cf4a57e00     mov dword ptr [esp + 0xc], 0x7ea5f4
0x007799ed  e81ec0daff           call 0x525a10
0x007799f2  8d4c2444             lea ecx, [esp + 0x44]
0x007799f6  e8c58bcbff           call 0x4325c0
0x007799fb  8d4c2404             lea ecx, [esp + 4]
0x007799ff  6a01                 push 1
0x00779a01  682ca18400           push 0x84a12c
0x00779a06  681ca18400           push 0x84a11c
0x00779a0b  e8e0fbdaff           call 0x5295f0
0x00779a10  8d4c2404             lea ecx, [esp + 4]
0x00779a14  8ad8                 mov bl, al
0x00779a16  e8d5bcdaff           call 0x5256f0
0x00779a1b  8d4c2444             lea ecx, [esp + 0x44]
0x00779a1f  c744244468167e00     mov dword ptr [esp + 0x44], 0x7e1668
0x00779a27  e85481cbff           call 0x431b80
0x00779a2c  8ac3                 mov al, bl
0x00779a2e  5b                   pop ebx
0x00779a2f  81c498000000         add esp, 0x98
0x00779a35  c3                   ret 
0x00779a36  90                   nop 
0x00779a37  90                   nop 
0x00779a38  90                   nop 
0x00779a39  90                   nop 
0x00779a3a  90                   nop 
0x00779a3b  90                   nop 
0x00779a3c  90                   nop 
0x00779a3d  90                   nop 
0x00779a3e  90                   nop 
0x00779a3f  90                   nop 
0x00779a40  81ec98000000         sub esp, 0x98
0x00779a46  53                   push ebx
0x00779a47  56                   push esi
0x00779a48  8bf1                 mov esi, ecx
0x00779a4a  688c9f8400           push 0x849f8c
0x00779a4f  8d4c244c             lea ecx, [esp + 0x4c]
0x00779a53  e8780fd0ff           call 0x47a9d0
0x00779a58  33db                 xor ebx, ebx
0x00779a5a  8d4c2448             lea ecx, [esp + 0x48]
0x00779a5e  53                   push ebx
0x00779a5f  e8ac84cbff           call 0x431f10
0x00779a64  84c0                 test al, al
0x00779a66  7522                 jne 0x779a8a
0x00779a68  8d4c2448             lea ecx, [esp + 0x48]
0x00779a6c  e8df36eeff           call 0x65d150
0x00779a71  8d4c2448             lea ecx, [esp + 0x48]
0x00779a75  e8468bcbff           call 0x4325c0
0x00779a7a  8d4c2448             lea ecx, [esp + 0x48]
0x00779a7e  6a01                 push 1
0x00779a80  688c9f8400           push 0x849f8c
0x00779a85  e88614d0ff           call 0x47af10
0x00779a8a  b80c1b7e00           mov eax, 0x7e1b0c
0x00779a8f  8d4c2418             lea ecx, [esp + 0x18]
0x00779a93  89442418             mov dword ptr [esp + 0x18], eax
0x00779a97  89442424             mov dword ptr [esp + 0x24], eax
0x00779a9b  8d442424             lea eax, [esp + 0x24]
0x00779a9f  895c240c             mov dword ptr [esp + 0xc], ebx
0x00779aa3  50                   push eax
0x00779aa4  895c2414             mov dword ptr [esp + 0x14], ebx
0x00779aa8  895c2420             mov dword ptr [esp + 0x20], ebx
0x00779aac  895c2424             mov dword ptr [esp + 0x24], ebx
0x00779ab0  895c242c             mov dword ptr [esp + 0x2c], ebx
0x00779ab4  895c2430             mov dword ptr [esp + 0x30], ebx
0x00779ab8  c7442418041b7e00     mov dword ptr [esp + 0x18], 0x7e1b04
0x00779ac0  e87b48c9ff           call 0x40e340
0x00779ac5  8d4c2448             lea ecx, [esp + 0x48]
0x00779ac9  c7442414fc1a7e00     mov dword ptr [esp + 0x14], 0x7e1afc
0x00779ad1  53                   push ebx
0x00779ad2  895c2434             mov dword ptr [esp + 0x34], ebx
0x00779ad6  895c2438             mov dword ptr [esp + 0x38], ebx
0x00779ada  895c243c             mov dword ptr [esp + 0x3c], ebx
0x00779ade  885c2440             mov byte ptr [esp + 0x40], bl
0x00779ae2  895c2444             mov dword ptr [esp + 0x44], ebx
0x00779ae6  895c2448             mov dword ptr [esp + 0x48], ebx
0x00779aea  c744240cf4a57e00     mov dword ptr [esp + 0xc], 0x7ea5f4
0x00779af2  e81984cbff           call 0x431f10
0x00779af7  84c0                 test al, al
0x00779af9  7431                 je 0x779b2c
0x00779afb  8d4c2448             lea ecx, [esp + 0x48]
0x00779aff  53                   push ebx
0x00779b00  51                   push ecx
0x00779b01  8d4c2410             lea ecx, [esp + 0x10]
0x00779b05  e806bfdaff           call 0x525a10
0x00779b0a  8d4c2408             lea ecx, [esp + 8]
0x00779b0e  56                   push esi
0x00779b0f  682ca18400           push 0x84a12c
0x00779b14  681ca18400           push 0x84a11c
0x00779b19  e842fadaff           call 0x529560
0x00779b1e  8d542448             lea edx, [esp + 0x48]
0x00779b22  8d4c2408             lea ecx, [esp + 8]
0x00779b26  52                   push edx
0x00779b27  e8f4c8daff           call 0x526420
0x00779b2c  8d4c2408             lea ecx, [esp + 8]
0x00779b30  e8bbbbdaff           call 0x5256f0
0x00779b35  8d4c2448             lea ecx, [esp + 0x48]
0x00779b39  c744244868167e00     mov dword ptr [esp + 0x48], 0x7e1668
0x00779b41  e83a80cbff           call 0x431b80
0x00779b46  5e                   pop esi
0x00779b47  5b                   pop ebx
0x00779b48  81c498000000         add esp, 0x98
0x00779b4e  c3                   ret 
0x00779b4f  90                   nop 
0x00779b50  81eca4000000         sub esp, 0xa4
0x00779b56  53                   push ebx
0x00779b57  56                   push esi
0x00779b58  8bf1                 mov esi, ecx
0x00779b5a  688c9f8400           push 0x849f8c
0x00779b5f  8d4c2458             lea ecx, [esp + 0x58]

#### call 0x00779b63 -- after 0x00779b63..0x00779c63
0x00779b63  e8680ed0ff           call 0x47a9d0
0x00779b68  33db                 xor ebx, ebx
0x00779b6a  8d4c2454             lea ecx, [esp + 0x54]
0x00779b6e  53                   push ebx
0x00779b6f  e89c83cbff           call 0x431f10
0x00779b74  84c0                 test al, al
0x00779b76  750d                 jne 0x779b85
0x00779b78  53                   push ebx
0x00779b79  8bce                 mov ecx, esi
0x00779b7b  e8b0aa0300           call 0x7b4630
0x00779b80  e9ed000000           jmp 0x779c72
0x00779b85  b80c1b7e00           mov eax, 0x7e1b0c
0x00779b8a  8d4c2424             lea ecx, [esp + 0x24]
0x00779b8e  89442424             mov dword ptr [esp + 0x24], eax
0x00779b92  89442430             mov dword ptr [esp + 0x30], eax
0x00779b96  8d442430             lea eax, [esp + 0x30]
0x00779b9a  895c2418             mov dword ptr [esp + 0x18], ebx
0x00779b9e  50                   push eax
0x00779b9f  895c2420             mov dword ptr [esp + 0x20], ebx
0x00779ba3  895c242c             mov dword ptr [esp + 0x2c], ebx
0x00779ba7  895c2430             mov dword ptr [esp + 0x30], ebx
0x00779bab  895c2438             mov dword ptr [esp + 0x38], ebx
0x00779baf  895c243c             mov dword ptr [esp + 0x3c], ebx
0x00779bb3  c7442424041b7e00     mov dword ptr [esp + 0x24], 0x7e1b04
0x00779bbb  e88047c9ff           call 0x40e340
0x00779bc0  8d4c2454             lea ecx, [esp + 0x54]
0x00779bc4  c7442420fc1a7e00     mov dword ptr [esp + 0x20], 0x7e1afc
0x00779bcc  53                   push ebx
0x00779bcd  51                   push ecx
0x00779bce  8d4c241c             lea ecx, [esp + 0x1c]
0x00779bd2  895c2444             mov dword ptr [esp + 0x44], ebx
0x00779bd6  895c2448             mov dword ptr [esp + 0x48], ebx
0x00779bda  895c244c             mov dword ptr [esp + 0x4c], ebx
0x00779bde  885c2450             mov byte ptr [esp + 0x50], bl
0x00779be2  895c2454             mov dword ptr [esp + 0x54], ebx
0x00779be6  895c2458             mov dword ptr [esp + 0x58], ebx
0x00779bea  c744241cf4a57e00     mov dword ptr [esp + 0x1c], 0x7ea5f4
0x00779bf2  e819bedaff           call 0x525a10
0x00779bf7  8d4c2454             lea ecx, [esp + 0x54]
0x00779bfb  e8c089cbff           call 0x4325c0
0x00779c00  8d4c2408             lea ecx, [esp + 8]
0x00779c04  e817aa0300           call 0x7b4620
0x00779c09  8d4c240c             lea ecx, [esp + 0xc]
0x00779c0d  6820a18400           push 0x84a120
0x00779c12  e819aa0300           call 0x7b4630
0x00779c17  8d4c2410             lea ecx, [esp + 0x10]
0x00779c1b  683ca18400           push 0x84a13c
0x00779c20  e80baa0300           call 0x7b4630
0x00779c25  8d542408             lea edx, [esp + 8]
0x00779c29  8d442408             lea eax, [esp + 8]
0x00779c2d  52                   push edx
0x00779c2e  8d4c2410             lea ecx, [esp + 0x10]
0x00779c32  50                   push eax
0x00779c33  8d542418             lea edx, [esp + 0x18]
0x00779c37  51                   push ecx
0x00779c38  52                   push edx
0x00779c39  8d4c2424             lea ecx, [esp + 0x24]
0x00779c3d  e8beefdaff           call 0x528c00
0x00779c42  8d4c2410             lea ecx, [esp + 0x10]
0x00779c46  e8a5aa0300           call 0x7b46f0
0x00779c4b  8d4c240c             lea ecx, [esp + 0xc]
0x00779c4f  e89caa0300           call 0x7b46f0
0x00779c54  8d442408             lea eax, [esp + 8]
0x00779c58  8bce                 mov ecx, esi
0x00779c5a  50                   push eax
0x00779c5b  e830aa0300           call 0x7b4690
0x00779c60  8d4c2408             lea ecx, [esp + 8]

#### call 0x00779ca3 -- before 0x00779aa3..0x00779ca3
0x00779aa3  50                   push eax
0x00779aa4  895c2414             mov dword ptr [esp + 0x14], ebx
0x00779aa8  895c2420             mov dword ptr [esp + 0x20], ebx
0x00779aac  895c2424             mov dword ptr [esp + 0x24], ebx
0x00779ab0  895c242c             mov dword ptr [esp + 0x2c], ebx
0x00779ab4  895c2430             mov dword ptr [esp + 0x30], ebx
0x00779ab8  c7442418041b7e00     mov dword ptr [esp + 0x18], 0x7e1b04
0x00779ac0  e87b48c9ff           call 0x40e340
0x00779ac5  8d4c2448             lea ecx, [esp + 0x48]
0x00779ac9  c7442414fc1a7e00     mov dword ptr [esp + 0x14], 0x7e1afc
0x00779ad1  53                   push ebx
0x00779ad2  895c2434             mov dword ptr [esp + 0x34], ebx
0x00779ad6  895c2438             mov dword ptr [esp + 0x38], ebx
0x00779ada  895c243c             mov dword ptr [esp + 0x3c], ebx
0x00779ade  885c2440             mov byte ptr [esp + 0x40], bl
0x00779ae2  895c2444             mov dword ptr [esp + 0x44], ebx
0x00779ae6  895c2448             mov dword ptr [esp + 0x48], ebx
0x00779aea  c744240cf4a57e00     mov dword ptr [esp + 0xc], 0x7ea5f4
0x00779af2  e81984cbff           call 0x431f10
0x00779af7  84c0                 test al, al
0x00779af9  7431                 je 0x779b2c
0x00779afb  8d4c2448             lea ecx, [esp + 0x48]
0x00779aff  53                   push ebx
0x00779b00  51                   push ecx
0x00779b01  8d4c2410             lea ecx, [esp + 0x10]
0x00779b05  e806bfdaff           call 0x525a10
0x00779b0a  8d4c2408             lea ecx, [esp + 8]
0x00779b0e  56                   push esi
0x00779b0f  682ca18400           push 0x84a12c
0x00779b14  681ca18400           push 0x84a11c
0x00779b19  e842fadaff           call 0x529560
0x00779b1e  8d542448             lea edx, [esp + 0x48]
0x00779b22  8d4c2408             lea ecx, [esp + 8]
0x00779b26  52                   push edx
0x00779b27  e8f4c8daff           call 0x526420
0x00779b2c  8d4c2408             lea ecx, [esp + 8]
0x00779b30  e8bbbbdaff           call 0x5256f0
0x00779b35  8d4c2448             lea ecx, [esp + 0x48]
0x00779b39  c744244868167e00     mov dword ptr [esp + 0x48], 0x7e1668
0x00779b41  e83a80cbff           call 0x431b80
0x00779b46  5e                   pop esi
0x00779b47  5b                   pop ebx
0x00779b48  81c498000000         add esp, 0x98
0x00779b4e  c3                   ret 
0x00779b4f  90                   nop 
0x00779b50  81eca4000000         sub esp, 0xa4
0x00779b56  53                   push ebx
0x00779b57  56                   push esi
0x00779b58  8bf1                 mov esi, ecx
0x00779b5a  688c9f8400           push 0x849f8c
0x00779b5f  8d4c2458             lea ecx, [esp + 0x58]
0x00779b63  e8680ed0ff           call 0x47a9d0
0x00779b68  33db                 xor ebx, ebx
0x00779b6a  8d4c2454             lea ecx, [esp + 0x54]
0x00779b6e  53                   push ebx
0x00779b6f  e89c83cbff           call 0x431f10
0x00779b74  84c0                 test al, al
0x00779b76  750d                 jne 0x779b85
0x00779b78  53                   push ebx
0x00779b79  8bce                 mov ecx, esi
0x00779b7b  e8b0aa0300           call 0x7b4630
0x00779b80  e9ed000000           jmp 0x779c72
0x00779b85  b80c1b7e00           mov eax, 0x7e1b0c
0x00779b8a  8d4c2424             lea ecx, [esp + 0x24]
0x00779b8e  89442424             mov dword ptr [esp + 0x24], eax
0x00779b92  89442430             mov dword ptr [esp + 0x30], eax
0x00779b96  8d442430             lea eax, [esp + 0x30]
0x00779b9a  895c2418             mov dword ptr [esp + 0x18], ebx
0x00779b9e  50                   push eax
0x00779b9f  895c2420             mov dword ptr [esp + 0x20], ebx
0x00779ba3  895c242c             mov dword ptr [esp + 0x2c], ebx
0x00779ba7  895c2430             mov dword ptr [esp + 0x30], ebx
0x00779bab  895c2438             mov dword ptr [esp + 0x38], ebx
0x00779baf  895c243c             mov dword ptr [esp + 0x3c], ebx
0x00779bb3  c7442424041b7e00     mov dword ptr [esp + 0x24], 0x7e1b04
0x00779bbb  e88047c9ff           call 0x40e340
0x00779bc0  8d4c2454             lea ecx, [esp + 0x54]
0x00779bc4  c7442420fc1a7e00     mov dword ptr [esp + 0x20], 0x7e1afc
0x00779bcc  53                   push ebx
0x00779bcd  51                   push ecx
0x00779bce  8d4c241c             lea ecx, [esp + 0x1c]
0x00779bd2  895c2444             mov dword ptr [esp + 0x44], ebx
0x00779bd6  895c2448             mov dword ptr [esp + 0x48], ebx
0x00779bda  895c244c             mov dword ptr [esp + 0x4c], ebx
0x00779bde  885c2450             mov byte ptr [esp + 0x50], bl
0x00779be2  895c2454             mov dword ptr [esp + 0x54], ebx
0x00779be6  895c2458             mov dword ptr [esp + 0x58], ebx
0x00779bea  c744241cf4a57e00     mov dword ptr [esp + 0x1c], 0x7ea5f4
0x00779bf2  e819bedaff           call 0x525a10
0x00779bf7  8d4c2454             lea ecx, [esp + 0x54]
0x00779bfb  e8c089cbff           call 0x4325c0
0x00779c00  8d4c2408             lea ecx, [esp + 8]
0x00779c04  e817aa0300           call 0x7b4620
0x00779c09  8d4c240c             lea ecx, [esp + 0xc]
0x00779c0d  6820a18400           push 0x84a120
0x00779c12  e819aa0300           call 0x7b4630
0x00779c17  8d4c2410             lea ecx, [esp + 0x10]
0x00779c1b  683ca18400           push 0x84a13c
0x00779c20  e80baa0300           call 0x7b4630
0x00779c25  8d542408             lea edx, [esp + 8]
0x00779c29  8d442408             lea eax, [esp + 8]
0x00779c2d  52                   push edx
0x00779c2e  8d4c2410             lea ecx, [esp + 0x10]
0x00779c32  50                   push eax
0x00779c33  8d542418             lea edx, [esp + 0x18]
0x00779c37  51                   push ecx
0x00779c38  52                   push edx
0x00779c39  8d4c2424             lea ecx, [esp + 0x24]
0x00779c3d  e8beefdaff           call 0x528c00
0x00779c42  8d4c2410             lea ecx, [esp + 0x10]
0x00779c46  e8a5aa0300           call 0x7b46f0
0x00779c4b  8d4c240c             lea ecx, [esp + 0xc]
0x00779c4f  e89caa0300           call 0x7b46f0
0x00779c54  8d442408             lea eax, [esp + 8]
0x00779c58  8bce                 mov ecx, esi
0x00779c5a  50                   push eax
0x00779c5b  e830aa0300           call 0x7b4690
0x00779c60  8d4c2408             lea ecx, [esp + 8]
0x00779c64  e887aa0300           call 0x7b46f0
0x00779c69  8d4c2414             lea ecx, [esp + 0x14]
0x00779c6d  e87ebadaff           call 0x5256f0
0x00779c72  8d4c2454             lea ecx, [esp + 0x54]
0x00779c76  c744245468167e00     mov dword ptr [esp + 0x54], 0x7e1668
0x00779c7e  e8fd7ecbff           call 0x431b80
0x00779c83  8bc6                 mov eax, esi
0x00779c85  5e                   pop esi
0x00779c86  5b                   pop ebx
0x00779c87  81c4a4000000         add esp, 0xa4
0x00779c8d  c3                   ret 
0x00779c8e  90                   nop 
0x00779c8f  90                   nop 
0x00779c90  81eca0000000         sub esp, 0xa0
0x00779c96  53                   push ebx
0x00779c97  56                   push esi
0x00779c98  8bf1                 mov esi, ecx
0x00779c9a  688c9f8400           push 0x849f8c
0x00779c9f  8d4c2454             lea ecx, [esp + 0x54]

#### call 0x00779ca3 -- after 0x00779ca3..0x00779da3
0x00779ca3  e8280dd0ff           call 0x47a9d0
0x00779ca8  33db                 xor ebx, ebx
0x00779caa  8d4c2450             lea ecx, [esp + 0x50]
0x00779cae  53                   push ebx
0x00779caf  e85c82cbff           call 0x431f10
0x00779cb4  84c0                 test al, al
0x00779cb6  7522                 jne 0x779cda
0x00779cb8  8d4c2450             lea ecx, [esp + 0x50]
0x00779cbc  e88f34eeff           call 0x65d150
0x00779cc1  8d4c2450             lea ecx, [esp + 0x50]
0x00779cc5  e8f688cbff           call 0x4325c0
0x00779cca  8d4c2450             lea ecx, [esp + 0x50]
0x00779cce  6a01                 push 1
0x00779cd0  688c9f8400           push 0x849f8c
0x00779cd5  e83612d0ff           call 0x47af10
0x00779cda  b80c1b7e00           mov eax, 0x7e1b0c
0x00779cdf  8d4c2420             lea ecx, [esp + 0x20]
0x00779ce3  89442420             mov dword ptr [esp + 0x20], eax
0x00779ce7  8944242c             mov dword ptr [esp + 0x2c], eax
0x00779ceb  8d44242c             lea eax, [esp + 0x2c]
0x00779cef  895c2414             mov dword ptr [esp + 0x14], ebx
0x00779cf3  50                   push eax
0x00779cf4  895c241c             mov dword ptr [esp + 0x1c], ebx
0x00779cf8  895c2428             mov dword ptr [esp + 0x28], ebx
0x00779cfc  895c242c             mov dword ptr [esp + 0x2c], ebx
0x00779d00  895c2434             mov dword ptr [esp + 0x34], ebx
0x00779d04  895c2438             mov dword ptr [esp + 0x38], ebx
0x00779d08  c7442420041b7e00     mov dword ptr [esp + 0x20], 0x7e1b04
0x00779d10  e82b46c9ff           call 0x40e340
0x00779d15  8d4c2450             lea ecx, [esp + 0x50]
0x00779d19  c744241cfc1a7e00     mov dword ptr [esp + 0x1c], 0x7e1afc
0x00779d21  53                   push ebx
0x00779d22  895c243c             mov dword ptr [esp + 0x3c], ebx
0x00779d26  895c2440             mov dword ptr [esp + 0x40], ebx
0x00779d2a  895c2444             mov dword ptr [esp + 0x44], ebx
0x00779d2e  885c2448             mov byte ptr [esp + 0x48], bl
0x00779d32  895c244c             mov dword ptr [esp + 0x4c], ebx
0x00779d36  895c2450             mov dword ptr [esp + 0x50], ebx
0x00779d3a  c7442414f4a57e00     mov dword ptr [esp + 0x14], 0x7ea5f4
0x00779d42  e8c981cbff           call 0x431f10
0x00779d47  84c0                 test al, al
0x00779d49  745f                 je 0x779daa
0x00779d4b  8d4c2450             lea ecx, [esp + 0x50]
0x00779d4f  53                   push ebx
0x00779d50  51                   push ecx
0x00779d51  8d4c2418             lea ecx, [esp + 0x18]
0x00779d55  e8b6bcdaff           call 0x525a10
0x00779d5a  8d4c2408             lea ecx, [esp + 8]
0x00779d5e  6820a18400           push 0x84a120
0x00779d63  e8c8a80300           call 0x7b4630
0x00779d68  8d4c240c             lea ecx, [esp + 0xc]
0x00779d6c  683ca18400           push 0x84a13c
0x00779d71  e8baa80300           call 0x7b4630
0x00779d76  8d542408             lea edx, [esp + 8]
0x00779d7a  8d44240c             lea eax, [esp + 0xc]
0x00779d7e  56                   push esi
0x00779d7f  52                   push edx
0x00779d80  50                   push eax
0x00779d81  8d4c241c             lea ecx, [esp + 0x1c]
0x00779d85  e856ecdaff           call 0x5289e0
0x00779d8a  8d4c240c             lea ecx, [esp + 0xc]
0x00779d8e  e85da90300           call 0x7b46f0
0x00779d93  8d4c2408             lea ecx, [esp + 8]
0x00779d97  e854a90300           call 0x7b46f0
0x00779d9c  8d4c2450             lea ecx, [esp + 0x50]
0x00779da0  51                   push ecx
0x00779da1  8d4c2414             lea ecx, [esp + 0x14]

#### call 0x00779de3 -- before 0x00779be3..0x00779de3
0x00779be3  5c                   pop esp
0x00779be4  2454                 and al, 0x54
0x00779be6  895c2458             mov dword ptr [esp + 0x58], ebx
0x00779bea  c744241cf4a57e00     mov dword ptr [esp + 0x1c], 0x7ea5f4
0x00779bf2  e819bedaff           call 0x525a10
0x00779bf7  8d4c2454             lea ecx, [esp + 0x54]
0x00779bfb  e8c089cbff           call 0x4325c0
0x00779c00  8d4c2408             lea ecx, [esp + 8]
0x00779c04  e817aa0300           call 0x7b4620
0x00779c09  8d4c240c             lea ecx, [esp + 0xc]
0x00779c0d  6820a18400           push 0x84a120
0x00779c12  e819aa0300           call 0x7b4630
0x00779c17  8d4c2410             lea ecx, [esp + 0x10]
0x00779c1b  683ca18400           push 0x84a13c
0x00779c20  e80baa0300           call 0x7b4630
0x00779c25  8d542408             lea edx, [esp + 8]
0x00779c29  8d442408             lea eax, [esp + 8]
0x00779c2d  52                   push edx
0x00779c2e  8d4c2410             lea ecx, [esp + 0x10]
0x00779c32  50                   push eax
0x00779c33  8d542418             lea edx, [esp + 0x18]
0x00779c37  51                   push ecx
0x00779c38  52                   push edx
0x00779c39  8d4c2424             lea ecx, [esp + 0x24]
0x00779c3d  e8beefdaff           call 0x528c00
0x00779c42  8d4c2410             lea ecx, [esp + 0x10]
0x00779c46  e8a5aa0300           call 0x7b46f0
0x00779c4b  8d4c240c             lea ecx, [esp + 0xc]
0x00779c4f  e89caa0300           call 0x7b46f0
0x00779c54  8d442408             lea eax, [esp + 8]
0x00779c58  8bce                 mov ecx, esi
0x00779c5a  50                   push eax
0x00779c5b  e830aa0300           call 0x7b4690
0x00779c60  8d4c2408             lea ecx, [esp + 8]
0x00779c64  e887aa0300           call 0x7b46f0
0x00779c69  8d4c2414             lea ecx, [esp + 0x14]
0x00779c6d  e87ebadaff           call 0x5256f0
0x00779c72  8d4c2454             lea ecx, [esp + 0x54]
0x00779c76  c744245468167e00     mov dword ptr [esp + 0x54], 0x7e1668
0x00779c7e  e8fd7ecbff           call 0x431b80
0x00779c83  8bc6                 mov eax, esi
0x00779c85  5e                   pop esi
0x00779c86  5b                   pop ebx
0x00779c87  81c4a4000000         add esp, 0xa4
0x00779c8d  c3                   ret 
0x00779c8e  90                   nop 
0x00779c8f  90                   nop 
0x00779c90  81eca0000000         sub esp, 0xa0
0x00779c96  53                   push ebx
0x00779c97  56                   push esi
0x00779c98  8bf1                 mov esi, ecx
0x00779c9a  688c9f8400           push 0x849f8c
0x00779c9f  8d4c2454             lea ecx, [esp + 0x54]
0x00779ca3  e8280dd0ff           call 0x47a9d0
0x00779ca8  33db                 xor ebx, ebx
0x00779caa  8d4c2450             lea ecx, [esp + 0x50]
0x00779cae  53                   push ebx
0x00779caf  e85c82cbff           call 0x431f10
0x00779cb4  84c0                 test al, al
0x00779cb6  7522                 jne 0x779cda
0x00779cb8  8d4c2450             lea ecx, [esp + 0x50]
0x00779cbc  e88f34eeff           call 0x65d150
0x00779cc1  8d4c2450             lea ecx, [esp + 0x50]
0x00779cc5  e8f688cbff           call 0x4325c0
0x00779cca  8d4c2450             lea ecx, [esp + 0x50]
0x00779cce  6a01                 push 1
0x00779cd0  688c9f8400           push 0x849f8c
0x00779cd5  e83612d0ff           call 0x47af10
0x00779cda  b80c1b7e00           mov eax, 0x7e1b0c
0x00779cdf  8d4c2420             lea ecx, [esp + 0x20]
0x00779ce3  89442420             mov dword ptr [esp + 0x20], eax
0x00779ce7  8944242c             mov dword ptr [esp + 0x2c], eax
0x00779ceb  8d44242c             lea eax, [esp + 0x2c]
0x00779cef  895c2414             mov dword ptr [esp + 0x14], ebx
0x00779cf3  50                   push eax
0x00779cf4  895c241c             mov dword ptr [esp + 0x1c], ebx
0x00779cf8  895c2428             mov dword ptr [esp + 0x28], ebx
0x00779cfc  895c242c             mov dword ptr [esp + 0x2c], ebx
0x00779d00  895c2434             mov dword ptr [esp + 0x34], ebx
0x00779d04  895c2438             mov dword ptr [esp + 0x38], ebx
0x00779d08  c7442420041b7e00     mov dword ptr [esp + 0x20], 0x7e1b04
0x00779d10  e82b46c9ff           call 0x40e340
0x00779d15  8d4c2450             lea ecx, [esp + 0x50]
0x00779d19  c744241cfc1a7e00     mov dword ptr [esp + 0x1c], 0x7e1afc
0x00779d21  53                   push ebx
0x00779d22  895c243c             mov dword ptr [esp + 0x3c], ebx
0x00779d26  895c2440             mov dword ptr [esp + 0x40], ebx
0x00779d2a  895c2444             mov dword ptr [esp + 0x44], ebx
0x00779d2e  885c2448             mov byte ptr [esp + 0x48], bl
0x00779d32  895c244c             mov dword ptr [esp + 0x4c], ebx
0x00779d36  895c2450             mov dword ptr [esp + 0x50], ebx
0x00779d3a  c7442414f4a57e00     mov dword ptr [esp + 0x14], 0x7ea5f4
0x00779d42  e8c981cbff           call 0x431f10
0x00779d47  84c0                 test al, al
0x00779d49  745f                 je 0x779daa
0x00779d4b  8d4c2450             lea ecx, [esp + 0x50]
0x00779d4f  53                   push ebx
0x00779d50  51                   push ecx
0x00779d51  8d4c2418             lea ecx, [esp + 0x18]
0x00779d55  e8b6bcdaff           call 0x525a10
0x00779d5a  8d4c2408             lea ecx, [esp + 8]
0x00779d5e  6820a18400           push 0x84a120
0x00779d63  e8c8a80300           call 0x7b4630
0x00779d68  8d4c240c             lea ecx, [esp + 0xc]
0x00779d6c  683ca18400           push 0x84a13c
0x00779d71  e8baa80300           call 0x7b4630
0x00779d76  8d542408             lea edx, [esp + 8]
0x00779d7a  8d44240c             lea eax, [esp + 0xc]
0x00779d7e  56                   push esi
0x00779d7f  52                   push edx
0x00779d80  50                   push eax
0x00779d81  8d4c241c             lea ecx, [esp + 0x1c]
0x00779d85  e856ecdaff           call 0x5289e0
0x00779d8a  8d4c240c             lea ecx, [esp + 0xc]
0x00779d8e  e85da90300           call 0x7b46f0
0x00779d93  8d4c2408             lea ecx, [esp + 8]
0x00779d97  e854a90300           call 0x7b46f0
0x00779d9c  8d4c2450             lea ecx, [esp + 0x50]
0x00779da0  51                   push ecx
0x00779da1  8d4c2414             lea ecx, [esp + 0x14]
0x00779da5  e876c6daff           call 0x526420
0x00779daa  8d4c2410             lea ecx, [esp + 0x10]
0x00779dae  e83db9daff           call 0x5256f0
0x00779db3  8d4c2450             lea ecx, [esp + 0x50]
0x00779db7  c744245068167e00     mov dword ptr [esp + 0x50], 0x7e1668
0x00779dbf  e8bc7dcbff           call 0x431b80
0x00779dc4  5e                   pop esi
0x00779dc5  5b                   pop ebx
0x00779dc6  81c4a0000000         add esp, 0xa0
0x00779dcc  c3                   ret 
0x00779dcd  90                   nop 
0x00779dce  90                   nop 
0x00779dcf  90                   nop 
0x00779dd0  81eca4000000         sub esp, 0xa4
0x00779dd6  53                   push ebx
0x00779dd7  56                   push esi
0x00779dd8  8bf1                 mov esi, ecx
0x00779dda  688c9f8400           push 0x849f8c
0x00779ddf  8d4c2458             lea ecx, [esp + 0x58]

#### call 0x00779de3 -- after 0x00779de3..0x00779ee3
0x00779de3  e8e80bd0ff           call 0x47a9d0
0x00779de8  33db                 xor ebx, ebx
0x00779dea  8d4c2454             lea ecx, [esp + 0x54]
0x00779dee  53                   push ebx
0x00779def  e81c81cbff           call 0x431f10
0x00779df4  84c0                 test al, al
0x00779df6  750d                 jne 0x779e05
0x00779df8  53                   push ebx
0x00779df9  8bce                 mov ecx, esi
0x00779dfb  e830a80300           call 0x7b4630
0x00779e00  e9ed000000           jmp 0x779ef2
0x00779e05  b80c1b7e00           mov eax, 0x7e1b0c
0x00779e0a  8d4c2424             lea ecx, [esp + 0x24]
0x00779e0e  89442424             mov dword ptr [esp + 0x24], eax
0x00779e12  89442430             mov dword ptr [esp + 0x30], eax
0x00779e16  8d442430             lea eax, [esp + 0x30]
0x00779e1a  895c2418             mov dword ptr [esp + 0x18], ebx
0x00779e1e  50                   push eax
0x00779e1f  895c2420             mov dword ptr [esp + 0x20], ebx
0x00779e23  895c242c             mov dword ptr [esp + 0x2c], ebx
0x00779e27  895c2430             mov dword ptr [esp + 0x30], ebx
0x00779e2b  895c2438             mov dword ptr [esp + 0x38], ebx
0x00779e2f  895c243c             mov dword ptr [esp + 0x3c], ebx
0x00779e33  c7442424041b7e00     mov dword ptr [esp + 0x24], 0x7e1b04
0x00779e3b  e80045c9ff           call 0x40e340
0x00779e40  8d4c2454             lea ecx, [esp + 0x54]
0x00779e44  c7442420fc1a7e00     mov dword ptr [esp + 0x20], 0x7e1afc
0x00779e4c  53                   push ebx
0x00779e4d  51                   push ecx
0x00779e4e  8d4c241c             lea ecx, [esp + 0x1c]
0x00779e52  895c2444             mov dword ptr [esp + 0x44], ebx
0x00779e56  895c2448             mov dword ptr [esp + 0x48], ebx
0x00779e5a  895c244c             mov dword ptr [esp + 0x4c], ebx
0x00779e5e  885c2450             mov byte ptr [esp + 0x50], bl
0x00779e62  895c2454             mov dword ptr [esp + 0x54], ebx
0x00779e66  895c2458             mov dword ptr [esp + 0x58], ebx
0x00779e6a  c744241cf4a57e00     mov dword ptr [esp + 0x1c], 0x7ea5f4
0x00779e72  e899bbdaff           call 0x525a10
0x00779e77  8d4c2454             lea ecx, [esp + 0x54]
0x00779e7b  e84087cbff           call 0x4325c0
0x00779e80  8d4c2408             lea ecx, [esp + 8]
0x00779e84  e897a70300           call 0x7b4620
0x00779e89  8d4c240c             lea ecx, [esp + 0xc]
0x00779e8d  684ca18400           push 0x84a14c
0x00779e92  e899a70300           call 0x7b4630
0x00779e97  8d4c2410             lea ecx, [esp + 0x10]
0x00779e9b  683ca18400           push 0x84a13c
0x00779ea0  e88ba70300           call 0x7b4630
0x00779ea5  8d542408             lea edx, [esp + 8]
0x00779ea9  8d442408             lea eax, [esp + 8]
0x00779ead  52                   push edx
0x00779eae  8d4c2410             lea ecx, [esp + 0x10]
0x00779eb2  50                   push eax
0x00779eb3  8d542418             lea edx, [esp + 0x18]
0x00779eb7  51                   push ecx
0x00779eb8  52                   push edx
0x00779eb9  8d4c2424             lea ecx, [esp + 0x24]
0x00779ebd  e83eeddaff           call 0x528c00
0x00779ec2  8d4c2410             lea ecx, [esp + 0x10]
0x00779ec6  e825a80300           call 0x7b46f0
0x00779ecb  8d4c240c             lea ecx, [esp + 0xc]
0x00779ecf  e81ca80300           call 0x7b46f0
0x00779ed4  8d442408             lea eax, [esp + 8]
0x00779ed8  8bce                 mov ecx, esi
0x00779eda  50                   push eax
0x00779edb  e8b0a70300           call 0x7b4690
0x00779ee0  8d4c2408             lea ecx, [esp + 8]

#### call 0x00779f23 -- before 0x00779d23..0x00779f23
0x00779d23  5c                   pop esp
0x00779d24  243c                 and al, 0x3c
0x00779d26  895c2440             mov dword ptr [esp + 0x40], ebx
0x00779d2a  895c2444             mov dword ptr [esp + 0x44], ebx
0x00779d2e  885c2448             mov byte ptr [esp + 0x48], bl
0x00779d32  895c244c             mov dword ptr [esp + 0x4c], ebx
0x00779d36  895c2450             mov dword ptr [esp + 0x50], ebx
0x00779d3a  c7442414f4a57e00     mov dword ptr [esp + 0x14], 0x7ea5f4
0x00779d42  e8c981cbff           call 0x431f10
0x00779d47  84c0                 test al, al
0x00779d49  745f                 je 0x779daa
0x00779d4b  8d4c2450             lea ecx, [esp + 0x50]
0x00779d4f  53                   push ebx
0x00779d50  51                   push ecx
0x00779d51  8d4c2418             lea ecx, [esp + 0x18]
0x00779d55  e8b6bcdaff           call 0x525a10
0x00779d5a  8d4c2408             lea ecx, [esp + 8]
0x00779d5e  6820a18400           push 0x84a120
0x00779d63  e8c8a80300           call 0x7b4630
0x00779d68  8d4c240c             lea ecx, [esp + 0xc]
0x00779d6c  683ca18400           push 0x84a13c
0x00779d71  e8baa80300           call 0x7b4630
0x00779d76  8d542408             lea edx, [esp + 8]
0x00779d7a  8d44240c             lea eax, [esp + 0xc]
0x00779d7e  56                   push esi
0x00779d7f  52                   push edx
0x00779d80  50                   push eax
0x00779d81  8d4c241c             lea ecx, [esp + 0x1c]
0x00779d85  e856ecdaff           call 0x5289e0
0x00779d8a  8d4c240c             lea ecx, [esp + 0xc]
0x00779d8e  e85da90300           call 0x7b46f0
0x00779d93  8d4c2408             lea ecx, [esp + 8]
0x00779d97  e854a90300           call 0x7b46f0
0x00779d9c  8d4c2450             lea ecx, [esp + 0x50]
0x00779da0  51                   push ecx
0x00779da1  8d4c2414             lea ecx, [esp + 0x14]
0x00779da5  e876c6daff           call 0x526420
0x00779daa  8d4c2410             lea ecx, [esp + 0x10]
0x00779dae  e83db9daff           call 0x5256f0
0x00779db3  8d4c2450             lea ecx, [esp + 0x50]
0x00779db7  c744245068167e00     mov dword ptr [esp + 0x50], 0x7e1668
0x00779dbf  e8bc7dcbff           call 0x431b80
0x00779dc4  5e                   pop esi
0x00779dc5  5b                   pop ebx
0x00779dc6  81c4a0000000         add esp, 0xa0
0x00779dcc  c3                   ret 
0x00779dcd  90                   nop 
0x00779dce  90                   nop 
0x00779dcf  90                   nop 
0x00779dd0  81eca4000000         sub esp, 0xa4
0x00779dd6  53                   push ebx
0x00779dd7  56                   push esi
0x00779dd8  8bf1                 mov esi, ecx
0x00779dda  688c9f8400           push 0x849f8c
0x00779ddf  8d4c2458             lea ecx, [esp + 0x58]
0x00779de3  e8e80bd0ff           call 0x47a9d0
0x00779de8  33db                 xor ebx, ebx
0x00779dea  8d4c2454             lea ecx, [esp + 0x54]
0x00779dee  53                   push ebx
0x00779def  e81c81cbff           call 0x431f10
0x00779df4  84c0                 test al, al
0x00779df6  750d                 jne 0x779e05
0x00779df8  53                   push ebx
0x00779df9  8bce                 mov ecx, esi
0x00779dfb  e830a80300           call 0x7b4630
0x00779e00  e9ed000000           jmp 0x779ef2
0x00779e05  b80c1b7e00           mov eax, 0x7e1b0c
0x00779e0a  8d4c2424             lea ecx, [esp + 0x24]
0x00779e0e  89442424             mov dword ptr [esp + 0x24], eax
0x00779e12  89442430             mov dword ptr [esp + 0x30], eax
0x00779e16  8d442430             lea eax, [esp + 0x30]
0x00779e1a  895c2418             mov dword ptr [esp + 0x18], ebx
0x00779e1e  50                   push eax
0x00779e1f  895c2420             mov dword ptr [esp + 0x20], ebx
0x00779e23  895c242c             mov dword ptr [esp + 0x2c], ebx
0x00779e27  895c2430             mov dword ptr [esp + 0x30], ebx
0x00779e2b  895c2438             mov dword ptr [esp + 0x38], ebx
0x00779e2f  895c243c             mov dword ptr [esp + 0x3c], ebx
0x00779e33  c7442424041b7e00     mov dword ptr [esp + 0x24], 0x7e1b04
0x00779e3b  e80045c9ff           call 0x40e340
0x00779e40  8d4c2454             lea ecx, [esp + 0x54]
0x00779e44  c7442420fc1a7e00     mov dword ptr [esp + 0x20], 0x7e1afc
0x00779e4c  53                   push ebx
0x00779e4d  51                   push ecx
0x00779e4e  8d4c241c             lea ecx, [esp + 0x1c]
0x00779e52  895c2444             mov dword ptr [esp + 0x44], ebx
0x00779e56  895c2448             mov dword ptr [esp + 0x48], ebx
0x00779e5a  895c244c             mov dword ptr [esp + 0x4c], ebx
0x00779e5e  885c2450             mov byte ptr [esp + 0x50], bl
0x00779e62  895c2454             mov dword ptr [esp + 0x54], ebx
0x00779e66  895c2458             mov dword ptr [esp + 0x58], ebx
0x00779e6a  c744241cf4a57e00     mov dword ptr [esp + 0x1c], 0x7ea5f4
0x00779e72  e899bbdaff           call 0x525a10
0x00779e77  8d4c2454             lea ecx, [esp + 0x54]
0x00779e7b  e84087cbff           call 0x4325c0
0x00779e80  8d4c2408             lea ecx, [esp + 8]
0x00779e84  e897a70300           call 0x7b4620
0x00779e89  8d4c240c             lea ecx, [esp + 0xc]
0x00779e8d  684ca18400           push 0x84a14c
0x00779e92  e899a70300           call 0x7b4630
0x00779e97  8d4c2410             lea ecx, [esp + 0x10]
0x00779e9b  683ca18400           push 0x84a13c
0x00779ea0  e88ba70300           call 0x7b4630
0x00779ea5  8d542408             lea edx, [esp + 8]
0x00779ea9  8d442408             lea eax, [esp + 8]
0x00779ead  52                   push edx
0x00779eae  8d4c2410             lea ecx, [esp + 0x10]
0x00779eb2  50                   push eax
0x00779eb3  8d542418             lea edx, [esp + 0x18]
0x00779eb7  51                   push ecx
0x00779eb8  52                   push edx
0x00779eb9  8d4c2424             lea ecx, [esp + 0x24]
0x00779ebd  e83eeddaff           call 0x528c00
0x00779ec2  8d4c2410             lea ecx, [esp + 0x10]
0x00779ec6  e825a80300           call 0x7b46f0
0x00779ecb  8d4c240c             lea ecx, [esp + 0xc]
0x00779ecf  e81ca80300           call 0x7b46f0
0x00779ed4  8d442408             lea eax, [esp + 8]
0x00779ed8  8bce                 mov ecx, esi
0x00779eda  50                   push eax
0x00779edb  e8b0a70300           call 0x7b4690
0x00779ee0  8d4c2408             lea ecx, [esp + 8]
0x00779ee4  e807a80300           call 0x7b46f0
0x00779ee9  8d4c2414             lea ecx, [esp + 0x14]
0x00779eed  e8feb7daff           call 0x5256f0
0x00779ef2  8d4c2454             lea ecx, [esp + 0x54]
0x00779ef6  c744245468167e00     mov dword ptr [esp + 0x54], 0x7e1668
0x00779efe  e87d7ccbff           call 0x431b80
0x00779f03  8bc6                 mov eax, esi
0x00779f05  5e                   pop esi
0x00779f06  5b                   pop ebx
0x00779f07  81c4a4000000         add esp, 0xa4
0x00779f0d  c3                   ret 
0x00779f0e  90                   nop 
0x00779f0f  90                   nop 
0x00779f10  81eca0000000         sub esp, 0xa0
0x00779f16  53                   push ebx
0x00779f17  56                   push esi
0x00779f18  8bf1                 mov esi, ecx
0x00779f1a  688c9f8400           push 0x849f8c
0x00779f1f  8d4c2454             lea ecx, [esp + 0x54]

#### call 0x00779f23 -- after 0x00779f23..0x0077a023
0x00779f23  e8a80ad0ff           call 0x47a9d0
0x00779f28  33db                 xor ebx, ebx
0x00779f2a  8d4c2450             lea ecx, [esp + 0x50]
0x00779f2e  53                   push ebx
0x00779f2f  e8dc7fcbff           call 0x431f10
0x00779f34  84c0                 test al, al
0x00779f36  7522                 jne 0x779f5a
0x00779f38  8d4c2450             lea ecx, [esp + 0x50]
0x00779f3c  e80f32eeff           call 0x65d150
0x00779f41  8d4c2450             lea ecx, [esp + 0x50]
0x00779f45  e87686cbff           call 0x4325c0
0x00779f4a  8d4c2450             lea ecx, [esp + 0x50]
0x00779f4e  6a01                 push 1
0x00779f50  688c9f8400           push 0x849f8c
0x00779f55  e8b60fd0ff           call 0x47af10
0x00779f5a  b80c1b7e00           mov eax, 0x7e1b0c
0x00779f5f  8d4c2420             lea ecx, [esp + 0x20]
0x00779f63  89442420             mov dword ptr [esp + 0x20], eax
0x00779f67  8944242c             mov dword ptr [esp + 0x2c], eax
0x00779f6b  8d44242c             lea eax, [esp + 0x2c]
0x00779f6f  895c2414             mov dword ptr [esp + 0x14], ebx
0x00779f73  50                   push eax
0x00779f74  895c241c             mov dword ptr [esp + 0x1c], ebx
0x00779f78  895c2428             mov dword ptr [esp + 0x28], ebx
0x00779f7c  895c242c             mov dword ptr [esp + 0x2c], ebx
0x00779f80  895c2434             mov dword ptr [esp + 0x34], ebx
0x00779f84  895c2438             mov dword ptr [esp + 0x38], ebx
0x00779f88  c7442420041b7e00     mov dword ptr [esp + 0x20], 0x7e1b04
0x00779f90  e8ab43c9ff           call 0x40e340
0x00779f95  8d4c2450             lea ecx, [esp + 0x50]
0x00779f99  c744241cfc1a7e00     mov dword ptr [esp + 0x1c], 0x7e1afc
0x00779fa1  53                   push ebx
0x00779fa2  895c243c             mov dword ptr [esp + 0x3c], ebx
0x00779fa6  895c2440             mov dword ptr [esp + 0x40], ebx
0x00779faa  895c2444             mov dword ptr [esp + 0x44], ebx
0x00779fae  885c2448             mov byte ptr [esp + 0x48], bl
0x00779fb2  895c244c             mov dword ptr [esp + 0x4c], ebx
0x00779fb6  895c2450             mov dword ptr [esp + 0x50], ebx
0x00779fba  c7442414f4a57e00     mov dword ptr [esp + 0x14], 0x7ea5f4
0x00779fc2  e8497fcbff           call 0x431f10
0x00779fc7  84c0                 test al, al
0x00779fc9  745f                 je 0x77a02a
0x00779fcb  8d4c2450             lea ecx, [esp + 0x50]
0x00779fcf  53                   push ebx
0x00779fd0  51                   push ecx
0x00779fd1  8d4c2418             lea ecx, [esp + 0x18]
0x00779fd5  e836badaff           call 0x525a10
0x00779fda  8d4c2408             lea ecx, [esp + 8]
0x00779fde  684ca18400           push 0x84a14c
0x00779fe3  e848a60300           call 0x7b4630
0x00779fe8  8d4c240c             lea ecx, [esp + 0xc]
0x00779fec  683ca18400           push 0x84a13c
0x00779ff1  e83aa60300           call 0x7b4630
0x00779ff6  8d542408             lea edx, [esp + 8]
0x00779ffa  8d44240c             lea eax, [esp + 0xc]
0x00779ffe  56                   push esi
0x00779fff  52                   push edx
0x0077a000  50                   push eax
0x0077a001  8d4c241c             lea ecx, [esp + 0x1c]
0x0077a005  e8d6e9daff           call 0x5289e0
0x0077a00a  8d4c240c             lea ecx, [esp + 0xc]
0x0077a00e  e8dda60300           call 0x7b46f0
0x0077a013  8d4c2408             lea ecx, [esp + 8]
0x0077a017  e8d4a60300           call 0x7b46f0
0x0077a01c  8d4c2450             lea ecx, [esp + 0x50]
0x0077a020  51                   push ecx
0x0077a021  8d4c2414             lea ecx, [esp + 0x14]

#### call 0x0077a0f7 -- before 0x00779ef7..0x0077a0f7
0x00779ef7  44                   inc esp
0x00779ef8  2454                 and al, 0x54
0x00779efa  68167e00e8           push 0xe8007e16
0x00779eff  7d7c                 jge 0x779f7d
0x00779f01  cb                   retf 
0x00779f02  ff8bc65e5b81         dec dword ptr [ebx - 0x7ea4a13a]
0x00779f08  c4a4000000c390       les esp, ptr [eax + eax - 0x6f3d0000]
0x00779f0f  90                   nop 
0x00779f10  81eca0000000         sub esp, 0xa0
0x00779f16  53                   push ebx
0x00779f17  56                   push esi
0x00779f18  8bf1                 mov esi, ecx
0x00779f1a  688c9f8400           push 0x849f8c
0x00779f1f  8d4c2454             lea ecx, [esp + 0x54]
0x00779f23  e8a80ad0ff           call 0x47a9d0
0x00779f28  33db                 xor ebx, ebx
0x00779f2a  8d4c2450             lea ecx, [esp + 0x50]
0x00779f2e  53                   push ebx
0x00779f2f  e8dc7fcbff           call 0x431f10
0x00779f34  84c0                 test al, al
0x00779f36  7522                 jne 0x779f5a
0x00779f38  8d4c2450             lea ecx, [esp + 0x50]
0x00779f3c  e80f32eeff           call 0x65d150
0x00779f41  8d4c2450             lea ecx, [esp + 0x50]
0x00779f45  e87686cbff           call 0x4325c0
0x00779f4a  8d4c2450             lea ecx, [esp + 0x50]
0x00779f4e  6a01                 push 1
0x00779f50  688c9f8400           push 0x849f8c
0x00779f55  e8b60fd0ff           call 0x47af10
0x00779f5a  b80c1b7e00           mov eax, 0x7e1b0c
0x00779f5f  8d4c2420             lea ecx, [esp + 0x20]
0x00779f63  89442420             mov dword ptr [esp + 0x20], eax
0x00779f67  8944242c             mov dword ptr [esp + 0x2c], eax
0x00779f6b  8d44242c             lea eax, [esp + 0x2c]
0x00779f6f  895c2414             mov dword ptr [esp + 0x14], ebx
0x00779f73  50                   push eax
0x00779f74  895c241c             mov dword ptr [esp + 0x1c], ebx
0x00779f78  895c2428             mov dword ptr [esp + 0x28], ebx
0x00779f7c  895c242c             mov dword ptr [esp + 0x2c], ebx
0x00779f80  895c2434             mov dword ptr [esp + 0x34], ebx
0x00779f84  895c2438             mov dword ptr [esp + 0x38], ebx
0x00779f88  c7442420041b7e00     mov dword ptr [esp + 0x20], 0x7e1b04
0x00779f90  e8ab43c9ff           call 0x40e340
0x00779f95  8d4c2450             lea ecx, [esp + 0x50]
0x00779f99  c744241cfc1a7e00     mov dword ptr [esp + 0x1c], 0x7e1afc
0x00779fa1  53                   push ebx
0x00779fa2  895c243c             mov dword ptr [esp + 0x3c], ebx
0x00779fa6  895c2440             mov dword ptr [esp + 0x40], ebx
0x00779faa  895c2444             mov dword ptr [esp + 0x44], ebx
0x00779fae  885c2448             mov byte ptr [esp + 0x48], bl
0x00779fb2  895c244c             mov dword ptr [esp + 0x4c], ebx
0x00779fb6  895c2450             mov dword ptr [esp + 0x50], ebx
0x00779fba  c7442414f4a57e00     mov dword ptr [esp + 0x14], 0x7ea5f4
0x00779fc2  e8497fcbff           call 0x431f10
0x00779fc7  84c0                 test al, al
0x00779fc9  745f                 je 0x77a02a
0x00779fcb  8d4c2450             lea ecx, [esp + 0x50]
0x00779fcf  53                   push ebx
0x00779fd0  51                   push ecx
0x00779fd1  8d4c2418             lea ecx, [esp + 0x18]
0x00779fd5  e836badaff           call 0x525a10
0x00779fda  8d4c2408             lea ecx, [esp + 8]
0x00779fde  684ca18400           push 0x84a14c
0x00779fe3  e848a60300           call 0x7b4630
0x00779fe8  8d4c240c             lea ecx, [esp + 0xc]
0x00779fec  683ca18400           push 0x84a13c
0x00779ff1  e83aa60300           call 0x7b4630
0x00779ff6  8d542408             lea edx, [esp + 8]
0x00779ffa  8d44240c             lea eax, [esp + 0xc]
0x00779ffe  56                   push esi
0x00779fff  52                   push edx
0x0077a000  50                   push eax
0x0077a001  8d4c241c             lea ecx, [esp + 0x1c]
0x0077a005  e8d6e9daff           call 0x5289e0
0x0077a00a  8d4c240c             lea ecx, [esp + 0xc]
0x0077a00e  e8dda60300           call 0x7b46f0
0x0077a013  8d4c2408             lea ecx, [esp + 8]
0x0077a017  e8d4a60300           call 0x7b46f0
0x0077a01c  8d4c2450             lea ecx, [esp + 0x50]
0x0077a020  51                   push ecx
0x0077a021  8d4c2414             lea ecx, [esp + 0x14]
0x0077a025  e8f6c3daff           call 0x526420
0x0077a02a  8d4c2410             lea ecx, [esp + 0x10]
0x0077a02e  e8bdb6daff           call 0x5256f0
0x0077a033  8d4c2450             lea ecx, [esp + 0x50]
0x0077a037  c744245068167e00     mov dword ptr [esp + 0x50], 0x7e1668
0x0077a03f  e83c7bcbff           call 0x431b80
0x0077a044  5e                   pop esi
0x0077a045  5b                   pop ebx
0x0077a046  81c4a0000000         add esp, 0xa0
0x0077a04c  c3                   ret 
0x0077a04d  90                   nop 
0x0077a04e  90                   nop 
0x0077a04f  90                   nop 
0x0077a050  56                   push esi
0x0077a051  8bf1                 mov esi, ecx
0x0077a053  8d4e40               lea ecx, [esi + 0x40]
0x0077a056  c706f4747f00         mov dword ptr [esi], 0x7f74f4
0x0077a05c  e8ffc60300           call 0x7b6760
0x0077a061  8d4e3c               lea ecx, [esi + 0x3c]
0x0077a064  e8f7c60300           call 0x7b6760
0x0077a069  8d4e0c               lea ecx, [esi + 0xc]
0x0077a06c  e87fa60300           call 0x7b46f0
0x0077a071  8bce                 mov ecx, esi
0x0077a073  e8e835eeff           call 0x65d660
0x0077a078  5e                   pop esi
0x0077a079  c3                   ret 
0x0077a07a  90                   nop 
0x0077a07b  90                   nop 
0x0077a07c  90                   nop 
0x0077a07d  90                   nop 
0x0077a07e  90                   nop 
0x0077a07f  90                   nop 
0x0077a080  81ecac000000         sub esp, 0xac
0x0077a086  53                   push ebx
0x0077a087  56                   push esi
0x0077a088  8bf1                 mov esi, ecx
0x0077a08a  33db                 xor ebx, ebx
0x0077a08c  8d4c2454             lea ecx, [esp + 0x54]
0x0077a090  895c2454             mov dword ptr [esp + 0x54], ebx
0x0077a094  885c2458             mov byte ptr [esp + 0x58], bl
0x0077a098  e853d5d9ff           call 0x5175f0
0x0077a09d  385e08               cmp byte ptr [esi + 8], bl
0x0077a0a0  0f84e7030000         je 0x77a48d
0x0077a0a6  57                   push edi
0x0077a0a7  8bbc24bc000000       mov edi, dword ptr [esp + 0xbc]
0x0077a0ae  57                   push edi
0x0077a0af  8d4c2414             lea ecx, [esp + 0x14]
0x0077a0b3  e8d8a50300           call 0x7b4690
0x0077a0b8  8bcf                 mov ecx, edi
0x0077a0ba  e8f1b30300           call 0x7b54b0
0x0077a0bf  85c0                 test eax, eax
0x0077a0c1  5f                   pop edi
0x0077a0c2  7510                 jne 0x77a0d4
0x0077a0c4  689035b700           push 0xb73590
0x0077a0c9  8d4c2410             lea ecx, [esp + 0x10]
0x0077a0cd  e86ea80300           call 0x7b4940
0x0077a0d2  eb1a                 jmp 0x77a0ee
0x0077a0d4  8d4c240c             lea ecx, [esp + 0xc]
0x0077a0d8  e853ba0300           call 0x7b5b30
0x0077a0dd  8d4c2454             lea ecx, [esp + 0x54]
0x0077a0e1  e8cad5d9ff           call 0x5176b0
0x0077a0e6  84c0                 test al, al
0x0077a0e8  0f8496030000         je 0x77a484
0x0077a0ee  688c9f8400           push 0x849f8c
0x0077a0f3  8d4c2460             lea ecx, [esp + 0x60]

#### call 0x0077a0f7 -- after 0x0077a0f7..0x0077a1f7
0x0077a0f7  e8d408d0ff           call 0x47a9d0
0x0077a0fc  53                   push ebx
0x0077a0fd  8d4c2460             lea ecx, [esp + 0x60]
0x0077a101  e80a7ecbff           call 0x431f10
0x0077a106  84c0                 test al, al
0x0077a108  7522                 jne 0x77a12c
0x0077a10a  8d4c245c             lea ecx, [esp + 0x5c]
0x0077a10e  e83d30eeff           call 0x65d150
0x0077a113  8d4c245c             lea ecx, [esp + 0x5c]
0x0077a117  e8a484cbff           call 0x4325c0
0x0077a11c  6a01                 push 1
0x0077a11e  688c9f8400           push 0x849f8c
0x0077a123  8d4c2464             lea ecx, [esp + 0x64]
0x0077a127  e8e40dd0ff           call 0x47af10
0x0077a12c  53                   push ebx
0x0077a12d  8d4c2460             lea ecx, [esp + 0x60]
0x0077a131  e8da7dcbff           call 0x431f10
0x0077a136  84c0                 test al, al
0x0077a138  0f8435030000         je 0x77a473
0x0077a13e  b80c1b7e00           mov eax, 0x7e1b0c
0x0077a143  8d4c2424             lea ecx, [esp + 0x24]
0x0077a147  89442424             mov dword ptr [esp + 0x24], eax
0x0077a14b  89442430             mov dword ptr [esp + 0x30], eax
0x0077a14f  8d442430             lea eax, [esp + 0x30]
0x0077a153  895c2418             mov dword ptr [esp + 0x18], ebx
0x0077a157  50                   push eax
0x0077a158  895c2420             mov dword ptr [esp + 0x20], ebx
0x0077a15c  895c242c             mov dword ptr [esp + 0x2c], ebx
0x0077a160  895c2430             mov dword ptr [esp + 0x30], ebx
0x0077a164  895c2438             mov dword ptr [esp + 0x38], ebx
0x0077a168  895c243c             mov dword ptr [esp + 0x3c], ebx
0x0077a16c  c7442424041b7e00     mov dword ptr [esp + 0x24], 0x7e1b04
0x0077a174  e8c741c9ff           call 0x40e340
0x0077a179  8d4c245c             lea ecx, [esp + 0x5c]
0x0077a17d  53                   push ebx
0x0077a17e  51                   push ecx
0x0077a17f  8d4c241c             lea ecx, [esp + 0x1c]
0x0077a183  c7442428fc1a7e00     mov dword ptr [esp + 0x28], 0x7e1afc
0x0077a18b  895c2444             mov dword ptr [esp + 0x44], ebx
0x0077a18f  895c2448             mov dword ptr [esp + 0x48], ebx
0x0077a193  895c244c             mov dword ptr [esp + 0x4c], ebx
0x0077a197  885c2450             mov byte ptr [esp + 0x50], bl
0x0077a19b  895c2454             mov dword ptr [esp + 0x54], ebx
0x0077a19f  895c2458             mov dword ptr [esp + 0x58], ebx
0x0077a1a3  c744241cf4a57e00     mov dword ptr [esp + 0x1c], 0x7ea5f4
0x0077a1ab  e860b8daff           call 0x525a10
0x0077a1b0  68849f8400           push 0x849f84
0x0077a1b5  8d4c240c             lea ecx, [esp + 0xc]
0x0077a1b9  e872a40300           call 0x7b4630
0x0077a1be  8d560c               lea edx, [esi + 0xc]
0x0077a1c1  8d442408             lea eax, [esp + 8]
0x0077a1c5  52                   push edx
0x0077a1c6  8d4c2410             lea ecx, [esp + 0x10]
0x0077a1ca  50                   push eax
0x0077a1cb  51                   push ecx
0x0077a1cc  8d4c2420             lea ecx, [esp + 0x20]
0x0077a1d0  e80be8daff           call 0x5289e0
0x0077a1d5  8d4c2408             lea ecx, [esp + 8]
0x0077a1d9  e812a50300           call 0x7b46f0
0x0077a1de  687c9f8400           push 0x849f7c
0x0077a1e3  8d4c240c             lea ecx, [esp + 0xc]
0x0077a1e7  e844a40300           call 0x7b4630
0x0077a1ec  8b5610               mov edx, dword ptr [esi + 0x10]
0x0077a1ef  53                   push ebx
0x0077a1f0  8d44240c             lea eax, [esp + 0xc]
0x0077a1f4  52                   push edx
0x0077a1f5  8d4c2414             lea ecx, [esp + 0x14]

## 主会话回填（实测调度结果）
- 实际轮次: 14
- 耗时: 3.68 min
- OVERTIME: No
- 主会话复算结论: verify_cards.py 45/45 PASS（A/B/C 合并），recompute_baseline.py 28/28 PASS
