import struct
p='ra2bench/gamemd.exe'; d=open(p,'rb').read()
LO=0xb93000
rows=[(0x20aea4,), (0x20c14c,), (0x2103dc,), (0x2105d8,), (0x212440,), (0x222938,), (0x222998,),
      (0x2229dc,), (0x222c5c,), (0x222fe0,), (0x311b94,), (0x3823cc,), (0x3ab790,)]
print("== decode the 4 bytes sitting AT each candidate offset ==")
for (o,) in rows:
    b=d[o:o+4]; v=struct.unpack('<I',b)[0]
    print("  %#09x value %#010x  bytes %s   as x86-from-here: %s"%(o,v,b.hex(),' | '.join(
        '%02x=%s'%(c,{0x50:'push eax',0x51:'push ecx',0x52:'push edx',0x53:'push ebx',0x55:'push ebp',
                       0x56:'push esi',0x57:'push edi',0xb8:'mov eax,imm32',0xb9:'mov ecx,imm32',
                       0xba:'mov edx,imm32',0xbb:'mov ebx,imm32',0xbd:'mov ebp,imm32',
                       0xbe:'mov esi,imm32',0xbf:'mov edi,imm32'}.get(c,'?')) for c in b)))
print("\n== how many of these 13 start a valid push/mov-imm opcode sequence? ==")
ok=sum(1 for (o,) in rows if d[o] in (0x50,0x51,0x52,0x53,0x55,0x56,0x57) and d[o+2] in (0xb8,0xb9,0xba,0xbb,0xbc,0xbd,0xbe,0xbf))
print("   pattern push,push,mov-reg-imm32 at byte 2 :", ok, "/", len(rows))
print("\n== random-chance expectation for each section (aligned dwords, value in section VA range) ==")
N=len(d)//4
for n,lo,sz in [('.text',0x401000,0x3df38d),('.rdata',0x7e1000,0x30074),('.data',0x812000,0x367be4),('.rsrc',0xb7a000,0x18128),('.detour',0xb93000,0x2718)]:
    exp=N*sz/2**32
    print("   %-8s range %#010x size %#x  random-expected %8.1f"%(n,lo,sz,exp))
print("\n== observed aligned refs (from m8): .text 44828 / .rdata 14260 / .data 31945 / .rsrc 221 / .detour 13 ==")
print("   ratio observed/expected: .rdata %.0fx  .detour %.1fx"%(14260/(N*0x30074/2**32), 13/(N*0x2718/2**32)))
print("\n== verdict input: after removing the 13 opcode-lookalikes, genuine data refs into .detour ==")
print("   13 - 13 = 0 ; the only in-image pointer to .detour is the PE header DD[1] = 0x7955c0 (RVA)")
