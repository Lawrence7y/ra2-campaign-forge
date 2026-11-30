import struct
p='ra2bench/gamemd.exe'; d=open(p,'rb').read()
LO,HI=0xb93000,0xb93000+0x2718
SEC=[('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000),
     ('.data',0x812000,0x367be4,0x412000,0x6c000),('.rsrc',0xb7a000,0x18128,0x47e000,0x19000),
     ('.detour',0xb93000,0x2718,0x497000,0x3000)]
N=len(d)//4
print("=== T1. independent recount of aligned dwords whose value is in .detour VA range ===")
al=[(o,struct.unpack_from('<I',d,o)[0]) for o in range(0,len(d)-3,4)]
hits=[(o,v) for o,v in al if LO<=v<HI]
print("  aligned hits =",len(hits))
print("  == 13 expected from card A / lead m8:",len(hits)==13)

print("\n=== T2. structural test: is byte at hit+2 always 0xb9 ? ===")
b2={}
for o,v in hits: b2[d[o+2]]=b2.get(d[o+2],0)+1
print("  byte[hit+2] histogram:",{hex(k):v for k,v in sorted(b2.items())})
b3={}
for o,v in hits: b3[d[o+3]]=b3.get(d[o+3],0)+1
print("  byte[hit+3] histogram:",{hex(k):v for k,v in sorted(b3.items())})

print("\n=== T3. NEGATIVE CONTROL that isolates the artifact: scan the SAME shape 0x00b9xxxx outside .detour ===")
for rng in [(0xb90000,0xb93000),(0xb96000,0xba0000),(0x00b80000,0x00b90000),(0x00ba0000,0x00bb0000)]:
    c=sum(1 for o,v in al if rng[0]<=v<rng[1])
    print("   window %#010x..%#010x  aligned hits %d"%(rng[0],rng[1],c))
print("   -> 0x00b9xxxx values are a dense BYTE PATTERN, not addresses: the window just above")
print("      the image (0xb96000..0xba0000) has no more hits than the one inside .detour?")
print("\n=== T4. same for 2-byte windows to see the 0x00b9 prefix density ===")
for pre in (0x00b9,0x00ba,0x00bb,0x00b8):
    c=sum(1 for o,v in al if (v>>16)==pre)
    print("   high16 == %#06x : %d"%(pre,c))
print("\n=== T5. do ANY of the 61 (any alignment) land on a real pointer? test the encode of a真实指针 ===")
print("   a real 'push imm32 pointer' would be bytes 68 <lo> <2> <3> <4>; check byte before each aligned hit:")
for o,v in hits:
    print("     %#09x prev=%02x  bytes=%s"%(o,d[o-1],d[o-1:o+5].hex()))

print("\n=== T6. rule-D recompute of card A's 'no sweep-boundary code ref' ===")
print("   independent criterion (no disasm): a dword that IS a genuine 32-bit address operand must")
print("   be preceded by an opcode that takes a full imm32 (68 push / b8-bf mov / a1-a3 moffs), or be")
print("   part of a 5-byte pattern. Count aligned hits whose preceding byte is in that set:")
setimm={0x68,0xa1,0xa2,0xa3}|set(range(0xb8,0xc0))
n=sum(1 for o,v in hits if d[o-1] in setimm)
print("   hits with imm-taking opcode immediately before: %d / %d"%(n,len(hits)))
print("\n=== T7. the ONLY true in-image pointer to .detour ===")
rva=struct.unpack_from('<I',d,struct.unpack_from('<I',d,0x3c)[0]+24+96+8*1)[0]
sz=struct.unpack_from('<I',d,struct.unpack_from('<I',d,0x3c)[0]+24+96+8*1+4)[0]
print("   DD[1] rva %#x size %#x VA %#x ; in .detour=%s"%(rva,sz,rva+0x400000,LO<=rva+0x400000<HI))
c=sum(1 for o,v in al if v==rva+0x400000)
print("   occurrences of that VA as a dword anywhere: %d (must be 0: the header stores an RVA, not a VA)"%c)
c2=d.count(struct.pack('<I',rva))
print("   occurrences of the RVA %#x as a dword: %d at %s"%(rva,c2,[hex(i) for i in range(len(d)-3) if d[i:i+4]==struct.pack('<I',rva)]))
