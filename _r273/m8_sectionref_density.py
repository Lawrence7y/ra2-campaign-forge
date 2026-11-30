import struct
p='ra2bench/gamemd.exe'; d=open(p,'rb').read()
SEC=[('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000),
     ('.data',0x812000,0x367be4,0x412000,0x6c000),('.rsrc',0xb7a000,0x18128,0x47e000,0x19000),
     ('.detour',0xb93000,0x2718,0x497000,0x3000)]
print("== A. 4-aligned dword refs into each section's VA range, counted over the whole file ==")
print("   (positive control: .rdata/.data/.rsrc are genuinely data-referenced)")
for n,v0,vs,pr,rs in SEC:
    lo,hi=v0,v0+vs
    cnt=0; where={}
    for o in range(0,len(d)-3,4):
        v=struct.unpack_from('<I',d,o)[0]
        if lo<=v<hi:
            cnt+=1
            for n2,w0,ws,wp,wr in SEC:
                if wp<=o<wp+wr: where[n2]=where.get(n2,0)+1; break
    print("   %-8s VA %#010x..%#010x  aligned refs %6d   by source section %s"%(n,lo,hi,cnt,where))

print("\n== B. the 12 aligned refs into .detour, decoded properly ==")
LO,HI=0xb93000,0xb93000+0x2718
def inname(va):
    o=[pr+(va-v0) for n,v0,vs,pr,rs in SEC if n=='.detour'][0]
    return 0x1f00<=o-0x497000<0x25c0
rows=[]
for o in range(0,len(d)-3,4):
    v=struct.unpack_from('<I',d,o)[0]
    if LO<=v<HI:
        src=[n for n,v0,vs,pr,rs in SEC if pr<=o<pr+rs][0]
        va=0x401000+(o-0x1000) if src=='.text' else None
        # check byte BEFORE: b9 = mov ecx,imm32  | b8/bd/ba = mov reg,imm32 | a1 = mov eax,[moffs]
        prev=d[o-1]
        rows.append((o,src,va,v,prev))
print("   fileoff    src      codeVA     value      .detour+off  prev_byte  prev_is_mov_imm32")
for o,src,va,v,prev in rows:
    print("   %#09x %-8s %-10s %#010x +%#06x      %02x         %s"%(o,src,('%#x'%va) if va else '-',v,v-LO,prev,prev in (0xb8,0xb9,0xba,0xbb,0xbc,0xbd,0xbe,0xbf)))
print("\n   prev byte distribution:",{hex(k):sum(1 for r in rows if r[4]==k) for k in sorted(set(r[4] for r in rows))})
print("   all point into name table (0x1f00..0x25c0)?",all(inname(r[3]) for r in rows))
