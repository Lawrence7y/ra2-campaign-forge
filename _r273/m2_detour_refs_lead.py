import struct,hashlib
p='ra2bench/gamemd.exe'; d=open(p,'rb').read()
SEC=[('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000),
     ('.data',0x812000,0x367be4,0x412000,0x6c000),('.rsrc',0xb7a000,0x18128,0x47e000,0x19000),
     ('.detour',0xb93000,0x2718,0x497000,0x3000)]
def off2va(o):
    for n,va,vs,pr,rs in SEC:
        if pr<=o<pr+rs: return va+(o-pr),n
    return None,None
LO,HI=0xb93000,0xb93000+0x2718
print("sha256",hashlib.sha256(d).hexdigest()[:32],"size",len(d))
print("\n== all-alignment hits (for the record) ==")
anyh=[]
for o in range(len(d)-3):
    v=struct.unpack_from('<I',d,o)[0]
    if LO<=v<HI: anyh.append((o,v))
print(" count =",len(anyh))
print("\n== 4-ALIGNED hits (the only ones that can be PE-level pointers) ==")
al=[(o,v) for o,v in anyh if o%4==0]
print(" count =",len(al))
for o,v in al:
    va,sec=off2va(o)
    print("  fileoff %#08x  sec %-8s VA %#08x  value %#010x  -> .detour+%#06x  ctx %s"%(
        o,sec,va if va else 0,v,v-LO,d[o-8:o+8].hex()))
print("\n== 13-1 = 12 aligned in .text/.rsrc: check if any equals a descriptor-table VA ==")
print("  DD1 target VA = 0xb955c0 (.detour+0x25c0); .detour VA range %#x..%#x"%(LO,HI))
print("\n== does any dword ANYWHERE equal 0xb955c0 (DD1) or 0xb93000 (section VA)? ==")
for t in (0xb955c0,0xb93000,0xb93010,0xb95718):
    pat=struct.pack('<I',t); i=0; hits=[]
    while True:
        j=d.find(pat,i)
        if j<0: break
        hits.append(j); i=j+1
    print("  value %#010x : %d occurrence(s) %s"%(t,len(hits),[hex(h) for h in hits[:6]]))
print("\n== PE header fields pointing into .detour ==")
e_lfanew=struct.unpack_from('<I',d,0x3c)[0]
opt=e_lfanew+24
print("  e_lfanew %#x opt %#x"%(e_lfanew,opt))
for i in range(16):
    rva,sz=struct.unpack_from('<II',d,opt+96+8*i)
    if rva: print("   DD[%2d] rva %#010x size %#x  VA %#010x  in_detour=%s"%(i,rva,sz,rva+0x400000,LO<=rva+0x400000<HI))
# section header of .detour
nsect=struct.unpack_from('<H',d,e_lfanew+6)[0]
print("  nsect",nsect)
for i in range(nsect):
    o=opt+96+8*16+i*40
    nm=d[o:o+8].rstrip(b'\0').decode()
    if nm=='.detour':
        vs,va,rs,pr=struct.unpack_from('<IIII',d,o+8)
        print("  .detour hdr: vsz %#x va %#x rawsz %#x rawptr %#x  => end VA %#x"%(vs,va,rs,pr,va+vs))
print("\n== header bytes also: check SizeOfImage covers .detour ==")
print("  SizeOfImage %#x  .detour end %#x  covered=%s"%(struct.unpack_from('<I',d,opt+56)[0], HI, struct.unpack_from('<I',d,opt+56)[0]>=HI))
