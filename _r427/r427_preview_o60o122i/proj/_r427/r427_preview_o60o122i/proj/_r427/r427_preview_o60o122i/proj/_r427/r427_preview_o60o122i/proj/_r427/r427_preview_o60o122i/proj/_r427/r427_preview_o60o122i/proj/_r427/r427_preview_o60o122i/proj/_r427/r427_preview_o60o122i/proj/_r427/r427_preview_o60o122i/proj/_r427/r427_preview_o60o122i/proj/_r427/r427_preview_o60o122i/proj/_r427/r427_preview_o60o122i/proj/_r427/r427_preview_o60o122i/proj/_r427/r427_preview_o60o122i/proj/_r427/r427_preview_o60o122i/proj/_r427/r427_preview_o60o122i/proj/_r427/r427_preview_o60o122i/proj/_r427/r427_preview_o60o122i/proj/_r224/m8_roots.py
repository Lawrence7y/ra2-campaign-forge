import capstone,struct,collections
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
buf=data[TOFF:TOFF+TRSZ]
def f2o(a): return TOFF+(a-TVA)
LO,HI=0x7c2000,0x7c8500
ext=collections.defaultdict(list)
i=0;n=len(buf)
while i<n-5:
    b=buf[i]
    if b in (0xE8,0xE9):
        src=TVA+i; t=(src+5+struct.unpack('<i',buf[i+1:i+5])[0])&0xffffffff
        ext[t].append((src,0xE8==b))
        i+=5; continue
    i+=1
print("=== targets inside [0x%x,0x%x) with at least one caller OUTSIDE the window ==="% (LO,HI))
out=[(t,s) for t,s in ext.items() if LO<=t<HI and any(not(LO<=a<HI) for a,_ in s)]
for t,s in sorted(out):
    print("  %08x <- %s"%(t,[(hex(a),'call' if c else 'jmp') for a,c in s]))
print("total:",len(out))
print()
print("=== targets inside window whose ALL callers are inside window (internal only) ===")
inn=[(t,s) for t,s in ext.items() if LO<=t<HI and all(LO<=a<HI for a,_ in s)]
for t,s in sorted(inn):
    print("  %08x <- %s"%(t,[hex(a) for a,_ in s]))
print("total:",len(inn))
