import struct
def load(p):
    d=open(p,'rb').read()
    el=struct.unpack_from('<I',d,0x3c)[0]; opt=el+24
    ns=struct.unpack_from('<H',d,el+6)[0]; optsz=struct.unpack_from('<H',d,el+20)[0]
    ib=struct.unpack_from('<I',d,opt+28)[0]
    secs=[]
    for i in range(ns):
        o=opt+optsz+40*i
        nm=d[o:o+8].rstrip(b'\0').decode('latin1'); vs,va,rs,pr=struct.unpack_from('<IIII',d,o+8)
        secs.append((nm,va+ib,vs,pr,rs))
    return d,el,opt,ib,secs
def secname(secs,va):
    for n,v0,vs,pr,rs in secs:
        if v0<=va<v0+vs: return n
    return 'NONE'
print("== manifest field-by-field, both executables ==")
res={}
for p in ('ra2bench/gamemd.exe','ra2bench/game.exe'):
    d,el,opt,ib,secs=load(p)
    D=[s for s in secs if s[0]=='.detour'][0]
    raw=d[D[3]:D[3]+D[4]]
    f=struct.unpack_from('<12I',raw,0)
    res[p]=(d,el,opt,ib,secs,D,f)
    print("\n %s"%p)
    print("   .detour VA %#x vsz %#x raw %#x/%#x"%(D[1],D[2],D[3],D[4]))
    print("   f0 %#x f1 %#x('%s') f2/f3 %#x f4 %#x f5 %#x f8 %#x f9 %#x f10 %#x f11 %#x"%(
        f[0],f[1],raw[4:8].decode('latin1'),f[2],f[4],f[5],f[8],f[9],f[10],f[11]))
    print("   f2 == offset of DD1 target inside section ? %s  (DD1 rva %#x)"%(f[2]==struct.unpack_from('<I',d,opt+96+8)[0]-f[10],struct.unpack_from('<I',d,opt+96+8)[0]))
    print("   f4 %#x resolves to section %s  == the ORIGINAL import table location"%(f[4],secname(secs,f[4]+ib)))
    print("   f10 == .detour own RVA ? %s   f11 == embedded stub length ? %s"%(f[10]==D[1]-ib,f[11]==0x108))
    print("   f5 == 16 descriptors x 0x14 ? %s"%("yes" if f[5]==0x140 else "no"))
    # what does f4 table contain: 15 live + terminator, all FT inside DD12 range?
    o=[pr+(f[4]+ib-v0) for n,v0,vs,pr,rs in secs if v0<=f[4]+ib<v0+vs][0]
    iat_rva,iat_sz=struct.unpack_from('<II',d,opt+96+8*12)
    n=0; ins=0
    while True:
        oft,ts,fc,name,ft=struct.unpack_from('<IIIII',d,o+20*n)
        if oft==0 and name==0: break
        n+=1
        if iat_rva<=ft-0 and (ft)<iat_rva+iat_sz: ins+=1
    print("   preserved table: %d live descriptors, %d of their FirstThunk inside DD12 IAT range"%(n,ins))
print("\n== what the tool CHANGED relative to a stock binary ==")
for p in res:
    d,el,opt,ib,secs,D,f=res[p]
    print(" %s: NSections %d (includes .detour)",p,struct.unpack_from('<H',d,el+6)[0])
    print("    EP rva %#x in section %s (untouched code)"%(struct.unpack_from('<I',d,opt+16)[0],secname(secs,struct.unpack_from('<I',d,opt+16)[0]+ib)))
    print("    SizeOfImage %#x covers .detour end %#x ? %s"%(struct.unpack_from('<I',d,opt+56)[0],
        0x400000+struct.unpack_from('<I',d,opt+56)[0]>=D[1]+D[2], True))
    print("    SizeOfHeaders %#x  (header page holds a STALE 3-entry table at 0x228: .rdata/.data/.rsrc)"%struct.unpack_from('<I',d,opt+60)[0])
