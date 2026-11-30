import struct,hashlib
def pe_sections(p):
    d=open(p,'rb').read()
    el=struct.unpack_from('<I',d,0x3c)[0]
    ns=struct.unpack_from('<H',d,el+6)[0]
    opt=el+24; optsz=struct.unpack_from('<H',d,el+20)[0]
    ib=struct.unpack_from('<I',d,opt+28)[0]
    secs=[]
    for i in range(ns):
        o=opt+optsz+i*40
        nm=d[o:o+8].rstrip(b'\0').decode('latin1')
        vs,va,rs,pr=struct.unpack_from('<IIII',d,o+8)
        secs.append(dict(name=nm,va=va+ib,vsz=vs,pr=pr,rsz=rs))
    return d,ib,opt,secs
def hdr(p):
    d,ib,opt,secs=pe_sections(p)
    D=[s for s in secs if s['name']=='.detour']
    print("\n=== %s  (%d bytes, sha256 %s)"%(p,len(d),hashlib.sha256(d).hexdigest()[:24]))
    print("  ImageBase %#x  sections: %s"%(ib,[(s['name'],hex(s['va']),hex(s['vsz']),hex(s['pr']),hex(s['rsz'])) for s in secs]))
    dd=[struct.unpack_from('<II',d,opt+96+8*i) for i in range(16)]
    print("  nonzero DD:",[(i,hex(r),hex(sz)) for i,(r,sz) in enumerate(dd) if r])
    if not D:
        print("  NO .detour"); 
        # look for Dtr magic elsewhere
        for m in [i for i in range(len(d)-4) if d[i:i+4]==b'Dtr\0']:
            print("   'Dtr' at fileoff %#x : %s"%(m,d[m-8:m+0x30].hex()))
        return None
    D=D[0]
    raw=d[D['pr']:D['pr']+D['rsz']]
    print("  .detour raw nonzero %d / %d, last nonzero %#x"%(sum(1 for b in raw if b),len(raw),max(i for i,b in enumerate(raw) if b)))
    f=struct.unpack_from('<12I',raw,0)
    names=['f0_magic','f1_tag','f2_vsz','f3_vsz2','f4_dd1_va','f5_dd1_sz','f6_zero','f7_zero','f8_dd12_rva','f9_dd12_sz','f10_self_rva','f11_e_lfanew']
    for n,v in zip(names,f): print("    %-14s %#010x  %d"%(n,v,v))
    print("    consistency: f2==vsz? %s   f4==DD1 VA? %s   f8/f9==DD12? %s   f10==self VA? %s"%(
        f[2]==D['vsz'], f[4]==dd[1][0]+ib, (f[8],f[9])==dd[12], f[10]==D['va']))
    # import table
    if dd[1][0]:
        tva=dd[1][0]+ib
        def r2o(va):
            for s in secs:
                if s['va']<=va<s['va']+s['vsz']: return s['pr']+(va-s['va'])
            return None
        def cstr(va):
            o=r2o(va)
            if o is None: return None
            e=d.index(b'\0',o); return d[o:e].decode('latin1')
        print("    import descriptors:")
        for i in range(40):
            o=r2o(tva)+20*i
            oft,ts,fc,name,ft=struct.unpack_from('<IIIII',d,o)
            if oft==0 and name==0: print("      [%2d] terminator"%i); break
            nm=cstr(name+ib) if name else None
            print("      [%2d] OFT %#010x Name %#010x %-14s FT %#010x"%(i,oft,name,nm,ft))
    return D
hdr('ra2bench/gamemd.exe'); hdr('ra2bench/game.exe'); hdr('ra2bench/配置器.exe')
