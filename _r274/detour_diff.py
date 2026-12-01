import pefile,struct,json
res={}
for path,label in (('ra2bench/gamemd.exe','gamemd'),('ra2bench/game.exe','game')):
    d=open(path,'rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
    det=[s for s in pe.sections if s.Name.decode().rstrip('\0')=='.detour'][0]
    hdr=struct.unpack_from('<12I',d,det.PointerToRawData)
    impRVA=det.VirtualAddress+hdr[2]
    off=pe.get_offset_from_rva(impRVA)
    def cstr(rva):
        o=pe.get_offset_from_rva(rva); e=d.index(b'\0',o); return d[o:e].decode('latin1')
    tables={}
    for i in range(20):
        ent=struct.unpack_from('<5I',d,off+20*i)
        if ent==(0,)*5: break
        olt,ts,fc,nm,ft=ent
        dll=cstr(nm)
        # walk OFT (name list) and FT (IAT) in parallel
        lo=pe.get_offset_from_rva(olt)
        names=[]; oftv=[]; ftv=[]
        k=0
        while True:
            a=struct.unpack_from('<I',d,lo+4*k)[0]
            b=struct.unpack_from('<I',d,pe.get_offset_from_rva(ft)+4*k)[0]
            if a==0: break
            oftv.append(a); ftv.append(b)
            if a & 0x80000000: names.append('#%d'%(a&0xffff))
            else:
                o=pe.get_offset_from_rva(a); h=struct.unpack_from('<H',d,o)[0]; e=d.index(b'\0',o+2)
                names.append(d[o+2:e].decode('latin1'))
            k+=1
        tables[dll]={'dll':dll,'n':k,'names':names,'oft':[hex(x) for x in oftv],'ft':[hex(x) for x in ftv],'ftRVA':ft,'oftRVA':olt,'nameRVA':nm}
        print('%-8s %-14s n=%-4d OFT=%#010x FT=%#010x'%(label,dll,k,olt,ft))
    res[label]={'ib':ib,'impRVA':impRVA,'hdr':[hex(x) for x in hdr],'tables':tables}
json.dump(res,open('_r274/detour_both.json','w'),indent=1)
g=res['gamemd']['tables']; m=res['game']['tables']
print()
print('=== DLL order equal:',[k for k in g]==[k for k in m])
for k in g:
    if k not in m: print('DLL only in gamemd:',k); continue
    a=g[k]['names']; b=m[k]['names']
    if a==b: print('%-14s identical (%d)'%(k,len(a))); continue
    sa,sb=set(a),set(b)
    print('%-14s DIFF n %d vs %d | only-gamemd=%s | only-game=%s | orderSame=%s'%(k,len(a),len(b),sorted(sa-sb),sorted(sb-sa),a==b if len(a)==len(b) else 'n/a'))
