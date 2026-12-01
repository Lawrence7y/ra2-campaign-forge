import pefile,struct
for path,label in (('ra2bench/gamemd.exe','gamemd'),('ra2bench/game.exe','game')):
    d=open(path,'rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
    det=[s for s in pe.sections if s.Name.decode().rstrip('\0')=='.detour'][0]
    base=ib+det.VirtualAddress
    hdr=struct.unpack_from('<12I',d,det.PointerToRawData)
    importRVA=hdr[2] & 0xffffffff
    print('='*18,label,'IB',hex(ib),'detourVA',hex(base),'importRVA',hex(importRVA))
    off=pe.get_offset_from_rva(importRVA)
    for i in range(17):
        ent=struct.unpack_from('<5I',d,off+20*i)
        if ent==(0,)*5:
            print('  desc[%d] TERMINATOR'%i); break
        def r(v):
            vv=v-ib if v>=ib else v
            try: return pe.get_offset_from_rva(vv)
            except Exception: return None
        nm=ent[3]; o=r(nm); name='?'
        if o: 
            try:
                e=d.index(b'\0',o); name=d[o:e].decode('latin1')
            except Exception: name='<bad>'
        print('  desc[%d] OFT=%#010x FT=%#010x TS=%#x FC=%#x Name=%#010x %s'%(i,ent[0],ent[4],ent[1],ent[2],nm,name))
        fo=r(ent[4])
        if fo is None: print('     FT unreadable'); continue
        k=0; vals=[]
        while k<400:
            v=struct.unpack_from('<I',d,fo+4*k)[0]
            if v==0: break
            vals.append(v); k+=1
        print('     FT n=%d head=%s tail=%s'%(k,[hex(x) for x in vals[:3]],[hex(x) for x in vals[-2:]]))
