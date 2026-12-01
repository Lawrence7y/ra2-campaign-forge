import pefile,struct
for path,label in (('ra2bench/gamemd.exe','gamemd'),('ra2bench/game.exe','game')):
    d=open(path,'rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
    det=[s for s in pe.sections if s.Name.decode().rstrip('\0')=='.detour'][0]
    hdr=struct.unpack_from('<12I',d,det.PointerToRawData)
    importRVA=det.VirtualAddress+hdr[2]
    print('='*18,label,'IB',hex(ib),'detourVA',hex(ib+det.VirtualAddress),'importRVA',hex(importRVA),'DD1',hex(pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].VirtualAddress))
    off=pe.get_offset_from_rva(importRVA)
    for i in range(20):
        ent=struct.unpack_from('<5I',d,off+20*i)
        if ent==(0,)*5:
            print('  desc[%d] TERMINATOR'%i); break
        olt,ts,fc,nm,ft=ent
        def rd(v):
            try: return pe.get_offset_from_rva(v)
            except Exception: return None
        o=rd(nm); name='?'
        if o is not None:
            e=d.index(b'\0',o); name=d[o:e].decode('latin1')
        print('  desc[%d] OFT=%#010x FT=%#010x TS=%#x FC=%#x Name=%#010x %s'%(i,olt,ft,ts,fc,nm,name))
        fo=rd(ft)
        if fo is None: print('     FT unreadable RVA',hex(ft)); continue
        k=0; vals=[]
        while k<400:
            v=struct.unpack_from('<I',d,fo+4*k)[0]
            if v==0: break
            vals.append(v); k+=1
        print('     FT n=%d head=%s tail=%s endRVA=%#x'%(k,[hex(x) for x in vals[:3]],[hex(x) for x in vals[-2:]],ft+4*k))
