import pefile,struct,hashlib
for path,label in (('ra2bench/gamemd.exe','gamemd'),('ra2bench/game.exe','game')):
    d=open(path,'rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
    print('='*20,label,'size',len(d),'sha',hashlib.sha256(d).hexdigest()[:16],'IB',hex(ib))
    for s in pe.sections:
        print('  SEC %-8s VA %#010x vsz %#08x rsz %#08x ch %#010x'%(s.Name.decode().rstrip('\0'),ib+s.VirtualAddress,s.Misc_VirtualSize,s.SizeOfRawData,s.Characteristics))
    # .detour descriptor table
    det=[s for s in pe.sections if s.Name.decode().rstrip('\0')=='.detour'][0]
    base=ib+det.VirtualAddress
    print('  .detour VA',hex(base),'raw',hex(det.PointerToRawData))
    off=det.PointerToRawData
    hdr=struct.unpack_from('<12I',d,off)
    print('  清单12dword', [hex(x) for x in hdr])
    importRVA=int(hdr[2])
    toff=pe.get_offset_from_rva(importRVA)
    print('  import dir RVA',hex(importRVA))
    i=0
    while True:
        ent=struct.unpack_from('<5I',d,toff+20*i)
        if ent==(0,0,0,0,0): print('   desc[%d] = TERMINATOR'%i); break
        olt,tds,fc,nm,ft=ent
        no=pe.get_offset_from_rva(nm-0)
        e=d.index(b'\0',no); name=d[no:e].decode('latin1')
        print('   desc[%d] Name=%#x(%s) OFT=%#x FT=%#x TimeDS=%#x FC=%#x'%(i,nm,name,olt,ft,tds,fc))
        # count entries in FT until 0
        fo=pe.get_offset_from_rva(ft-0)
        k=0; vals=[]
        while True:
            v=struct.unpack_from('<I',d,fo+4*k)[0]
            if v==0: break
            vals.append(v); k+=1
            if k>400: break
        print('        FT entries=%d  first3=%s  last=%s  terminatorRVA=%#x'%(k,[hex(x) for x in vals[:3]],[hex(x) for x in vals[-2:]],ft+4*k))
        i+=1
        if i>20: break
