import pefile,struct
def parse_valist(d,pe,ib,first_desc_VA,label,verbose=True):
    off=pe.get_offset_from_rva(first_desc_VA-ib)
    out=[]
    for i in range(30):
        ent=struct.unpack_from('<5I',d,off+20*i)
        if ent==(0,)*5: break
        olt,ts,fc,nm,ft=ent
        def cstr(v):
            o=v-ib; o2=pe.get_offset_from_rva(o); e=d.index(b'\0',o2); return d[o2:e].decode('latin1')
        dll=cstr(nm)
        lo=pe.get_offset_from_rva(olt-ib)
        names=[];oft=[];ftv=[]
        k=0
        while True:
            a=struct.unpack_from('<I',d,lo+4*k)[0]
            if a==0: break
            oft.append(a)
            ftv.append(struct.unpack_from('<I',d,pe.get_offset_from_rva(ft-ib)+4*k)[0])
            if a & 0x80000000: names.append('#%d'%(a&0xffff))
            else:
                o=pe.get_offset_from_rva(a-ib); h=struct.unpack_from('<H',d,o)[0]; e=d.index(b'\0',o+2)
                names.append(d[o+2:e].decode('latin1'))
            k+=1
        out.append({'dll':dll,'names':names,'oft':[hex(x) for x in oft],'ft':[hex(x) for x in ftv],'n':k})
        if verbose: print('  %s orig %-14s n=%-4d OFT=%#010x FT=%#010x'%(label,dll,k,olt,ft))
    return out
cases=[('ra2bench/gamemd.exe','gamemd',0x80f0e0),('ra2bench/game.exe','game',0x3c6cf0)]
orig={}; inj={}
for path,label,shadow in cases:
    d=open(path,'rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
    print('='*16,label)
    orig[label]=parse_valist(d,pe,ib,shadow,label)
    det=[s for s in pe.sections if s.Name.decode().rstrip('\0')=='.detour'][0]
    hdr=struct.unpack_from('<12I',d,det.PointerToRawData)
    injRVA=det.VirtualAddress+hdr[2]
    inj[label]=parse_valist(d,pe,ib,ib+injRVA,label,verbose=False)
print()
for label in ('gamemd','game'):
    o=orig[label]; j=inj[label]
    print('### %s  orig DLLs=%d  injected DLLs=%d'%(label,len(o),len(j)))
    jo=[t['dll'] for t in j]
    oo=[t['dll'] for t in o]
    print('  injected order:',jo)
    print('  original order:',oo)
    print('  injected[1:] == original order:',jo[1:]==oo)
    om={t['dll']:t for t in o}; jm={t['dll']:t for t in j}
    for dl in oo:
        a=om[dl]; b=jm.get(dl)
        if not b: print('  %-14s MISSING in injected'%dl); continue
        same_names=a['names']==b['names']; same_ft=a['ft']==b['ft']
        print('  %-14s names_same=%-5s ft_same=%-5s n %d/%d  OFT_same=%s'%(dl,same_names,same_ft,a['n'],b['n'],a['oft']==b['oft']))
        if not same_names:
            print('     orig:',a['names'])
            print('     inj :',b['names'])
