import pefile,struct,json
def walk(d,pe,ib,descRVA,form,verbose,label):
    off=pe.get_offset_from_rva(descRVA); out=[]
    for i in range(30):
        ent=struct.unpack_from('<5I',d,off+20*i)
        if ent==(0,)*5: break
        olt,ts,fc,nm,ft=ent
        fix=lambda v: v-ib if form=='VA' and v>=ib else v
        def cstr(v):
            o=pe.get_offset_from_rva(fix(v)); e=d.index(b'\0',o); return d[o:e].decode('latin1')
        lk='ord' if False else ''
        try: dll=cstr(nm)
        except Exception: dll='<unreadable %#x>'%nm
        names=[];oft=[];ftv=[]
        try:
            lo=pe.get_offset_from_rva(fix(olt)); fo=pe.get_offset_from_rva(fix(ft))
            k=0
            while k<300:
                a=struct.unpack_from('<I',d,lo+4*k)[0]
                if a==0: break
                oft.append(a); ftv.append(struct.unpack_from('<I',d,fo+4*k)[0])
                if a & 0x80000000: names.append('#%d'%(a&0xffff))
                else:
                    o=pe.get_offset_from_rva(fix(a)); e=d.index(b'\0',o+2); names.append(d[o+2:e].decode('latin1'))
                k+=1
            n=k
        except Exception as ex:
            n=-1; names=['ERR:'+str(ex)[:40]]
        out.append(dict(dll=dll,n=n,names=names,oft=[hex(x) for x in oft],ft=[hex(x) for x in ftv],descRVA=descRVA+20*i))
        if verbose: print('  %s %-14s n=%-4d OFT=%#010x FT=%#010x @RVA %#x'%(label,dll,n,olt,ft,descRVA+20*i))
    return out
cache={}
for path,label,shadow,form in (('ra2bench/gamemd.exe','gamemd',0x40f0e0,'RVA'),('ra2bench/game.exe','game',0x3c6cf0,'RVA')):
    d=open(path,'rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
    print('='*16,label)
    o=walk(d,pe,ib,shadow,form,True,label+' ORIG')
    det=[s for s in pe.sections if s.Name.decode().rstrip('\0')=='.detour'][0]
    hdr=struct.unpack_from('<12I',d,det.PointerToRawData)
    j=walk(d,pe,ib,det.VirtualAddress+hdr[2],'RVA',False,label+' INJ')
    cache[label]=dict(orig=o,inj=j)
    print('  [cmp] orig DLL order:',[t['dll'] for t in o])
    print('  [cmp] inj  DLL order:',[t['dll'] for t in j])
    om={t['dll']:t for t in o}
    for t in j:
        a=om.get(t['dll'])
        if not a: print('  [cmp] %-14s NEW (not in orig)'%t['dll']); continue
        print('  [cmp] %-14s n %d/%d names_same=%s ft_same=%s'%(t['dll'],a['n'],t['n'],a['names']==t['names'],a['ft']==t['ft']))
        if a['names']!=t['names']:
            print('      orig[:6]',a['names'][:6]); print('      inj [:6]',t['names'][:6])
json.dump(cache,open('_r274/cmp_tables.json','w'),indent=1)
