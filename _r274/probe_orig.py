import pefile,struct
def try_desc(d,pe,ib,val):
    res=[]
    for mode,addr in (('asVA',val-ib),('asRVA',val)):
        try:
            o=pe.get_offset_from_rva(addr)
        except Exception:
            res.append((mode,None,'unmapped')); continue
        ent=struct.unpack_from('<5I',d,o)
        olt,ts,fc,nm,ft=ent
        ok=[]
        for v in (olt,nm,ft):
            try:
                pe.get_offset_from_rva(v); ok.append(True)
            except Exception: ok.append(False)
        # check name RVA readable ASCII
        nmok=False
        try:
            no=pe.get_offset_from_rva(nm); e=d.index(b'\0',no)
            s=d[no:e]
            nmok = 3<len(s)<40 and all(32<=c<127 for c in s)
        except Exception: pass
        res.append((mode,ent,'mapped ok=%s name_ok=%s'%(ok,nmok)))
    return res
for path,label,val in (('ra2bench/gamemd.exe','gamemd',0x40f0e0),('ra2bench/game.exe','game',0x3c6cf0)):
    d=open(path,'rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
    print('='*16,label,'probe val',hex(val))
    for mode,ent,note in try_desc(d,pe,ib,val):
        print(' ',mode,[hex(x) if isinstance(x,int) else x for x in (ent or [])],note)
    # also probe the OFT/name fields read as RVA later
