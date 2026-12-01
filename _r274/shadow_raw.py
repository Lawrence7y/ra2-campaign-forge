import pefile,struct
for path,label,shadow in (('ra2bench/gamemd.exe','gamemd',0x40f0e0),('ra2bench/game.exe','game',0x3c6cf0)):
    d=open(path,'rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
    print('='*16,label,'shadow VA',hex(shadow))
    off=pe.get_offset_from_rva(shadow-ib)
    print(' raw 5-desc blocks:')
    for i in range(6):
        ent=struct.unpack_from('<5I',d,off+20*i)
        print('  [%d] %s'%(i,[hex(x) for x in ent]))
    olt=struct.unpack_from('<I',d,off+20*1)[0]
    print(' dll1 OFT probe',hex(olt))
    for cand,name in ((olt,'asVA'),(olt-ib,'asRVA')):
        try:
            o=pe.get_offset_from_rva(cand)
            vals=struct.unpack_from('<8I',d,o)
            print('  %s @%#x -> %s'%(name,cand,[hex(x) for x in vals]))
        except Exception as e:
            print('  %s @%#x ERR %s'%(name,cand,e))
