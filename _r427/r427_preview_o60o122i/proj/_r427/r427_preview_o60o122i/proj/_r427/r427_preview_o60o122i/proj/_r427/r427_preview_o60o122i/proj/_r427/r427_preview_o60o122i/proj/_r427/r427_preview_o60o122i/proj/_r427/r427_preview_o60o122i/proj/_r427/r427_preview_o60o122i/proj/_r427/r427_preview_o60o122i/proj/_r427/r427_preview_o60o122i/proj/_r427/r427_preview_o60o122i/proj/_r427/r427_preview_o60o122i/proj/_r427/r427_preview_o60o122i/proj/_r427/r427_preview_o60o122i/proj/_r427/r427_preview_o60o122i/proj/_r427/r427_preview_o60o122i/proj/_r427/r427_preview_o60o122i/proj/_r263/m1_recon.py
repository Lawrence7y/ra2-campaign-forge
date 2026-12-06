import re,json,struct,pefile
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True)
ib=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+ib,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def rd(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+max(vs,rs):
            off=pr+(va-rva)
            return open(EXE,'rb').read() if False else pe.__data__[off:off+n]
    return None
print('sections',[(n,hex(a),hex(v)) for n,a,v,_,_ in secs])
# startup table
t1a,t1b=0x812004,0x815da0
raw=rd(t1a,t1b-t1a+8)
t1=struct.unpack('<%dI'%((t1b-t1a)//4),raw[:t1b-t1a])
t2a,t2b=0x815dac,0x815dbc
raw2=rd(t2a,t2b-t2a)
t2=struct.unpack('<%dI'%((t2b-t2a)//4),raw2)
allt=set(t1)|set(t2)
print('table1 n=%d table2 n=%d union=%d'%(len(t1),len(t2),len(allt)))
for va in (0x5b3ac0,0x5b3b10,0x5b3aa0,0x5b2d20,0x5b46e0):
    print('startup membership %08x -> %s'%(va, va in allt))
json.dump({'t1':len(t1),'t2':len(t2)},open('_r263/m1_tbl.json','w'))
