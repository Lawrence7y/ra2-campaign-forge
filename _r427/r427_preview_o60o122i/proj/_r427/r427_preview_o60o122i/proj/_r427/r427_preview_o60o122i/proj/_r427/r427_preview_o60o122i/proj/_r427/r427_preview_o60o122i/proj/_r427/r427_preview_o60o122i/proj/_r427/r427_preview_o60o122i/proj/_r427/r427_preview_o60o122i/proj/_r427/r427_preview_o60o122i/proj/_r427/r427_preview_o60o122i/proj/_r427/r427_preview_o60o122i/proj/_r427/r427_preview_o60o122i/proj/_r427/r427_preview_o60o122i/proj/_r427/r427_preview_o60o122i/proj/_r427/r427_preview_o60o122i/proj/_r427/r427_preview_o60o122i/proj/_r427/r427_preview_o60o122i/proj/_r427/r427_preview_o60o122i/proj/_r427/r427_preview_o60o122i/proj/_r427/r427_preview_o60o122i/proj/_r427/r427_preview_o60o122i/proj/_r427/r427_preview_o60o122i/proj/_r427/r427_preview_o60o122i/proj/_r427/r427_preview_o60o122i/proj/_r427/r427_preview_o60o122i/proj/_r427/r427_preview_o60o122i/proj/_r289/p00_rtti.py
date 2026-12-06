import pefile,struct,hashlib,sys
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE, fast_load=True)
IB=pe.OPTIONAL_HEADER.ImageBase
data=open(PE,'rb').read()
secs=[(s.Name.decode().strip('\x00'), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def va2off(va):
    for n,va0,vs,pr,rs in secs:
        if va0<=va<va0+vs: return pr+(va-va0)
    return None
def rd(va,n):
    o=va2off(va)
    return data[o:o+n] if o is not None else None
def d32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if b and len(b)==4 else None
ok=0;bad=0
def chk(name,cond,extra=''):
    global ok,bad
    if cond: ok+=1; print('PASS',name,extra)
    else: bad+=1; print('FAIL',name,extra)
def typename(vt):
    col=d32(vt-4)
    if not col: return None,None
    td=d32(col+0xc)
    if not td: return None,col
    nm=rd(td+8,256)
    nm=nm.split(b'\x00')[0].decode('latin1') if nm else None
    return nm,col
print('ImageBase',hex(IB),'sections',[(n,hex(a),hex(v)) for n,a,v,_,_ in secs])
chk('imagebase_400000', IB==0x400000)
for vt in (0x7e9e24,0x7e9e44):
    nm,col=typename(vt)
    print('vt',hex(vt),'COL',hex(col) if col else None,'name',nm)
    chk('rtti_%08x'%vt, bool(nm) and nm.startswith('.?A'))
    if col:
        sig=d32(col); off=d32(col+4); cd=d32(col+8); selfp=d32(col+0x14)
        print('  sig',hex(sig),"mdisp",off,"cd",cd,'self',hex(selfp or 0))
        chk('col_self', selfp==col, '%08x vs %08x'%(selfp or 0,col))
        chk('col_sig', sig in (0,1), str(sig))
# vtable entries first 8 slots
for vt in (0x7e9e24,0x7e9e44):
    ents=[d32(vt+4*i) for i in range(8)]
    print('  slots',hex(vt),[hex(e) if e else None for e in ents])
# window 0xa8eb40..0xa8eba0 raw bytes
w=rd(0xa8eb40,0x60)
print('window bytes', w.hex())
chk('window_len', len(w)==0x60)
# 0xa8eb7c / 0xa8ed6b raw initial bytes
for va in (0xa8eb7c,0xa8ed6b):
    b=rd(va,1)
    print('init',hex(va),b.hex() if b else None, b[0] if b else None)
print('---')
print('TOTAL',ok+bad,'PASS',ok,'FAIL',bad)
sys.exit(0 if bad==0 else 1)
