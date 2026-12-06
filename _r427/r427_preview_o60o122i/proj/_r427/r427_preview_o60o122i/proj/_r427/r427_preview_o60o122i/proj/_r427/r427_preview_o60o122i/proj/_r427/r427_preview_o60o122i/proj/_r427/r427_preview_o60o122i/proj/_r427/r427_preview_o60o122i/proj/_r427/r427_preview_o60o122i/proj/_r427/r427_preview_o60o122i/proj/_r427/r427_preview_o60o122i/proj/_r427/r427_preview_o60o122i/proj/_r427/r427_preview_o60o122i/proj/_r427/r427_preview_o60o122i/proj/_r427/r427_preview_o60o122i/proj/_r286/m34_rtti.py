import pefile, struct
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=open(PE,'rb').read()
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return t[3]+(va-t[1])
def cstr(va):
    o=va2off(va); e=data.find(b'\0',o); return data[o:e].decode('latin1')
def insec(va,nm):
    t=sec_of(va); return t is not None and t[0]==nm
# scan .rdata for MSVC COL: sig==0, off, cdOff, pTypeDesc(.?AV), pClassDesc
found=[]
rd=sec_of(0x7e1000)
for va in range(0x7e1000,0x811000,4):
    try: v0,v1,v2,pd,pcd=struct.unpack('<5I',data[va2off(va):va2off(va)+20])
    except: continue
    if v0!=0: continue
    if not insec(pd,'.rdata'): continue
    s=cstr(pd)
    if not s.startswith('.?AV'): continue
    found.append((va,pd,s))
print('COL found in .rdata: %d'%len(found))
# which COLs have vtable inside 0x7eb960..0x7eba00
print('=== vtable->COL mapping for 0x7eb900..0x7eba40 ===')
colmap={va:(pd,s) for va,pd,s in found}
for vt in range(0x7eb900,0x7eba40,4):
    col=vt-4
    if col in colmap:
        print('  vtable %08x <- COL %08x  %s'%(vt,col,colmap[col][1]))
print('=== search names containing Command/Message/Order ===')
for va,pd,s in found:
    if any(k in s for k in ('Command','Message','Order','Sink','Source')):
        print('  COL %08x %s'%(va,s))
