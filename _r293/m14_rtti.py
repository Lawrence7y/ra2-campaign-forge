# R293 m14: RTTI of the object whose vtable holds the LOADING/SAVING GAME entry points
import sys,struct
sys.path.insert(0,'_r293')
import lib293 as L
c=L.Corpus(); S=L.Strings()
P=F=0
def chk(n,cond,ex=''):
    global P,F
    if cond: P+=1; print('PASS %-58s %s'%(n,ex))
    else: F+=1; print('FAIL %-58s %s'%(n,ex))
def d32(va,n=7): return list(struct.unpack_from('<%dI'%n,S.data,S.off(va)))

print('== vtable scan around 0x7ed2e4 ==')
for k in range(-2,8):
    va=0x7ed2e4+4*k
    v=d32(va,1)[0]
    mark='code' if 0x401000<=v<0x7e0390 else ''
    print('  %+d 0x%x: 0x%08x %s'%(k,va,v,mark))
col=d32(0x7ed2e0,1)[0]
chk('V1 vftable[-1] at 0x7ed2e0 is the CompleteObjectLocator 0x8053b8', col==0x8053b8, hex(col))
f=d32(0x8053b8,5)
print('COL fields:',[hex(x) for x in f])
chk('V2 COL is the MSVC x64/x86 variant with 5 fields (value@0=0, value@0x0c=TypeDescriptor)',
    f[0]==0 and f[3]==0x829e80, str([hex(x) for x in f]))
td=0x829e80
name_bytes=S.data[S.off(td):S.off(td)+48]
print('TypeDescriptor raw:',name_bytes)
chk('V3 TypeDescriptor name is .?AVLoadOptionsClass@@',
    name_bytes[8:].split(b'\x00')[0]==b'.?AVLoadOptionsClass@@',
    repr(name_bytes[8:].split(b'\x00')[0]))
chd=f[4]
f2=d32(chd,4)
print('ClassHierarchyDescriptor 0x%x:'%chd,[hex(x) for x in f2])
chk('V4 ClassHierarchyDescriptor signature==0, attributes==0, numBaseClasses==1, pBaseClassArray==0x8053a0',
    f2==[0,0,1,0x8053a0], str([hex(x) for x in f2]))
bca=d32(f2[3],1)[0]
print('BaseClassArray[0] = 0x%x'%bca)
bcd=d32(bca,6)
print('BaseClassDescriptor 0x%x:'%bca,[hex(x) for x in bcd])
chk('V5 BaseClassDescriptor pTypeDescriptor == 0x829e80 (the class itself, no bases)',
    bcd[0]==td, hex(bcd[0]))
chk('V6 BaseClassDescriptor numContainedBases == 0 and mdisp == -1 (single-inheritance root)',
    bcd[3]==0xffffffff and bcd[2]==0, str([hex(x) for x in bcd[2:5]]))

print()
print('== the four entry points sitting in this vtable ==')
slots={0:0x55a0d0,1:0x559d60,2:0x559e40,3:0x559eb0,4:0x559ed0,5:0x55a050,6:0x55a070}
for k,v in slots.items():
    callers=c.callers(v)
    print('  slot %d 0x%x callers=%s'%(k,v,[hex(x) for x in callers]))
chk('V7 slot1 0x559d60 and slot2 0x559e40 have no direct callers (pure virtual dispatch)',
    c.callers(0x559d60)==[] and c.callers(0x559e40)==[])
chk('V8 slot4 0x559ed0 has no direct callers either', c.callers(0x559ed0)==[])
chk('V9 the three dialog bodies call the LOADING/SAVING GAME functions respectively',
    c.at(0x559dc5)[3]=='0x67e440' and c.at(0x559e85)[3]=='0x67cef0')
chk('V10 the four vtable slots are the only refs to those addresses as dwords',
    all(sum(1 for i in range(len(S.data)) if S.data.startswith(struct.pack('<I',v),i))==1 for v in slots.values()))
print('\nTOTAL PASS=%d FAIL=%d'%(P,F))
