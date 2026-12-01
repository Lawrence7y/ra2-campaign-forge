import pefile,struct
# 1) ddraw imports (does it import a payload dll like gamemd does?)
d=open('ra2bench/ddraw.dll','rb').read(); p=pefile.PE(data=d,fast_load=False)
print('ddraw imports:',[(m.dll.decode(),len(m.imports)) for m in p.DIRECTORY_ENTRY_IMPORT])
print('ddraw has Dtr magic:',d.count(b'\x44\x74\x72\x00'),' .detour exact name in sectable:',[s.Name for s in p.sections if s.Name.startswith(b'.detour')])
print()
# 2) byte-identical window between XYR and xwis for the manifest reader
e=open('ra2bench/XYR.dll','rb').read(); q=pefile.PE(data=e,fast_load=False)
f=open('ra2bench/xwis.dll','rb').read(); r=pefile.PE(data=f,fast_load=False)
a=e[q.sections[0].PointerToRawData:q.sections[0].PointerToRawData+q.sections[0].SizeOfRawData]
b=f[r.sections[0].PointerToRawData:r.sections[0].PointerToRawData+r.sections[0].SizeOfRawData]
# find the Dtr compare sequence in both
pat=bytes.fromhex('81790444 747200'.replace(' ',''))
ia=a.find(pat); ib=b.find(pat)
print('Dtr cmp pattern found XYR off %#x VA %#x ; xwis off %#x VA %#x'%(ia,0x10001000+ia,ib,0x10001000+ib))
# measure identical run backwards/forwards from that point
def run(x,y,i,j):
    k=0
    while i-k>0 and j-k>0 and x[i-k-1]==y[j-k-1]: k+=1
    f2=0
    while i+f2<len(x) and j+f2<len(y) and x[i+f2]==y[j+f2]: f2+=1
    return k,f2
bk,fw=run(a,b,ia,ib)
print('  identical backwards %d bytes, forwards %d bytes (total %d)'%(bk,fw,bk+fw))
print('  XYR window start VA %#x end VA %#x'%(0x10001000+ia-bk,0x10001000+ia+fw))
print('  xwis window start VA %#x end VA %#x'%(0x10001000+ib-bk,0x10001000+ib+fw))
print()
# 3) does xwis also have the 0x10025910-equivalent (GetModuleHandleW + section scan)?
print('xwis .text GetModuleHandleW IAT ref sites:')
import collections
slots={}
for m in r.DIRECTORY_ENTRY_IMPORT:
    for im in m.imports: slots[im.address]=(m.dll.decode(), im.name.decode() if im.name else 'ord%d'%im.ordinal)
gmh=[k for k,v in slots.items() if v[1]=='GetModuleHandleW']
print('  GetModuleHandleW slot',[hex(x) for x in gmh])
refs=[]
for i in range(len(b)-6):
    if b[i]==0xff and b[i+1]==0x15 and struct.unpack_from('<I',b,i+2)[0] in gmh: refs.append(0x10001000+i)
print('  ref sites',[hex(x) for x in refs])
print('  XYR GetModuleHandleW ref sites',[hex(0x10001000+i) for i in range(len(a)-6) if a[i]==0xff and a[i+1]==0x15 and struct.unpack_from('<I',a,i+2)[0]==0x1003f0c0])
