import struct,sys,re
sys.path.insert(0,'_r275')
from common import B
p=0x497040
# hypothesis: RVA = fileoff - 0x497040
for sof,label in ((0x497040,'RVA=off-0x497040'),(0x497000,'RVA=off-0x497000'),(0x400000+0xb93040,'RVA=VA')):
    pass
targets={0x497d68:'xyr.dll',0x497d70:'KERNEL32.dll'}
# try descriptor scan: 20-byte records with OrigThunk,Time,Forward,Name,FirstThunk
found=[]
for i in range(p,p+0x2700-20,4):
    o,t,f,n,ft=struct.unpack_from('<5I',B,i)
    if n<p or n>=p+0x2718: continue
    if B[n:n+1].isalpha():
        name=b''
        j=n
        while j<p+0x2718 and B[j]!=0: name+=B[j:j+1]; j+=1
        if len(name)>=3 and re.match(rb'^[A-Za-z0-9_.\-]+\.(dll|DLL)$',name):
            found.append((i,o,t,f,n,ft,name.decode()))
print('candidate IMAGE_IMPORT_DESCRIPTOR records:',len(found))
for r in found[:12]: print('   desc@%06x origthunk=%08x name_rva=%08x firstthunk=%08x %s'%(r[0],r[1],r[4],r[5],r[6]))
# is there a 0x0 terminator descriptor?
