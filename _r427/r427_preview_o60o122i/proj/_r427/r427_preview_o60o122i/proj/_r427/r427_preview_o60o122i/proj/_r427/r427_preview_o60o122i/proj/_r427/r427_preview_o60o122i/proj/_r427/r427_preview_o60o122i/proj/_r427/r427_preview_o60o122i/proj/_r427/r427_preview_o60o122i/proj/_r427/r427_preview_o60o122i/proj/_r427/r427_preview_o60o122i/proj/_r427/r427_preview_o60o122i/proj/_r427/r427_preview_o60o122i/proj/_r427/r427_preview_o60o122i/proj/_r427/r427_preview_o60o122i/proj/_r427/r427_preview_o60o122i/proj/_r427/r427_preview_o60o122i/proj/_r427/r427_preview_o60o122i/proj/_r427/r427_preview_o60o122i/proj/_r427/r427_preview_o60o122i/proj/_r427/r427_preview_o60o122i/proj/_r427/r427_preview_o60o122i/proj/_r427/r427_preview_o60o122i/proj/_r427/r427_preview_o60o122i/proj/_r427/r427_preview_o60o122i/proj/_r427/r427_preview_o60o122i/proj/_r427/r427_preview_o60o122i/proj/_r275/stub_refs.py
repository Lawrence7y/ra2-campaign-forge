import struct,sys,re,collections
sys.path.insert(0,'_r275')
from common import B
lo,hi=0x497000,0x497000+0x2718
def find(val,name):
    pat=struct.pack('<I',val); out=[]; s=lo
    while True:
        j=B.find(pat,s,hi)
        if j<0: break
        out.append(j); s=j+1
    print('%-34s %08x -> %d at %s'%(name,val,len(out),[hex(x) for x in out[:8]]))
    return out
find(0x497d68,'abs fileoff of xyr.dll')
find(0x497d68-0x497000,'rel .detour base 0x497000')
find(0x497d68-(0x497040-0xb93040)-0xb93040+0x497040 if False else 0x497d68-0x497000-0x40,'rel payload base 0x497040')
find(0xb93d68,'VA 0xb93d68 (RVA base 0xb93000)')
# scan for 20-byte descriptors allowing RVA base 0x497040
p=0x497040
hits=[]
for i in range(p,p+0x2700-20,4):
    o,t,f,n,ft=struct.unpack_from('<5I',B,i)
    if p<=n<p+0x2718 and re.match(rb'^[A-Za-z0-9_.\-]+\.(dll|DLL)$', B[n:B.find(b'\0',n,n+40)]):
        hits.append((i,o,t,f,n,ft))
print('\ndescriptor records with ABSOLUTE fileoff pointers:',len(hits))
for h in hits[:8]: print('   @%06x orig=%08x ts=%08x fwd=%08x name=%08x ft=%08x'%h)
# also try RVA base 0x497040
hits2=[]
for i in range(p,p+0x2700-20,4):
    o,t,f,n,ft=struct.unpack_from('<5I',B,i)
    for base in (0x497040,0x497000,0xb93000,0x400000):
        nn=base+n
        if p<=nn<p+0x2718 and nn+4<len(B) and re.match(rb'^[A-Za-z0-9_.\-]+\.(dll|DLL)$', B[nn:B.find(b'\0',nn,nn+40)]):
            hits2.append((i,base,o,t,f,n,ft,B[nn:B.find(b'\0',nn,nn+40)].decode()))
print('\ndescriptor records with RVA(base) form:',len(hits2))
for h in hits2[:10]: print('   @%06x base=%08x orig=%08x name_rva=%08x ft=%08x %s'%(h[0],h[1],h[2],h[5],h[6],h[7]))
