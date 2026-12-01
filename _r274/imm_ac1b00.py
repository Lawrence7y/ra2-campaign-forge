import pefile,struct
d=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
txt=pe.sections[0]; va=ib+txt.VirtualAddress; seg=d[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]
pat=bytes.fromhex('b9001bac00')   # mov ecx, 0xac1b00
sites=[]
i=0
while True:
    i=seg.find(pat,i)
    if i<0: break
    sites.append(i); i+=1
print('mov ecx,0xac1b00 sites in .text: %d'%len(sites))
print('  VAs',[hex(va+x) for x in sites])
print()
print('=== all 13 aligned "hits" are exactly {site-2, site-3} windows of those movs? ===')
hits=[i for i in range(0,len(seg)-3) if 0xb93000<=struct.unpack_from('<I',seg,i)[0]<0xb95718 and i%4==0]
print('  aligned hits %d'%len(hits))
covered=[]
for h in hits:
    src=[s for s in sites if h in (s-2,s-3)]
    covered.append((hex(va+h), [hex(va+s) for s in src]))
for c in covered: print('   ',c)
print('  hits explainable by mov ecx,0xac1b00: %d / %d'%(sum(1 for _,s in covered if s),len(hits)))
print()
print('=== also check byte-exact (unaligned) 59 hits: are they all windows of mov ecx,imm32 with imm in .text? ===')
un=[i for i in range(0,len(seg)-3) if 0xb93000<=struct.unpack_from('<I',seg,i)[0]<0xb95718]
import collections
c=collections.Counter()
for h in un:
    b2=seg[h+2]
    c[b2]+=1
print('  byte at offset +2 histogram:',dict((hex(k),v) for k,v in c.most_common(8)))
