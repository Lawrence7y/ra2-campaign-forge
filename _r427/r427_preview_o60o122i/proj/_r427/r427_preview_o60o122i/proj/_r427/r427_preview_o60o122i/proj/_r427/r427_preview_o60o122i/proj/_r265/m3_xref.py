import struct, pefile, re, collections, bisect
EXE='../ra2bench/gamemd.exe'
pe=pefile.PE(EXE, fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase; data=pe.__data__
secs=[(s.Name.rstrip(b'\0').decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TXT=secs[0]; TBASE,TVS,TPR,TRS=TXT[1],TXT[2],TXT[3],TXT[4]
raw=data[TPR:TPR+TRS]
T13=[0x87e180,0x87e250,0x87e1b8]+[0x87e28c+4*i for i in range(11)]
T13s=sorted(T13)
loc={t:[] for t in T13}
for t in T13:
    pat=struct.pack('<I',t)
    i=0
    while True:
        i=raw.find(pat,i)
        if i<0: break
        loc[t].append(TBASE+i); i+=1
print('== immediate-value occurrences in .text (file bytes) ==')
for t in T13:
    print('%08x  n=%d  %s'%(t,len(loc[t]),' '.join('%08x'%a for a in loc[t][:12])))
# also loosely: any 4-byte window in text whose value is within [0x87e180,0x87e2c0)
hits={}
for i in range(0,len(raw)-3):
    v=struct.unpack_from('<I',raw,i)[0]
    if 0x87e180<=v<=0x87e2c0:
        hits.setdefault(v,[]).append(TBASE+i)
print('== range 0x87e180..0x87e2c0 windows ==', sum(len(v) for v in hits.values()))
for v in sorted(hits): print('  %08x n=%d %s'%(v,len(hits[v]),' '.join('%08x'%a for a in hits[v][:8])))
