import struct,pefile
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
for t in (0x7c2cfa,0x7c3746,0x7bea40,0x7bf140,0x7bf0b0,0x7bf190,0x7bf230):
    pat=struct.pack('<I',t)
    hits=[]
    for m in range(len(data)-3):
        if data[m:m+4]==pat: hits.append(m)
    print("0x%08x  file-wide dword occurrences: %d at %s"%(t,len(hits),[hex(h) for h in hits[:8]]))
print()
pe=pefile.PE(P,fast_load=True)
for s in pe.sections:
    print("%-8s VA=%08x raw=%06x size=%06x"%(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+0x400000,s.PointerToRawData,s.SizeOfRawData))
