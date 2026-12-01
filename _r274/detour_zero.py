import pefile,struct
d=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
det=[s for s in pe.sections if s.Name.decode().rstrip('\0')=='.detour'][0]
base=ib+det.VirtualAddress; raw=det.PointerToRawData; vsz=det.Misc_VirtualSize
hdr=struct.unpack_from('<12I',d,raw)
print('清单',[hex(x) for x in hdr],'vsz',hex(vsz))
imp=det.VirtualAddress+hdr[2]
# find xyr descriptor entry and its IAT slot
off=pe.get_offset_from_rva(imp)
ent=struct.unpack_from('<5I',d,off)
ft=ent[4]; print('xyr FT RVA',hex(ft),'slot RVA',hex(ft),'value',hex(struct.unpack_from('<I',d,pe.get_offset_from_rva(ft))[0]))
# count nonzero bytes / zero runs in .detour
seg=d[raw:raw+vsz]
nz=sum(1 for b in seg if b)
print('vsz bytes',vsz,'nonzero',nz,'zero',vsz-nz)
# Zero run census (>=16)
runs=[];i=0
while i<vsz:
    if seg[i]==0:
        j=i
        while j<vsz and seg[j]==0: j+=1
        if j-i>=16: runs.append((i,j-i))
        i=j
    else: i+=1
print('zero-runs >=16:',len(runs),[(hex(base+a),b) for a,b in runs][:20])
# how much of .detour is covered by our known regions: names region 0x0d68..0x25c0, desc 0x25c0..0x2714, header 0..0x148, oft 0x148..0x758, 节表副本 0x228..0x2a0
print('file raw size',hex(det.SizeOfRawData),'tail zero?',all(b==0 for b in d[raw+vsz:raw+det.SizeOfRawData]))
print('bytes 0x758..0xd68 nonzero:',sum(1 for b in seg[0x758:0xd68] if b))
print('bytes 0x2714..0x2718:',seg[0x2714:0x2718].hex())
# 4-byte aligned dword values = 0x80000001 count in .detour
cnt=sum(1 for i in range(0,vsz-3,4) if struct.unpack_from('<I',seg,i)[0]==0x80000001)
print('aligned dword == 0x80000001 in .detour:',cnt)
