import pefile,struct
d=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
txt=pe.sections[0]; tva=ib+txt.VirtualAddress; traw=txt.PointerToRawData; trsz=txt.SizeOfRawData
rd=[s for s in pe.sections if s.Name.decode().rstrip('\0')=='.rdata'][0]
rva0=ib+rd.VirtualAddress; rraw=rd.PointerToRawData; rsz=rd.SizeOfRawData
print('text VA %#x..%#x  rdata VA %#x..%#x'%(tva,tva+trsz,rva0,rva0+rsz))
T=d[traw:traw+trsz]; R=d[rraw:rraw+rsz]
def rd32(va):
    if tva<=va<tva+trsz: o=traw+(va-tva)
    elif rva0<=va<rva0+rsz: o=rraw+(va-rva0)
    else: return None
    return struct.unpack_from('<I',d,o)[0]
# 1) .rdata arrays of .text function pointers (candidate __xc_a..__xc_z / init arrays)
print()
print('=== .rdata runs of 4-byte pointers into .text (>=2 entries) ===')
runs=[]; i=0
while i<rsz-3:
    v=struct.unpack_from('<I',R,i)[0]
    if tva<=v<tva+txt.Misc_VirtualSize and v%4==0:
        j=i; vals=[]
        while j<rsz-3:
            w=struct.unpack_from('<I',R,j)[0]
            if not (tva<=w<tva+txt.Misc_VirtualSize): break
            vals.append(w); j+=4
        if len(vals)>=2: runs.append((rva0+i,vals))
        i=j
    else: i+=4
print('runs:',len(runs))
for a,vals in runs:
    print('  %#010x n=%d %s'%(a,len(vals),[hex(v) for v in vals[:8]]))
# 2) code sites pushing (start,end) pairs then calling: pattern 68 end ; 68 start ; e8
print()
print('=== push imm pairs (end,start) with both in .rdata then call ===')
for k in range(len(T)-12):
    if T[k]==0x68 and T[k+5]==0x68 and T[k+10]==0xe8:
        e=struct.unpack_from('<I',T,k+1)[0]; s=struct.unpack_from('<I',T,k+6)[0]
        if rva0<=s<rva0+rsz and rva0<=e<=rva0+rsz and e>s and (e-s)%4==0:
            rel=struct.unpack_from('<i',T,k+11)[0]; dest=tva+k+15+rel
            print('  site %#010x push end=%#x push start=%#x call=%#x  span=%d entries'%(tva+k,e,s,dest,(e-s)//4))
# 3) raisers: enumerate functions that call the initterm wrapper
