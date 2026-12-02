import pickle,pefile,struct,re,json,bisect
from collections import Counter,defaultdict
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe'); base=p.OPTIONAL_HEADER.ImageBase
va2i={v:i for i,(v,b,t) in enumerate(ins)}
def data_at(rva,n):
    off=None
    for s in p.sections:
        if s.VirtualAddress<=rva<s.VirtualAddress+s.SizeOfRawData:
            off=s.PointerToRawData+(rva-s.VirtualAddress); return p.__data__[off:off+n]
    return b''
print("=== 1. normalized shape identity (252) ===")
main=[]
for s in [i for i,(v,b,t) in enumerate(ins) if t.strip()=='call   0x4cad50']:
    if tuple(ins[s+k][2].split(None,1)[0] for k in range(-5,7))==('nop','fld','fsub','sub','fstp','call','fmul','add','fmul','call','mov','ret'): main.append(s)
def norm(t):
    t=re.sub(r'0x[0-9a-f]{5,8}','#A',t.strip())
    return t
shapes=Counter(' | '.join(norm(ins[s+k][2]) for k in range(-5,7)) for s in main)
print("distinct normalized shapes:",len(shapes))
for k,n in shapes.items(): print(n,"->",k)
print("=== 2. shape starts inside .data dword pool / startup table ===")
data=p.get_data(p.sections[2].VirtualAddress,p.sections[2].SizeOfRawData)
words={struct.unpack('<I',data[o:o+4])[0] for o in range(0,len(data)-3,4)}
starts={ins[s-5][0] for s in main}
print(".data dwords=%d ; shape starts in it: %d/%d"%(len(words),len(starts&words),len(starts)))
print("=== 3. do the 3 double-site funcs have any call target strictly inside? ===")
callt=set()
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if ts.startswith('call'):
        m=re.search(r'0x([0-9a-f]{5,8})$',ts)
        if m: callt.add(int(m.group(1),16))
for f,a,b2 in ((0x4b6040,0x4b60df,0x4b6133),(0x5a08d0,0x5a0afa,0x5a0eb6),(0x6629e6,0x662b1e,0x662d22)):
    inner=sorted(c for c in callt if f<c<=b2)
    # function end: first ret after site b2
    i=va2i[b2]; end=None
    while i<len(ins):
        if ins[i][2].strip().startswith('ret'): end=ins[i][0];break
        i+=1
    print("func %08x sites %08x..%08x end=%s inner call targets=%s"%(f,a,b2,('%08x'%end) if end else None,[('%08x'%c) for c in inner]))
print("=== 4. 0x5a1038 / 0x662cac reachability ===")
for t in (0x5a1038,0x662cac):
    src=[('%08x'%v,ins[i][2].strip()) for i,(v,b,tx) in enumerate(ins) if re.search(r'0x%x\b'%t,tx.strip()) and ('jmp' in tx.strip().split(None,1)[0] or tx.strip().startswith('call'))]
    print(" target %08x incoming=%s"%(t,src))
print("=== 5. W/A/B/C slot sample table for report ===")
M=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/main252.json'))
for i in range(3):
    print("  rec%d A=%08x B=%08x C=%08x W=%08x"%(i,M['A'][i],M['B'][i],M['C'][i],M['W'][i]))
print("  last A=%08x B=%08x C=%08x W=%08x"%(M['A'][-1],M['B'][-1],M['C'][-1],M['W'][-1]))
print("  W strictly increasing:",M['W']==sorted(M['W']),"uniq",len(set(M['W'])))
print("  all slots in .data [00812000,%08x):"%0xb79be4,all(0x812000<=x<0xb79be4 for k in M for x in M[k]))
print("=== 6. C value arithmetic for 0x403ce0 ===")
import math
print("  256.0**2 =",256.0**2," *2 =",131072," sqrt = %.7f"%math.sqrt(131072))
print("=== 7. sqrt table seam evidence (entry 8191,8192,16383) ===")
raw=data_at(0x8650bc-base,16384*4) if False else p.get_data(0x8650bc-base,16384*4)
r=struct.unpack('<16384I',raw)
for i in (0,1,2,4095,8191,8192,8193,16383):
    print("   i=%5d raw=%8d 1+raw/2^23=%.9f sqrt(1+i/8192)=%.9f sqrt(2*(1+(i-8192)/8192))=%.9f"%(i,r[i],1+r[i]/2**23,math.sqrt(1+i/8192),math.sqrt(2*(1+(i-8192)/8192)) if i>=8192 else float('nan')))
print("=== 8. pi/180 tail: are 252 record copies consecutive? ===")
rawf=open('ra2bench/gamemd.exe','rb').read(); pat=struct.pack('<d',0.017453292519943295)
cop=[];i=rawf.find(pat)
while i!=-1:
    for s in p.sections:
        if s.PointerToRawData<=i<s.PointerToRawData+s.SizeOfRawData: cop.append(base+s.VirtualAddress+(i-s.PointerToRawData));break
    i=rawf.find(pat,i+1)
print("  first5",["%08x"%x for x in cop[:5]],"last5",["%08x"%x for x in cop[-5:]])
gaps=Counter(cop[j+1]-cop[j] for j in range(len(cop)-1))
print("  gap hist:",dict(gaps))
