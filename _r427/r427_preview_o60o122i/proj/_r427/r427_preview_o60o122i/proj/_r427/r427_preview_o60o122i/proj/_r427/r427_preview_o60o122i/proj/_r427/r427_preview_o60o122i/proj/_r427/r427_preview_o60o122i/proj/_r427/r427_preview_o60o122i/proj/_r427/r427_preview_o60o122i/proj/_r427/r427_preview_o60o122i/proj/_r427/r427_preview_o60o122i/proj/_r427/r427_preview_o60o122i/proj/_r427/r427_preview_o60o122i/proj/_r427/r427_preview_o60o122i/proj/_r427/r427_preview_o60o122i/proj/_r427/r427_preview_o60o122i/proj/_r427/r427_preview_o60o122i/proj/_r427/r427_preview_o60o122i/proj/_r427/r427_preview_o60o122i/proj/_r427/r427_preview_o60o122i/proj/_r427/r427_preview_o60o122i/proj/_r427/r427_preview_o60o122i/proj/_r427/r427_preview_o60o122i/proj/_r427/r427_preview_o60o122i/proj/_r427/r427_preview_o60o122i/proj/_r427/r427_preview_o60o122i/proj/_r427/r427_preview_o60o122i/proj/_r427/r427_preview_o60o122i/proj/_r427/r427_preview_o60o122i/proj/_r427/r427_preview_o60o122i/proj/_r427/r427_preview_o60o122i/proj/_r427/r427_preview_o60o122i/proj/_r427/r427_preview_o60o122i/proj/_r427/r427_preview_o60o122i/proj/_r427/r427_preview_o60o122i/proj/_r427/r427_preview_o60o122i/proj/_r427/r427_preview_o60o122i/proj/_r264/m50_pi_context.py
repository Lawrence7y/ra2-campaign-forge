import json,re,struct,collections,bisect,pefile
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True);IB=pe.OPTIONAL_HEADER.ImageBase;data=pe.__data__
secs=[(s.Name.rstrip(b'\0').decode(),IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def rd(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+vs:
            o=pr+(va-rva);return data[o:o+n]
def D(va): return struct.unpack('<d',rd(va,8))[0]
TX=secs[0];TBASE,TVS,TPR,TRS=TX[1],TX[2],TX[3],TX[4]
raw=data[TPR:TPR+TRS];N=len(raw)
ins=[]
for ln in open('/tmp/text_r264_a.txt',errors='replace'):
    m=re.match(r'^  ([0-9a-f]{6,8}):\t([0-9a-f ]{2,40}?)\s+\t(.*)$',ln)
    if m: ins.append((int(m.group(1),16),m.group(3).strip()))
ins.sort();A=[a for a,_ in ins]
def mnem(t): return t.split()[0] if t else ''
fs=set()
for i in range(len(ins)-1):
    if mnem(ins[i][1]) in ('ret','int3'):
        j=i+1
        while j<len(ins) and mnem(ins[j][1]) in ('nop','int3'): j+=1
        if j<len(ins): fs.add(ins[j][0])
fsl=sorted(fs)
def func_of(a):
    k=bisect.bisect_right(fsl,a)-1
    return fsl[k] if k>=0 else None
PI=0.017453292519943295
patb=struct.pack('<d',PI)
copies=[]
for nm,rva,vs,pr,rs in secs:
    blob=data[pr:pr+rs]
    i=blob.find(patb)
    while i>=0:
        copies.append((nm,rva+i));i=blob.find(patb,i+1)
print('pi copies total',len(copies))
# who reads each copy
readmap=collections.defaultdict(list)
for a,t in ins:
    for h in re.findall(r'ds:0x([0-9a-f]{6,8})',t):
        g=int(h,16)
        if g in {v for _,v in copies}: readmap[g].append((a,t))
print('copies read by >=1 insn:',len(readmap),'/',len(copies))
unread=[a for nm,a in copies if a not in readmap]
print('unread copies:',['%08x'%x for x in unread])
for x in unread:
    print('  %08x bytes=%s section=%s'%(x,rd(x,8).hex(),[nm for nm,rva,vs,pr,rs in secs if rva<=x<rva+vs]))
# neighborhood of the two unread copies: what surrounds them
for x in unread:
    print('--- context around %08x (16 dwords)'%x)
    for k in range(-4,8):
        va=x+8*k
        try:
            print('   %08x dbl=%-22r u32=%08x'%(va,D(va),struct.unpack('<I',rd(va,4))[0]))
        except Exception as e: print('   %08x err'%va)
# any read of unread copies via fp ops only (fld/fmul) - recheck with full opcode text
allread={a for a in []}
for nm,a in copies:
    hits=[(x,t) for x,t in ins if '0x%x'%a in t and 'ds:0x%x'%a in t]
    if not hits: print('copy %08x has zero textual reference'%a)
