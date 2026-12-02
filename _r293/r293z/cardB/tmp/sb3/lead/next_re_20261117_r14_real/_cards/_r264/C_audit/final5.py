import pickle,pefile,struct,re,json,bisect
from collections import Counter,defaultdict
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe'); base=p.OPTIONAL_HEADER.ImageBase
va2i={v:i for i,(v,b,t) in enumerate(ins)}
st=[0]
for i in range(1,len(ins)):
    if ins[i-1][2].strip().startswith(('ret','int3','hlt')):
        j=i
        while j<len(ins) and ins[j][2].strip().startswith(('nop','int3','hlt')): j+=1
        if j<len(ins): st.append(j)
st=sorted(set(st)); fof=lambda i: ins[st[bisect.bisect_right(st,i)-1]][0]
M=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/main252.json'))
kinds={a:k for k in M for a in M[k]}; S=set(kinds)
print("=== A. pointer-walk loop ranges vs slot set ===")
loops=[('0x4a88c0 loop', 0x8a0360,0x18,0x8a03d8),('0x758b70 loop',0xb45a90,0x4,0xb45ad0),
       ('0x59640a loop',0xabe328,0x8,0xabe368)]
for nm,start,step,end in loops:
    touched=[]
    a=start
    while a<end:
        for d in range(0,step,4):
            if (a+d) in S: touched.append(a+d)
        a+=step
    print("%s [%08x,%08x) step %d touches slots: %d %s"%(nm,start,end,step,len(touched),[('%08x'%x,kinds[x]) for x in touched[:6]]))
print("=== B. third pi/180 reader for a sample copy ===")
raw=open('ra2bench/gamemd.exe','rb').read(); pat=struct.pack('<d',0.017453292519943295)
cop=set(); i=raw.find(pat)
while i!=-1:
    for s in p.sections:
        if s.PointerToRawData<=i<s.PointerToRawData+s.SizeOfRawData: cop.add(base+s.VirtualAddress+(i-s.PointerToRawData));break
    i=raw.find(pat,i+1)
for a in (0x7e1700,0x7e1758):
    r=[('%08x'%v,'%08x'%fof(vi),t) for vi,(v,b,t) in enumerate(ins) if 'ds:0x%x'%a in t.strip()]
    print("copy %08x refs=%d"%(a,len(r)),r)
print("=== C. 0x5a0d8a jmp context (is it a function boundary?) ===")
for va in (0x5a0d7e,0x5a0d86,0x5a0d8a,0x5a0d8c,0x5a0d90):
    if va in va2i:
        i=va2i[va]
        for k in range(4): print("  %08x %s"%(ins[i+k][0],ins[i+k][2]))
        print()
print("=== D. are the 252 shape func starts in the startup table (.data dwords)? ===")
data=p.get_data(0x812000,p.sections[2].SizeOfRawData)
words=set()
for off in range(0,len(data)-3,4):
    w=struct.unpack('<I',data[off:off+4])[0]
    words.add(w)
starts={ins[s-5][0] for s in [i for i,(v,b,t) in enumerate(ins) if t.strip()=='call   0x4cad50' and tuple(ins[i+k][2].split(None,1)[0] for k in range(-5,7))==('nop','fld','fsub','sub','fstp','call','fmul','add','fmul','call','mov','ret')]}
print("shape starts in .data dword set: %d/%d"%(len(starts&words),len(starts)))
print("sample of hits:",[('%08x'%x) for x in sorted(starts&words)[:4]])
print("=== E. negative controls ===")
for a in (0x87e28c,0xb78124,0x87e284):
    print("  slot %08x in set? %s ; kind %s"%(a,a in S,kinds.get(a)))
print("  pi/180 exact 254 copies; near-value 0.0174532925 in file: %d"%raw.count(struct.pack('<d',0.0174532925)))
print("  sqrt-table length check: entry8191/8192 seam:",struct.unpack('<4I',p.get_data(0x8650bc-base+8191*4,16)))
