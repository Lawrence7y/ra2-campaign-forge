import pickle,pefile,struct,re,bisect,json,math
from collections import defaultdict,Counter
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe',fast_load=True); base=p.OPTIONAL_HEADER.ImageBase
def rd(va,n): return p.get_data(va-base,n)
va2i={v:i for i,(v,b,t) in enumerate(ins)}
def dump(va,n=40,label=''):
    print("--- %s %08x ---"%(label,va))
    i=va2i.get(va,0)
    for k in range(n):
        if i+k>=len(ins): break
        print("%08x %s"%(ins[i+k][0],ins[i+k][2]))
print("=== it2: check 252 main sites are whole functions ===")
sites=[i for i,(v,b,t) in enumerate(ins) if t.strip()=='call   0x4cad50']
main=[]
for s in sites:
    seq=tuple(ins[s+k][2].split(None,1)[0] for k in range(-5,7))
    if seq==('nop','fld','fsub','sub','fstp','call','fmul','add','fmul','call','mov','ret'): main.append(s)
print("main",len(main))
prevterm=Counter(ins[s-6][2].split(None,1)[0] for s in main)
print("instr before nop-pad:",dict(prevterm))
A=[];B=[];C=[];W=[]
for s in main:
    op=lambda k: ins[s+k][2].split(None,1)[1]
    A.append(int(op(-4).split('ds:')[1],16)); B.append(int(op(-3).split('ds:')[1],16))
    C.append(int(op(1).split('ds:')[1],16)); W.append(int(op(5).split('ds:')[1].split(',')[0],16))
sec=lambda a:[s.Name.decode().rstrip('\0') for s in p.sections if s.VirtualAddress+base<=a<s.VirtualAddress+base+s.Misc_VirtualSize][0]
print("all W in .data:",all(sec(w)=='.data' for w in W), "uniq",len(set(W)),"inc",W==sorted(W),"min %08x max %08x"%(min(W),max(W)))
print("A/B/C sections:",Counter(sec(x) for x in A),Counter(sec(x) for x in B),Counter(sec(x) for x in C))
print("A vals first3:",["%.17g"%struct.unpack('<d',rd(a,8))[0] for a in A[:3]])
print("B vals first3:",["%.17g"%struct.unpack('<d',rd(b,8))[0] for b in B[:3]])
print("C vals first3:",["%.17g"%struct.unpack('<d',rd(c,8))[0] for c in C[:3]])
json.dump({"A":A,"B":B,"C":C,"W":W},open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/main252.json','w'))
print("=== it2: 0x403ce0 record ===")
dump(0x403ce0,16,'403ce0')
print("=== it4: 0x4cac40 body ===")
dump(0x4cac40,70,'4cac40')
print("=== it4 table 0x8650bc, 8192 floats ===")
tbl=rd(0x8650bc,8192*4)
print("bytes",len(tbl))
f1=struct.unpack('<8192f',tbl)
d1=[0x3f800000+d for d in range(0,8192,1)]
vals=struct.unpack('<8192f',b''.join(struct.pack('<I',0x3f800000+i) for i in range(8192)))
errA=max(abs(f1[i]-math.sqrt(1+i/8192)) for i in range(8192))
errB=max(abs(vals[i]-math.sqrt(1+i/8192)) for i in range(8192))
print("maxerr float-table vs sqrt(1+i/8192) = %.3e"%errA)
print("maxerr intpattern(1+raw/2^23) = %.3e"%errB)
print("first4 tbl:",["%.9g"%x for x in f1[:4]],"last:",["%.9g"%x for x in f1[-3:]])
print("sqrt(2*256^2)=%.10f"%(math.sqrt(2*256*256)))
raw=p.get_data(0x8650bc-base,16).hex(); print("tbl raw first16",raw)
