import pickle,pefile,struct,math,json
from collections import Counter
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe'); base=p.OPTIONAL_HEADER.ImageBase
def rd(va,n): return p.get_data(va-base,n)
va2i={v:i for i,(v,b,t) in enumerate(ins)}
def dump(va,n,label=''):
    print("--- %s %08x ---"%(label,va)); i=va2i[va]
    for k in range(n): print("%08x %s"%(ins[i+k][0],ins[i+k][2]))
print("=== 0x4cac40 body ==="); dump(0x4cac40,60)
print("=== 0x403ce0 record ==="); dump(0x403ce0,14)
print("=== get_data checks (BSS region) ===")
for a in (0x87e190,0x87e1a8,0x87e1a0,0x87e288,0xb78120):
    d=rd(a,8); print("%08x len=%d hex=%s"%(a,len(d),d.hex()))
print("=== sqrt table 0x8650bc ===")
tbl=rd(0x8650bc,8192*4); print("bytes",len(tbl),"raw16",rd(0x8650bc,16).hex())
f=struct.unpack('<8192f',tbl)
vals=struct.unpack('<8192f',b''.join(struct.pack('<I',0x3f800000+i) for i in range(8192)))
eA=max(abs(f[i]-math.sqrt(1+i/8192)) for i in range(8192))
eB=max(abs(vals[i]-math.sqrt(1+i/8192)) for i in range(8192))
print("maxerrA(float table) = %.4e ; maxerrB(int-pattern) = %.4e"%(eA,eB))
print("tbl[0..3]",["%.9g"%x for x in f[:4]],"tbl[-1]","%.9g"%f[-1])
print("sqrt(2*65536)=%.6f ; 256*sqrt2=%.6f"%(math.sqrt(2*65536),256*math.sqrt(2)))
print("=== slot refs sample (A of first record) ===")
refs=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/slot_refs.json'))
for a in ('0087e190','0087e1a8','0087e1a0','0087e288'):
    print(a, [("%08x"%r[0],r[1],r[2],r[3]) for r in refs.get(a,[])])
