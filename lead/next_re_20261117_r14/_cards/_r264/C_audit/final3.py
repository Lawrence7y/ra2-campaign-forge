import pickle,pefile,struct,re,json,bisect,math
from collections import Counter,defaultdict
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe'); base=p.OPTIONAL_HEADER.ImageBase
def rd(va,n): return p.get_data(va-base,n)
va2i={v:i for i,(v,b,t) in enumerate(ins)}
print("=== ITEM4: table length via index math ===")
raw=rd(0x8650bc,16384*4)
r=struct.unpack('<16384I',raw)
lo=max(abs((1+r[i]/2**23)-math.sqrt(1+i/8192)) for i in range(8192))
hi=max(abs((1+r[8192+j]/2**23)-math.sqrt(2*(1+j/8192))) for j in range(8192))
hi_alt=max(abs((1+r[8192+j]/2**23)-math.sqrt(1+(8192+j)/8192)) for j in range(8192))
print("entries read=16384 bytes=%d"%len(raw))
print("low half  i in [0,8192):    maxerr 1+raw/2^23 vs sqrt(1+i/8192)        = %.4e"%lo)
print("high half i in [8192,16384):maxerr vs sqrt(2*(1+j/8192))               = %.4e"%hi)
print("high half vs sqrt(1+(i)/8192) (card formula)                            = %.4e"%hi_alt)
print("table[0]=%d table[1]=%d table[8191]=%d table[8192]=%d table[16383]=%d"%(r[0],r[1],r[8191],r[8192],r[16383]))
print("float view table[8192]=%.9g (sqrt2=%.9g)"%(struct.unpack('<f',struct.pack('<I',r[8192]))[0],math.sqrt(2)))
print("just past table (0x8650bc+65536):",struct.unpack('<4I',rd(0x8650bc+65536,16)))
print("=== ITEM4: constants used by C gens ===")
for a,k in ((0x7e1700,'pi180copy0'),(0x7e1728,'Bmul'),(0x7e1730,'Amul'),(0x7e1708,'2.0'),(0x7e1710,'256.0'),(0x7e1738,'0.5'),(0x7e4900,'-1.0')):
    print("  %08x %-10s = %.17g"%(a,k,struct.unpack('<d',rd(a,8))[0]))
print("=== ITEM5: who writes ctrl word 0x822d80 ===")
w=[]
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if '0x822d80' not in ts and 'ds:0x822d' not in ts: continue
    if ts.split(None,1)[0].startswith('mov') and re.search(r'(mov\s+(DWORD PTR )?ds:0x822d80|mov\s+DWORD PTR ds:0x822d80)',ts): w.append(('W','%08x'%v,ts))
print("refs to 0x822d80 total:",sum(1 for i,(v,b,t) in enumerate(ins) if '0x822d80' in t.strip()))
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if '0x822d80' in ts: print("   %08x %s"%(v,ts))
print("byte-level: does any instruction encode 0x822d80 as a write target with other cw values? search raw imm writes:")
text0=p.sections[0].PointerToRawData; tlen=p.sections[0].Misc_VirtualSize
tb=p.get_data(0x1000,p.sections[0].SizeOfRawData)
pat=struct.pack('<I',0x822d80)
occ=[];i=tb.find(pat)
while i!=-1: occ.append(0x401000+i); i=tb.find(pat,i+1)
print("imm32 occurrences of 0x822d80 in .text:",len(occ),[('%08x'%x) for x in occ][:20])
print("=== ITEM5: other candidates used with fldcw (sanity of method) ===")
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if ts.startswith('fldcw'):
        print("   fldcw at %08x : %s"%(v,ts))
        if i>3:
            pass
print("count fldcw:",sum(1 for i,(v,b,t) in enumerate(ins) if t.strip().startswith('fldcw')))
print("=== ITEM4: region of 0x5a08d0 / 0x6629e6 double-site funcs ===")
def dump(va,n):
    i=va2i[va]
    for k in range(n): print("%08x %s"%(ins[i+k][0],ins[i+k][2]))
print("-- around 0x5a0d80"); dump(0x5a0d7e,12)
print("-- 0x5a1038"); dump(0x5a1030,8)
print("-- around 0x662ca0"); dump(0x662ca0,10)
print("-- 0x662d70"); dump(0x662d6e,8)
