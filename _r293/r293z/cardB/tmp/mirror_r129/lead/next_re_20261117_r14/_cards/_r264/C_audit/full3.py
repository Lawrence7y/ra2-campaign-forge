import pickle,pefile,struct,math,json,re
from collections import Counter,defaultdict
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe'); base=p.OPTIONAL_HEADER.ImageBase
def rd(va,n): return p.get_data(va-base,n)
va2i={v:i for i,(v,b,t) in enumerate(ins)}
def dump(va,n,label=''):
    print("--- %s %08x ---"%(label,va)); i=va2i[va]
    for k in range(n): print("%08x %s"%(ins[i+k][0],ins[i+k][2]))
print("=== it4 sqrt table re-eval (mantissa-bit reading) ===")
tbl=rd(0x8650bc,8192*4)
raws=struct.unpack('<8192I',tbl)
e=max(abs((1+raws[i]/2**23)-math.sqrt(1+i/8192)) for i in range(8192))
print("bytes=%d entries=%d  first6=%s"% (len(tbl),len(raws),list(raws[:6])))
print("maxerr(1+raw/2^23 vs sqrt(1+i/8192)) = %.4e"%e)
print("ratio raw/i for i=1,2,3,100,8191:",[raws[i] for i in (1,2,3,100,8191)],"i*512:",[i*512 for i in (1,2,3,100,8191)])
# boundaries of table
pre=struct.unpack('<4I',rd(0x8650bc-16,16)); post=struct.unpack('<4I',rd(0x8650bc+8192*4,16))
print("pre4=%s post4=%s"%(list(pre),list(post)))
print("=== it4 constants 0x7e1710 / 0x7e1708 ===")
print("0x7e1708 =",struct.unpack('<d',rd(0x7e1708,8))[0])
print("0x7e1710 =",struct.unpack('<d',rd(0x7e1710,8))[0])
print("0x7e1738 =",struct.unpack('<d',rd(0x7e1738,8))[0])
print("0x7e1748 =",struct.unpack('<f',rd(0x7e1748,4))[0], rd(0x7e1748,4).hex())
print("0x7e4900 =",struct.unpack('<d',rd(0x7e4900,8))[0])
dump(0x7c8fb0,20,'7c8fb0')
print("=== it4: sqrt(2*256^2) ===")
print("sqrt(2*65536)=%.7f  256*sqrt2=%.7f  sqrt(2*256^2) via pow=%.7f"%(math.sqrt(131072),256*math.sqrt(2),math.pow(131072,0.5)))
print("=== it5 0x7c5f00 ===")
dump(0x7c5f00,30,'7c5f00')
cw=struct.unpack('<I',rd(0x822d80,4))[0]
print("ctrl word 0x822d80 bytes=%s dword=0x%08x"%(rd(0x822d80,4).hex(),cw))
for cc in (cw,0x0E7F,0x027F,0x0A7F,0x1F80,0x1B7F):
    print("  cw=0x%04x bits10-11=%d (RC=%d) bits8-9=%d bits0-5=0x%02x"%(cc,(cc>>10)&3,(cc>>10)&3,(cc>>8)&3,cc&0x3f))
print("=== it6 pi/180 refs ===")
raw=open('ra2bench/gamemd.exe','rb').read()
pat=struct.pack('<d',0.017453292519943295)
offs=[];i=raw.find(pat)
while i!=-1: offs.append(i); i=raw.find(pat,i+1)
def off2va(o):
    for s in p.sections:
        if s.PointerToRawData<=o<s.PointerToRawData+min(s.SizeOfRawData,max(s.Misc_VirtualSize,1)+0x2000): 
            return base+s.VirtualAddress+(o-s.PointerToRawData), s.Name.decode().rstrip('\0')
    return None,None
vas=[off2va(o) for o in offs]
print("hits=%d"%len(vas),"by section",dict(Counter(s for v,s in vas)))
print("0x007f4fb8 present:",any(v==0x7f4fb8 for v,s in vas), "0x00839530 present:",any(v==0x839530 for v,s in vas))
print("dup addresses?",len(set(v for v,s in vas)))
# find reads
addrset={v for v,s in vas}
readre=re.compile(r'ds:0x([0-9a-f]{5,8})')
reads=defaultdict(list)
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if 'ds:0x' not in ts: continue
    for m in readre.finditer(ts):
        a=int(m.group(1),16)
        if a in addrset: reads[a].append((v,ts))
print("consts with >=1 ref:",len(reads),"of",len(addrset))
nref=Counter(len(v) for v in reads.values())
print("refcount hist:",dict(nref))
noref=[a for a in addrset if a not in reads]
print("unreferenced:",["%08x"%a for a in sorted(noref)])
print("most-referenced:",sorted([(len(v),'%08x'%a,v[0][1]) for a,v in reads.items()],reverse=True)[:6])
json.dump({"consts":sorted(addrset),"refs":{'%08x'%a:[[x[0],x[1]] for x in v] for a,v in reads.items()}},open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/pi180.json','w'))
