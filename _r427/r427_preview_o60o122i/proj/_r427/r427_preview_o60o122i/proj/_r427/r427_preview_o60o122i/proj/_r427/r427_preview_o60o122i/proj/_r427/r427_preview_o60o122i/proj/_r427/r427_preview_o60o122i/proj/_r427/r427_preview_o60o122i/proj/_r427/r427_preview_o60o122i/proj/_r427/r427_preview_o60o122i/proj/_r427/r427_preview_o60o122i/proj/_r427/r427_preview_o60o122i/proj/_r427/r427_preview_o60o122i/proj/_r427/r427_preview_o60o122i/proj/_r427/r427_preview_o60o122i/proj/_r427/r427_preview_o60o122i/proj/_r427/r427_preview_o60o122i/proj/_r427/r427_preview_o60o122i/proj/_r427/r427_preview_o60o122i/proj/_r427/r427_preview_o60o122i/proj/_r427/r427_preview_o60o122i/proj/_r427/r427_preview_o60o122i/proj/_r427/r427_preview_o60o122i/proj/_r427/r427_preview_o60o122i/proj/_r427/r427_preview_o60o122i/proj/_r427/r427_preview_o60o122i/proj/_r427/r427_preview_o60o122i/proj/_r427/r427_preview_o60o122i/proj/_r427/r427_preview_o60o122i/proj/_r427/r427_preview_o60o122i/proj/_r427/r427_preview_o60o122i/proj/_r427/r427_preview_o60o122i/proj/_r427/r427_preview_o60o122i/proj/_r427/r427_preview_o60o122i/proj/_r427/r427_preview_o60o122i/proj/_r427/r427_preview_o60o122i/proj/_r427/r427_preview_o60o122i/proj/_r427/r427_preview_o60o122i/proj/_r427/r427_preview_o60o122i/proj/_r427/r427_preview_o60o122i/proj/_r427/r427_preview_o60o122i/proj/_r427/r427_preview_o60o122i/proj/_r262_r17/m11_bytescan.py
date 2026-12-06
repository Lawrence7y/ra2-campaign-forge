#!/usr/bin/env python3
# R262 m11: 字节级独立普查（不依赖反汇编对齐）：c7 05 <dst> <vt> 与 c7 06/46/86 <vt> 存点，与失步跨度求交
import json,re,hashlib,pefile,struct
BASE="/home/t628/projects/ra2-campaign-forge"
pe=pefile.PE(BASE+"/ra2bench/gamemd.exe",fast_load=True); BUF=bytes(pe.__data__)
SHA=hashlib.sha256(BUF).hexdigest()
T=[s for s in pe.sections if s.Name.startswith(b".text")][0]
TB=pe.OPTIONAL_HEADER.ImageBase+T.VirtualAddress
TEXT=BUF[T.PointerToRawData:T.PointerToRawData+T.Misc_VirtualSize]
m7=json.load(open(BASE+"/_r255_r17/m7.json")); VT=set(r['V'] for r in m7)
VTB=[(v,struct.pack("<I",v)) for v in VT]
# 1) 字节级 c7 05 <dst4> <vt4>
byte_sites={}
for v,b4 in VTB:
    i=TEXT.find(b"\xc7\x05")
    while i>=0:
        if TEXT[i+6:i+10]==b4: byte_sites[TB+i]=v
        i=TEXT.find(b"\xc7\x05",i+1)
# 2) 解码口径
LINE=re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
dec={}
for line in open("/tmp/text_b_ctorchan.txt",errors="replace"):
    m=LINE.match(line.rstrip("\n"))
    if not m: continue
    a=int(m.group(1),16); p=m.group(2).split("\t")
    if len(p)>=2:
        bs=p[0].split()
        if bs[:2]==['c7','05'] and len(bs)>=10:
            v=struct.unpack("<I",bytes(int(x,16) for x in bs[6:10]))[0]
            if v in VT: dec[a]=v
# 3) vptr 存形 c7 06 <vt> / c7 46<disp8> <vt> / c7 86<disp32> <vt>
vptr=set()
for v,b4 in VTB:
    for pre,off in ((b"\xc7\x06",2),(b"\xc7\x46",3),(b"\xc7\x86",6)):
        i=TEXT.find(pre)
        while i>=0:
            if TEXT[i+off:i+off+4]==b4: vptr.add((TB+i,pre.hex()))
            i=TEXT.find(pre,i+1)
# 4) 失步跨度
M8=json.load(open(BASE+"/_r262_r17/m8_span_patterns.json"))
spans=[(int(r['host'],16),int(r['resync'],16)) for r in M8['rows'] if r['resync']]
spans+=[(0x42ff7f,0x42ff8b),(0x4cb98b,0x4cb9a0),(0x723e3b,0x723e50)]
def in_sp(a,w=4): return any(lo<=a<hi or lo<a+w<=hi for lo,hi in spans)
sel={"exe_sha256":SHA,"text_bytes":len(TEXT),"vt":len(VT),
     "byte_c705_sites":len(byte_sites),"decoded_c705_sites":len(dec),
     "byte_only":len(set(byte_sites)-set(dec)),"dec_only":len(set(dec)-set(byte_sites)),
     "byte_c705_in_spans":sum(1 for a in byte_sites if in_sp(a)),
     "vptr_sites":len(vptr),"vptr_in_spans":sum(1 for a,_ in vptr if in_sp(a)),
     "spans":len(spans),"span_bytes":sum(hi-lo for lo,hi in spans)}
# 正控：0x40b563 必须出现在解码集合与非 span 内
sel["pos_40b563_decoded"]=0x40b563 in dec
sel["pos_40b563_in_span"]=in_sp(0x40b563)
sel["pos_40b587_decoded"]=0x40b587 in dec
print(json.dumps(sel,indent=1))
print('byte_only sample',[hex(a) for a in sorted(set(byte_sites)-set(dec))][:8])
print('dec_only sample',[hex(a) for a in sorted(set(dec)-set(byte_sites))][:8])
json.dump({"selftest":sel,"byte_only":[hex(a) for a in sorted(set(byte_sites)-set(dec))],
           "dec_only":[hex(a) for a in sorted(set(dec)-set(byte_sites))]},
          open(BASE+"/_r262_r17/m11_bytescan.json","w"),indent=1)
