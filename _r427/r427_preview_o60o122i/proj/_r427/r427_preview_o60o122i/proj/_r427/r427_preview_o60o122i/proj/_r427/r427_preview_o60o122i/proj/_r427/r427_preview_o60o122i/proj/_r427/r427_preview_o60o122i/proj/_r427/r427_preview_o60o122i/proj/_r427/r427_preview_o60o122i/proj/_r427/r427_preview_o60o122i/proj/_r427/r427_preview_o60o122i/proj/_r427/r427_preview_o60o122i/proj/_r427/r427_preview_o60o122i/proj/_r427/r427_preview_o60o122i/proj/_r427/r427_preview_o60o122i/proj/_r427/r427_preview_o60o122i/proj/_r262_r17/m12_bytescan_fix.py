#!/usr/bin/env python3
# R262 m12: 订正 m11 的解析缺陷（objdump 长指令按 7 字节换行，值字节落在续行），重做字节级/解码级对账
import json,re,hashlib,pefile,struct,bisect
from array import array
BASE="/home/t628/projects/ra2-campaign-forge"
pe=pefile.PE(BASE+"/ra2bench/gamemd.exe",fast_load=True); BUF=bytes(pe.__data__)
SHA=hashlib.sha256(BUF).hexdigest()
T=[s for s in pe.sections if s.Name.startswith(b".text")][0]
TB=pe.OPTIONAL_HEADER.ImageBase+T.VirtualAddress
TEXT=BUF[T.PointerToRawData:T.PointerToRawData+T.Misc_VirtualSize]
m7=json.load(open(BASE+"/_r255_r17/m7.json")); VT=set(r['V'] for r in m7)
LINE=re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
INS={}; CUR=None; CONT=0
for line in open("/tmp/text_b_ctorchan.txt",errors="replace"):
    m=LINE.match(line.rstrip("\n"))
    if not m: continue
    a=int(m.group(1),16); p=m.group(2).split("\t")
    if len(p)>=2:
        INS[a]=[ [int(x,16) for x in p[0].split()], p[1].strip() ]; CUR=a
    elif len(p)==1 and p[0].strip() and CUR is not None:
        INS[CUR][0]+= [int(x,16) for x in p[0].split()]; CONT+=1
starts=sorted(INS); bm={a:len(INS[a][0]) for a in starts}
# 解码口径 c7 05 <dst4> <vt4>（现在字节完整）
dec={}
for a in starts:
    b=INS[a][0]
    if len(b)>=10 and b[0]==0xC7 and b[1]==0x05:
        v=struct.unpack("<I",bytes(b[6:10]))[0]
        if v in VT: dec[a]=v
# 字节口径
byte={}
i=TEXT.find(b"\xc7\x05")
while i>=0:
    v=struct.unpack("<I",TEXT[i+6:i+10])[0]
    if v in VT: byte[TB+i]=v
    i=TEXT.find(b"\xc7\x05",i+1)
# 启动表项对齐
def u32(va):
    for s in pe.sections:
        b=s.VirtualAddress+pe.OPTIONAL_HEADER.ImageBase
        if b<=va<b+s.Misc_VirtualSize:
            d=va-b
            if d<s.SizeOfRawData: return struct.unpack('<I',BUF[s.PointerToRawData+d:][:4])[0]
gold=set()
for a in range(0x812004,0x815da0,4): gold.add(u32(a))
for a in range(0x815dac,0x815dbc,4): gold.add(u32(a))
A=json.load(open(BASE+"/_r260_r17/exec/A_absmap.json"))
Awrite=set(x['addr'] for s in A['slots'] for x in s['writes'])
sel={"exe_sha256":SHA,"continuation_lines":CONT,"insn":len(starts),
     "decoded_c705":len(dec),"byte_c705":len(byte),
     "byte_eq_dec":set(byte)==set(dec),
     "A_absmap_writes":len(Awrite),
     "A_writes_eq_dec":Awrite==set(dec),
     "gold":len(gold),"gold_present":sum(1 for g in gold if g in INS),
     "pos_40b563_dec":0x40b563 in dec,"pos_40b587_dec":0x40b587 in dec,
     "pos_40b563_val":hex(dec.get(0x40b563,0))}
print(json.dumps(sel,indent=1))
print('missing from dec vs byte',[hex(a) for a in sorted(set(byte)-set(dec))][:10])
print('extra in dec', [hex(a) for a in sorted(set(dec)-set(byte))][:10])
json.dump({"selftest":sel},open(BASE+"/_r262_r17/m12_bytescan_fix.json","w"),indent=1)
