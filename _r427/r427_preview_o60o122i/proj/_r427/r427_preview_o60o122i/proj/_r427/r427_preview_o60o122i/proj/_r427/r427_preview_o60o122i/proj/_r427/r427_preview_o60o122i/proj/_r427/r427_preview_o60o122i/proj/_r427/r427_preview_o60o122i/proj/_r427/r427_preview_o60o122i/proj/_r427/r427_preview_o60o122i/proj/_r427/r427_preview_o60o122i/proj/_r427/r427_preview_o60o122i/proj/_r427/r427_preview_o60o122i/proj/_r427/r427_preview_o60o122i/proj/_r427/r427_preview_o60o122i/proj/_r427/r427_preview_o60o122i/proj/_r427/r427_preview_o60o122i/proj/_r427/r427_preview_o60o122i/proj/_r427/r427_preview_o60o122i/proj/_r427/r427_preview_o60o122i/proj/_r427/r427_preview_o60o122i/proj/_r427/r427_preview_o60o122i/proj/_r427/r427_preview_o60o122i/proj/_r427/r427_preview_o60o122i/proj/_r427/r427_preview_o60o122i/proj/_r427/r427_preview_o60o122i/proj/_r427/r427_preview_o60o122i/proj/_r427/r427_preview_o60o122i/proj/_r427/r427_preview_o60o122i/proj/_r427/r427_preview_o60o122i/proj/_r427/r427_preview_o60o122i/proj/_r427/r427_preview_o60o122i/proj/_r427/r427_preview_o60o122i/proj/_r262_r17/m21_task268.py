#!/usr/bin/env python3
# R262 m21: 0xabefd8 族（GenericNode/GenericList 静态簇）的 a3 形与 c7 05 形混合装表 —— 两条口径合并后该族完整布局
import json,re,hashlib,pefile,struct,bisect
BASE="/home/t628/projects/ra2-campaign-forge"
pe=pefile.PE(BASE+"/ra2bench/gamemd.exe",fast_load=True); BUF=bytes(pe.__data__)
SHA=hashlib.sha256(BUF).hexdigest()
m7={r['V']:r for r in json.load(open(BASE+"/_r255_r17/m7.json"))}
LINE=re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
INS={}; CUR=None
for line in open("/tmp/text_b_ctorchan.txt",errors="replace"):
    m=LINE.match(line.rstrip("\n"))
    if not m: continue
    a=int(m.group(1),16); p=m.group(2).split("\t")
    if len(p)>=2: INS[a]=[[int(x,16) for x in p[0].split()],p[1].strip()]; CUR=a
    elif len(p)==1 and p[0].strip() and CUR is not None:
        INS[CUR][0]+=[int(x,16) for x in p[0].split()]
starts=sorted(INS)
def body(f,limit=0x200):
    i=bisect.bisect_left(starts,f); out=[]
    while i<len(starts) and starts[i]<f+limit:
        t=INS[starts[i]][1]; out.append((starts[i],t))
        if t.startswith('ret'): break
        i+=1
    return out
for f in (0x5b3ab0,0x5b3b10):
    print('== body',hex(f))
    for a,t in body(f): print('  ',hex(a),t)
# 静态簇：0xabefc0..0xabf000 的写点（任何形）
writes=[]
for a in starts:
    b=INS[a][0]; txt=INS[a][1]
    if len(b)>=5 and (b[0]==0xC7 and b[1]==0x05) or b[0]==0xA3:
        if b[0]==0xA3 and len(b)>=5: dst=struct.unpack('<I',bytes(b[1:5]))[0]
        elif len(b)>=6: dst=struct.unpack('<I',bytes(b[2:6]))[0]
        else: continue
        if 0xabefc0<=dst<0xabf010: writes.append((a,dst,txt))
print('== writes into 0xabefc0..0xabf010 ==')
for a,d,t in writes: print('  ',hex(a),hex(d),t)
sel={"exe_sha256":SHA,"family_writes":[[hex(a),hex(d),t] for a,d,t in writes],
     "n_family_writes":len(writes),
     "distinct_dst":[hex(d) for d in sorted({d for a,d,t in writes})],
     "vt_0x7e1b0c":{k:m7[0x7e1b0c][k] for k in ('voff','slots','n','bcdnames')},
     "vt_0x7edf38":{k:m7[0x7edf38][k] for k in ('voff','slots','n','bcdnames')}}
print(json.dumps({k:v for k,v in sel.items() if k!='family_writes'},indent=1))
json.dump(sel,open(BASE+"/_r262_r17/m21_family.json","w"),indent=1)
