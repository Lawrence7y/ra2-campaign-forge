#!/usr/bin/env python3
# R262 m17: a3 形 (mov ds:<imm32>,eax) 把虚表常量写入 .data 槽的普查——R260 只看 c7 05 形，这是补集
import json,re,hashlib,pefile,struct,bisect
BASE="/home/t628/projects/ra2-campaign-forge"
pe=pefile.PE(BASE+"/ra2bench/gamemd.exe",fast_load=True); BUF=bytes(pe.__data__)
SHA=hashlib.sha256(BUF).hexdigest()
LINE=re.compile(r"^\s+([0-9a-f]+):\t(.*)$")
INS={}; CUR=None; CONT=0
for line in open("/tmp/text_b_ctorchan.txt",errors="replace"):
    m=LINE.match(line.rstrip("\n"))
    if not m: continue
    a=int(m.group(1),16); p=m.group(2).split("\t")
    if len(p)>=2: INS[a]=[[int(x,16) for x in p[0].split()],p[1].strip()]; CUR=a
    elif len(p)==1 and p[0].strip() and CUR is not None:
        INS[CUR][0]+=[int(x,16) for x in p[0].split()]; CONT+=1
starts=sorted(INS); bm={a:len(INS[a][0]) for a in starts}
m7={r['V']:r for r in json.load(open(BASE+"/_r255_r17/m7.json"))}
VT=set(m7)
A=json.load(open(BASE+"/_r260_r17/exec/A_absmap.json")); slots177={s['target'] for s in A['slots']}
DATA=(0x812000,0xb79be4)
# 对每个 a3 站点：向前回溯最多 12 条，找最后一条写 eax 的指令；若它是 mov eax,<vt imm> 且之后无 eax 定义，
# 则该 a3 是把虚表写入 .data 槽
hits=[]; unresolved=0
for a in starts:
    b=INS[a][0]
    if b[0]!=0xA3: continue
    dst=struct.unpack('<I',bytes(b[1:5]))[0]
    if not (DATA[0]<=dst<DATA[1]): continue
    i=bisect.bisect_left(starts,a); j=i-1; src=None; steps=0
    while j>=0 and steps<12:
        txt=INS[starts[j]][1]; bb=INS[starts[j]][0]; steps+=1
        if re.search(r'\b(eax)\b',txt.split(',')[0]) or txt.startswith('mov    eax') or txt.startswith('xor    eax') or txt.startswith('pop    eax'):
            m=re.match(r'mov\s+eax,0x([0-9a-f]+)$',txt)
            if m: src=int(m.group(1),16)
            break
        if txt.startswith(('call','ret','jmp')): break
        j-=1
    if src is None: unresolved+=1; continue
    if src in VT:
        v=m7[src]
        hits.append({"site":hex(a),"dst":hex(dst),"vt":hex(src),"voff":v["voff"],
                     "cls":(v["bcdnames"][0] if v["bcdnames"] else None),
                     "in177":dst in slots177})
print('a3 to .data sites',sum(1 for a in starts if INS[a][0][0]==0xA3 and DATA[0]<=struct.unpack('<I',bytes(INS[a][0][1:5]))[0]<DATA[1]),
      'resolved vt',len(hits),'unresolved',unresolved)
import collections
print('distinct dst',len({h['dst'] for h in hits}),'in177',sum(1 for h in hits if h['in177']))
print('voff hist',collections.Counter(h['voff'] for h in hits).most_common(8))
for h in hits[:14]: print(h)
# 正控：0xabefd8 族的三个槽
fam=[h for h in hits if 0xabefd8<=int(h['dst'],16)<=0xabeff0]
print('fam 0xabefd8',fam)
sel={"exe_sha256":SHA,"a3_to_data":sum(1 for a in starts if INS[a][0][0]==0xA3 and DATA[0]<=struct.unpack('<I',bytes(INS[a][0][1:5]))[0]<DATA[1]),
     "resolved_vt":len(hits),"unresolved":unresolved,
     "distinct_dst":len({h['dst'] for h in hits}),"dst_in_177":sum(1 for h in hits if h['in177']),
     "voff_hist":dict(collections.Counter(h['voff'] for h in hits)),
     "family_0xabefd8":fam}
print(json.dumps({k:v for k,v in sel.items() if k!='family_0xabefd8'},indent=1))
json.dump({"selftest":sel,"hits":hits},open(BASE+"/_r262_r17/m17_a3_vptr.json","w"),indent=1)
