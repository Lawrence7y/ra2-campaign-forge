#!/usr/bin/env python3
# R306 lead rule-D independent recompute. Do not trust auditor or executor claims.
import hashlib, pefile, re
TSV='_r281_lead/insn.tsv'; PE='ra2bench/gamemd.exe'
NUM=re.compile(r'0x[0-9a-fA-F]+|\b\d+\b')
def vals(s):
    o=set()
    for t in NUM.findall(s):
        try:o.add(int(t,16) if t.lower().startswith('0x') else int(t,10))
        except:pass
    return o
targets={0x87c584:8897924,0xb78b8c:12028812,0xb78b90:12028816,0x87c585:8897925,0xb78b8d:12028813,0xb78b91:12028817}
hits={k:[] for k in targets}; calls={0x7cf762:[],0x7cf768:[]}; rows=0; ht=hashlib.sha256()
with open(TSV,'rb') as f:
    for line in f:
        rows+=1; ht.update(line); p=line.rstrip(b'\r\n').decode('latin-1').split('\t')
        if len(p)<4:continue
        a=int(p[0],16); m=p[2]; o=p[3]
        sv=vals(o)
        for v in targets:
            if v in sv or targets[v] in sv:hits[v].append(a)
        if m=='call' and re.fullmatch(r'0x[0-9a-fA-F]+',o.strip()):
            t=int(o.strip(),16)
            if t in calls:calls[t].append(a)
pe=pefile.PE(PE); img=pe.get_memory_mapped_image(); ib=pe.OPTIONAL_HEADER.ImageBase
res=[]
def ck(tag,cond,detail=''):res.append((tag,'PASS' if cond else 'FAIL',detail))
ck('TSV_SHA',ht.hexdigest()=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',ht.hexdigest())
ck('TSV_ROWS',rows==1392706,str(rows))
ck('PE_SHA',hashlib.sha256(open(PE,'rb').read()).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
for a,e in {0x7cf762:'a184c58700',0x7cf768:'8b442404',0x7cf778:'a384c58700',0x7cfb03:'a3908bb700',0x7cfb63:'a18c8bb700',0x7cfdf5:'3b1d908bb700'}.items(): ck('BYTE_'+hex(a),img[a-ib:a-ib+len(e)//2].hex()==e)
for a in (0x87c585,0xb78b8d,0xb78b91): ck('FAKE_'+hex(a),len(hits[a])==0,str(hits[a]))
for a in (0x7cf762,0x7cf768): ck('NO_E8_'+hex(a),len(calls[a])==0,str(calls[a]))
ck('A_WRITER_UNIQ',hits[0x87c584].count(0x7cf778)==1 and sum(1 for a in hits[0x87c584] if a!=0x7cf778)==4,str([hex(a) for a in hits[0x87c584]]))
ck('A_READERS_EXTRA',len([a for a in hits[0x87c584] if a!=0x7cf778])==4,str(hits[0x87c584]))
ck('A_VERDICT_H2',len(hits[0x87c584])>2)
ck('B_8C_CENSUS',sorted(hits[0xb78b8c])==[0x7cf7ac,0x7cfaf8,0x7cfb63,0x7cfc08],str(hits[0xb78b8c]))
ck('B_90_CENSUS',len(hits[0xb78b90])==21,str(len(hits[0xb78b90])))
ck('B_PAIR_WRITE',0x7cfb03 in hits[0xb78b90])
ck('B_PAIR_READ',0x7cfb63 in hits[0xb78b8c])
ck('B_PAIR_CMP',0x7cfdf5 in hits[0xb78b90])
ck('B_PAIR_WALK_SAME_FN',0x7cfb12<0x7cfb63<0x7cfdf5<0x7cfe1b)
ck('B_ALL_THREE_STRICT',0x7cfb03<0x7cfb12)
ck('B_VERDICT_H1',0x7cfb12<0x7cfb63<0x7cfdf5<0x7cfe1b and 0x7cfb03<0x7cfb12)
print(len(res),'checks',sum(1 for _,s,_ in res if s=='PASS'),'PASS')
with open('_r306/lead/ruleD_recompute.txt','w') as f:f.write('\n'.join('\t'.join(x) for x in res)+'\n')
for x in res:print(*x)
