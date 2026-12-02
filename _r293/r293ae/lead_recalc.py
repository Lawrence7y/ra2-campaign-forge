import hashlib,struct,json
from pathlib import Path
exe=Path('ra2bench/gamemd.exe'); tsv=Path('_r281_lead/insn.tsv')
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()
R={}; R['exe_sha']=sha(exe); R['tsv_sha']=sha(tsv)
B=exe.read_bytes()
def rel32(addr,raw):
    if len(raw)<10 or raw[:2] not in ('e8','e9'): return None
    d=struct.unpack('<i',bytes.fromhex(raw[2:10]))[0]
    return (int(addr,16)+5+d)&0xffffffff
LOADS=[]; CALLERS=[]; SEQ=[]; NEG={'87e8bd':0,'87f8d5':0}; RET40AF26=None
line_count=0
with open(tsv,encoding='utf-8',errors='replace') as f:
    prev4=[]
    for line in f:
        line_count+=1
        p=line.rstrip('\n').split('\t')
        if len(p)<3: prev4.append(p); prev4=prev4[-4:]; continue
        a=p[0]; raw=p[1]; m=p[2]; ops=p[3] if len(p)>3 else ''
        if raw.lower()=='b9b8e88700' and m.lower()=='mov' and '0x87e8b8' in ops:
            # cluster from next 4 instructions (filled later) - store index placeholder
            LOADS.append({'addr':a,'idx':line_count,'cluster':None})
        if raw[:2]=='e8':
            t=rel32(a,raw)
            if t==0x685120: CALLERS.append(a)
        aa=int(a,16)
        if 0x685542<=aa<=0x685570:
            SEQ.append({'addr':a,'bytes':raw,'mnem':m,'ops':ops})
        for k in NEG:
            if '0x'+k in line: NEG[k]+=1
        if a=='40af26': RET40AF26=raw
        prev4.append(p); prev4=prev4[-4:]
R['tsv_lines']=line_count
R['load_count']=len(LOADS)
R['callers_685120']=CALLERS
R['zero_write_seq']=SEQ
R['neg']=NEG; R['ret40af26']=RET40AF26
# second pass: cluster: when encounter load, look at next 4 lines via stored line numbers
want={it['idx']:it for it in LOADS}
clusters={}; nocall=[]
with open(tsv,encoding='utf-8',errors='replace') as f:
    for n,line in enumerate(f,1):
        p=line.rstrip('\n').split('\t')
        if n in want:
            it=want[n]
            # need next 4 lines: read from buffered small window via seek impossible; use precollected below
            pass
# simpler: collect next-4 for each load during a third pass using list of target addresses
load_addrs={it['addr']:it for it in LOADS}
seen=set(); buf=[]
with open(tsv,encoding='utf-8',errors='replace') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if p and p[0] in load_addrs: seen.add(p[0])
        if len(seen)==len(load_addrs) and not getattr(R,'_done',False):
            pass
        buf.append(p)
        if len(buf)>2000000: buf=buf[-5:]  # safety; not used for lookup
# Instead directly do 4th pass: track the 4 lines after each load address
clusters={}; nocall=[]
pending={}  # addr -> remaining count
with open(tsv,encoding='utf-8',errors='replace') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        a=p[0] if p else ''
        if a in load_addrs and a not in pending:
            pending[a]=10
            continue
        for k in list(pending):
            pending[k]-=1
            if len(p)>=2 and p[1][:2] in ('e8','e9') and pending[k]>0:
                t=rel32(p[0],p[1])
                if t:
                    kind='jmp' if p[1][:2]=='e9' else 'call'
                    key=f'{kind} 0x{t:x}'
                    clusters.setdefault(key,[]).append(k)
                    del pending[k]
                    continue
            if pending[k]<=0: del pending[k]
for it in LOADS:
    a=it['addr']
    if not any(a in v for v in clusters.values()): nocall.append(a)
R['load_addrs']=[it['addr'] for it in LOADS]
R['clusters']={k:{'count':len(v),'addrs':sorted(v)} for k,v in sorted(clusters.items())}
R['nocall']=sorted(nocall)
# raw byte counts
pat=bytes.fromhex('b9b8e88700'); R['raw_load_count']=B.count(pat)
def opbytes(addr,n):
    off=int(addr,16)-0x400000; return B[off:off+n].hex()
ctl={}
ctl['40afa0']={'exp':'b9b8e88700','act':opbytes('40afa0',5)}
ctl['40afa5']={'exp':'e826f70100','act':opbytes('40afa5',5),'target':hex(rel32('40afa5','e826f70100'))}
ctl['5671a5']={'exp':'e8563aecff','act':opbytes('5671a5',5),'target':hex(rel32('5671a5','e8563aecff'))}
ctl['67e685']={'exp':'e8966a0000','act':opbytes('67e685',5),'target':hex(rel32('67e685','e8966a0000'))}
ctl['68554f']={'exp':'a3d4f88700','act':opbytes('68554f',5)}
ctl['685542']={'exp':'33c0','act':opbytes('685542',2)}
for v in ctl.values(): v['pass']=v['exp']==v['act']
R['controls']=ctl
p=[]
def ck(n,c): p.append({'name':n,'pass':bool(c)})
ck('exe_sha',R['exe_sha']=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ck('tsv_sha',R['tsv_sha']=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
ck('tsv_lines',R['tsv_lines']==1392706)
ck('load28',R['load_count']==28); ck('raw28',R['raw_load_count']==28)
ck('cluster_42d170_18',len(clusters.get('call 0x42d170',[]))==18)
ck('cluster_42c1c0_4',len(clusters.get('call 0x42c1c0',[]))==4)
ck('cluster_42ac00_2',len(clusters.get('call 0x42ac00',[]))==2)
ck('cluster_42c900_2',len(clusters.get('call 0x42c900',[]))==2)
ck('caller_685120_1',CALLERS==['67e685'])
for k,v in ctl.items(): ck('ctl_'+k,v['pass'])
ck('neg_87e8bd_0',NEG['87e8bd']==0); ck('neg_87f8d5_0',NEG['87f8d5']==0)
ck('ret40af26_c3',RET40AF26=='c3')
ck('nocall_empty',nocall==[])
R['checks']=p; R['pass']=sum(1 for x in p if x['pass']); R['fail']=sum(1 for x in p if not x['pass'])
print(json.dumps(R,indent=2,ensure_ascii=False))
