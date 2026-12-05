#!/usr/bin/env python3
import os,re,struct,json,hashlib,sys
ROOT="/home/t628/projects/ra2-campaign-forge"
TSV=ROOT+"/_r281_lead/insn.tsv"
PE=ROOT+"/ra2bench/gamemd.exe"
SYM=ROOT+"/out/reverse/symbols.json"
RES=[]
def chk(name,cond,detail=""):
    RES.append((name,bool(cond),detail)); print(("PASS" if cond else "FAIL"),name,detail)
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()
# hashes & row count (one pass for TSV)
h=hashlib.sha256(); n=0; bodyA=[]; bodyB=[]
A0,A1=0x7d482c,0x7d4975
B0,B1=0x66d527,0x671e8b
globals4=[0x87cb98,0x87cb9c,0x87cba0,0x87cba4]
with open(TSV,'r',encoding='utf-8',errors='replace') as f:
    hdr=f.readline().rstrip('\n'); h.update((hdr+'\n').encode())
    for line in f:
        n+=1; h.update(line.encode())
        m=re.match(r'^([0-9a-fA-F]+)\t',line)
        if not m: continue
        ad=int(m.group(1),16)
        if ad in range(A0,0x7d4a10) or ad in range(0x7d58f0,0x7d5c00) or B0<=ad<B1:
            parts=line.rstrip('\n').split('\t')
            if len(parts)>=4:
                row=(ad,parts[1].lower(),parts[2].lower(),parts[3])
                if A0<=ad<0x7d4a10 or 0x7d58f0<=ad<0x7d5c00: bodyA.append(row)
                if B0<=ad<B1: bodyB.append(row)
print('TSV sha',h.hexdigest(),'rows',n)
chk('corpus_sha',h.hexdigest()=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
chk('row_count',n==1392706,str(n))
chk('pe_sha',sha(PE)=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
symtxt=open(SYM,encoding='utf-8',errors='replace').read()
# Card A: global refs in strict bodies, vptr writes, symbols
def findrows(body,addr):
    return [r for r in body if r[0]==addr]
for g in globals4:
    hits=[r for r in bodyA if re.search(r'\b%08x\b'%g,r[3],re.I)]
    print('global %#x refs in bodyA window'%g,len(hits),[(hex(r[0]),r[2],r[3]) for r in hits[:8]])
    chk('global_%x_present'%g,len(hits)>0,str(len(hits)))
# exact known rows
r595cf4=[r for r in bodyA if r[0]==0x595cf4]
print('0x595cf4 in bodyA window?', bool(r595cf4), r595cf4[:1])
# symbols name census
names=[]
try:
    j=json.loads(symtxt)
    def walk(o):
        if isinstance(o,dict):
            for k,v in o.items():
                if isinstance(v,str) and re.search(r'vector|array|list|record|table|DynamicVector',v,re.I): names.append((k,v))
                elif isinstance(v,(dict,list)): walk(v)
        elif isinstance(o,list):
            for v in o: walk(v)
    walk(j)
except Exception as e:
    print('symbols parse note',str(e)[:200])
print('symbol name matches',len(names))
for kv in names[:30]: print('SYM',kv)
# Card B: strict body and esi writes
print('bodyB rows',len(bodyB),'first',hex(bodyB[0][0]) if bodyB else None,'last',hex(bodyB[-1][0]) if bodyB else None)
writer=[r for r in bodyB if r[0]==0x66d547]
print('writer row',writer)
chk('writer_present',len(writer)==1 and writer[0][1].startswith('8bf1'),repr(writer))
esi_w=[r for r in bodyB if r[2] in ('mov','lea','xor','add','sub','and','or','pop','inc','dec','neg','not','imul') and re.match(r'^\s*esi\b',r[3],re.I)]
print('esi writes in body',len(esi_w),[(hex(r[0]),r[1],r[2],r[3]) for r in esi_w[:20]])
chk('single_esi_write',len(esi_w)==1,str(len(esi_w)))
tail=[r for r in bodyB if r[0] in (0x66fe06,0x66fe0c,0x66fe26)]
print('tail rows',[(hex(r[0]),r[1],r[2],r[3]) for r in tail])
chk('three_tail_rows',len(tail)==3,str(len(tail)))
# PE anchors via section table
peb=open(PE,'rb').read()
e_lfanew=struct.unpack_from('<I',peb,0x3c)[0]
nsec=struct.unpack_from('<H',peb,e_lfanew+6)[0]
opt=e_lfanew+24; magic=struct.unpack_from('<H',peb,opt)[0]
imgbase=struct.unpack_from('<I',peb,opt+28)[0]
secs=[]
for i in range(nsec):
    o=opt+struct.unpack_from('<H',peb,e_lfanew+20)[0]+40*i
    name=peb[o:o+8].rstrip(b'\0').decode('ascii','replace')
    vs,va,rs,ro=struct.unpack_from('<IIII',peb,o+8)
    secs.append((name,va,vs,ro,rs))
chk('image_base',imgbase==0x400000,hex(imgbase))
def va2off(va):
    rva=va-imgbase
    for name,v,vs,ro,rs in secs:
        if v<=rva<v+max(vs,rs): return ro+(rva-v)
    return None
for ad in (0x66d547,0x66fe06,0x66fe0c,0x66fe26,0x87cb90,0x87cba4):
    o=va2off(ad)
    print('anchor',hex(ad),'off',hex(o) if o else None,'bytes',peb[o:o+16].hex() if o else None,'dword0',hex(struct.unpack_from('<I',peb,o)[0]) if o else None)
chk('writer_bytes',va2off(0x66d547) is not None and peb[va2off(0x66d547):va2off(0x66d547)+2]==b'\x8b\xf1')
# linear order check: no esi write between writer and any tail
idx={r[0]:i for i,r in enumerate(bodyB)}
wi=idx.get(0x66d547)
for t in (0x66fe06,0x66fe0c,0x66fe26):
    ti=idx.get(t)
    between=[r for r in esi_w if wi<idx[r[0]]<ti] if (wi is not None and ti is not None) else []
    print('tail',hex(t),'index',ti,'writes_between',[(hex(r[0]),r[3]) for r in between])
    chk('no_esi_write_before_tail_%x'%t,len(between)==0)
pos=sum(1 for _,ok,_ in RES if ok); neg=sum(1 for _,ok,_ in RES if not ok)
print('TOTAL %d PASS %d FAIL %d'%(len(RES),pos,neg))
