#!/usr/bin/env python3
# 主会话独立复算：R293AB 卡 A/B 的核心可复算断言
import hashlib, json, os
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
B='/home/t628/projects/ra2-campaign-forge'
E=B+'/ra2bench/gamemd.exe'; T=B+'/_r281_lead/insn.tsv'
EXE_SHA='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TSV_SHA='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
P=[];F=[]
def chk(c,n,d=''):
    (P if c else F).append(n+((':'+d) if d else ''))
def sha(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()
chk(sha(E)==EXE_SHA,'exe_sha')
chk(sha(T)==TSV_SHA,'tsv_sha')
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis(start,n):
    with open(E,'rb') as f: f.seek(start-0x400000); c=f.read(n)
    return list(md.disasm(c,start))
def tsv_window(lo,hi):
    out={}
    with open(T,'rb') as f:
        for line in f:
            p=line.rstrip(b'\n').split(b'\t')
            if len(p)<4: continue
            try:a=int(p[0],16)
            except:continue
            if lo<=a<hi: out[a]=(p[1].decode(),p[2].decode(),p[3].decode())
    return out
for name,s,n in [('seg1',0x567000,0x400),('seg2a',0x684e00,0x400),('seg2b',0x685200,0x100),('callee',0x42ac00,0x100)]:
    ins=dis(s,n); tw=tsv_window(s,s+n)
    common=[i for i in ins if i.address in tw]
    mism=[i.address for i in common if tw[i.address][0].lower()!=i.bytes.hex()]
    chk(len(mism)==0,name+'_overlap_byte_mismatch_0','n=%d'%len(common))
    if name=='callee':
        chk(len(ins)==83 and len(tw)==83,'callee_count_83','cap=%d tsv=%d'%(len(ins),len(tw)))
# caller call sites
for a,exp in [(0x5671a5,'0x42ac00'),(0x6851a7,'0x42ac00')]:
    i=dis(a,5)[0]
    chk(i.mnemonic=='call' and i.op_str==exp and i.bytes.hex() in ('e8563aecff','e8545adaff'),'caller_'+hex(a))
i=dis(0x42ac75,5)[0]
chk(i.mnemonic=='push' and i.bytes.hex().startswith('57'),'neg_42ac75_push')
# pseudo ground truth
raw=dis(0x580ffd,16)
chk(raw[0].bytes.hex()=='0fbf948490000000' and raw[0].mnemonic=='movsx','pseudo_580ffd')
pos=dis(0x5a0fff,16)
chk(pos[0].bytes.hex()=='0faf05dcc28900' and pos[0].mnemonic=='imul','pos_5a0fff')
# TSV reference count in 0x58xxxx for 89c2dc operand
ref=0; pseudo=0
with open(T,'rb') as f:
    for line in f:
        p=line.rstrip(b'\n').split(b'\t')
        if len(p)<4: continue
        try:a=int(p[0],16)
        except:continue
        if 0x580000<=a<0x590000:
            if '89c2dc' in p[3].decode('ascii','ignore'): ref+=1
            if p[2].startswith(b'.'): pseudo+=1
chk(ref==66,'ref_tsv_66',str(ref))
chk(pseudo==3,'pseudo_tsV_3',str(pseudo))
print(json.dumps({'pass':P,'fail':F,'pass_n':len(P),'fail_n':len(F)},ensure_ascii=False,indent=2))
