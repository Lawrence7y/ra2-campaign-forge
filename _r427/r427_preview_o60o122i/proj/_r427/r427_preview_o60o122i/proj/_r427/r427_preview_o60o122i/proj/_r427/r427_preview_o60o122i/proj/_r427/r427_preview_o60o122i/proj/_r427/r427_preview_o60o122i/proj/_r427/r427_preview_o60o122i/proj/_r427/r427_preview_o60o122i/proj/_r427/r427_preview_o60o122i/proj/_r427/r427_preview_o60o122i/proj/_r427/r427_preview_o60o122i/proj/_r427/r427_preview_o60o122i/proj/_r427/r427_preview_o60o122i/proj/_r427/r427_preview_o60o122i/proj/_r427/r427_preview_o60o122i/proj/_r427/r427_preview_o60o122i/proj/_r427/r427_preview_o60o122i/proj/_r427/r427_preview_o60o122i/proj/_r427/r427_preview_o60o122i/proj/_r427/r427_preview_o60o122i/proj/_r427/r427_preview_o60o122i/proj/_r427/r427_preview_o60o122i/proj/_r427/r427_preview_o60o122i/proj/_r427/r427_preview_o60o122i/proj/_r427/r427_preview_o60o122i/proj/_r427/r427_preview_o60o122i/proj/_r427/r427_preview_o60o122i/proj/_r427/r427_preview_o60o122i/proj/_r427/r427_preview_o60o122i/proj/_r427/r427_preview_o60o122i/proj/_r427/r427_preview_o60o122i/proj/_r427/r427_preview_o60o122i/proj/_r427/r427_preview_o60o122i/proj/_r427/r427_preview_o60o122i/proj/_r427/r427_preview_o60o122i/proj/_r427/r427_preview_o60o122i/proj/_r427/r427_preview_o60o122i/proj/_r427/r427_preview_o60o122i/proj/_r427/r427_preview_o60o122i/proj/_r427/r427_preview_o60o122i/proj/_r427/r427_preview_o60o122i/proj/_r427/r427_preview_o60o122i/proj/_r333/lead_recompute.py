#!/usr/bin/env python3
# R333 lead independent rule-D recomputation, one streamed pass plus one PE read.
import hashlib, os, re, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
CORPUS=ROOT+'/_r281_lead/insn.tsv'
PE=ROOT+'/ra2bench/gamemd.exe'
A=ROOT+'/_r333/a/result.txt'
B=ROOT+'/_r333/b/result.txt'
AU=ROOT+'/_r333/audit/AUDIT.md'

def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()

rows={}
near={}
call_targets={}
refs={g:[] for g in (0x87c584,0xb78b9c,0xb782c4)}
calls_into={t:[] for t in (0x7cd93c,0x7c9442,0x7c946e,0x7d1386)}
rows_total=0; parse_fail=0
with open(CORPUS,'r',encoding='latin-1') as f:
    for line in f:
        rows_total+=1
        p=line.rstrip('\n').split('\t')
        if len(p)<4:
            parse_fail+=1; continue
        try: addr=int(p[0],16)
        except ValueError:
            parse_fail+=1; continue
        rows[addr]=(p[1],p[2],p[3])
        m=re.match(r'0x([0-9a-fA-F]+)$',p[3].strip()) if p[2].strip()=='call' else None
        if m:
            t=int(m.group(1),16)
            call_targets[addr]=t
            if t in calls_into: calls_into[t].append(addr)
        for g in refs:
            if re.search(r'\[0x%x\]'%g,p[3],re.I) or re.search(r'\[0x%08x\]'%g,p[3],re.I): refs[g].append((addr,p[1],p[2],p[3]))
keys=sorted(rows)
for i,a in enumerate(keys):
    near[a]=[rows[x] for x in keys[max(0,i-4):i+1]]

def strict_body(entry):
    if entry not in rows: return None
    prev=max((a for a in rows if a<entry and rows[a][0]=='c3'),default=None)
    nxt=min((a for a in rows if a>entry and rows[a][0]=='c3'),default=None)
    addrs=sorted(a for a in rows if (prev is None or a>prev) and (nxt is None or a<=nxt))
    return prev,nxt,addrs

def raw8(va):
    import pefile
    pe=pefile.PE(PE)
    base=pe.OPTIONAL_HEADER.ImageBase
    rva=va-base
    for s in pe.sections:
        if s.VirtualAddress<=rva<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            off=s.PointerToRawData+(rva-s.VirtualAddress)
            if off+8<=len(pe.__data__): return pe.__data__[off:off+8].hex()
    return None

checks=[]
def ck(name, got, want):
    checks.append((name,got==want,got,want))

ck('corpus_rows',rows_total,1392706)
ck('parse_fail',parse_fail,0)
ck('corpus_sha',sha(CORPUS),'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
ck('pe_sha',sha(PE),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ck('call_7cd87a',call_targets.get(0x7cd87a),0x7d1386)
ck('body_7cd93c',(strict_body(0x7cd93c)[0],strict_body(0x7cd93c)[1],len(strict_body(0x7cd93c)[2])),(0x7cd93b,0x7cd95f,9))
ck('calls_into_7cd93c',sorted(calls_into[0x7cd93c]),[0x7cd874,0x7cd885])
ck('body_7d1386',(strict_body(0x7d1386)[1],len(strict_body(0x7d1386)[2])),(0x7d13d5,29))
# EAX/ECX writes in 0x7cd874..0x7cd87a: only pop ecx at 0x7cd879 is explicit
win=[a for a in range(0x7cd874,0x7cd87b) if a in rows]
explicit=[(a,rows[a]) for a in win if rows[a][1].lower() in ('mov','lea','xchg','pop','add','sub','inc','dec','xor','or','and','test') and re.match(r'(eax|ecx)\b',rows[a][2],re.I)]
ck('explicit_eax_ecx_writes_window',[(hex(a),r[0],r[1]) for a,r in explicit],[('0x7cd879','59','pop')])
ck('refs_87c584_count',len(refs[0x87c584]),5)
ck('refs_b78b9c_count',len(refs[0xb78b9c]),17)
ck('refs_b782c4_count',len(refs[0xb782c4]),3)
ck('writes_87c584',sum(1 for r in refs[0x87c584] if r[2]=='mov' and r[3].startswith('dword ptr [0x87c584],')),1)
ck('reads_b782c4',sum(1 for r in refs[0xb782c4] if r[2] in ('cmp','push')),3)
ck('calls_into_7c9442',sorted(calls_into[0x7c9442]),[0x7c8e1d,0x7c943a])
ck('calls_into_7c946e',sorted(calls_into[0x7c946e]),[0x7c944d])
# 0xb782c4 prior within 5 rows of 0x7c943a call
ck('b782c4_before_7c943a',any(r[1]=='push' and '0xb782c4' in r[2] for r in near[0x7c943a]),True)
for va,exp in ((0x7cd872,'6a1ce8c300000059'),(0x7cd874,'e8c300000059e807'),(0x7cd87a,'e8073b000085c075'),(0x7cd93c,'833d3082b7000175'),(0x7d1386,'56e8d4c5ffffff15')):
    ck('raw8_%x'%va,raw8(va),exp)
for p,label in ((A,'A'),(B,'B'),(AU,'AUD')):
    data=open(p,'rb').read()
    ck(label+'_no_cr',data.count(b'\r'),0)
    ck(label+'_no_backtick',data.count(b'`'),0)

print('R333 LEAD RULE D RECOMPUTATION')
for n,ok,got,want in checks:
    print(('PASS' if ok else 'FAIL'),n,'got=',got,'want=',want)
print('POSITIVE',sum(1 for c in checks if c[1]),'/',len(checks))
neg=[]
for addr in (0x7ffffff0,0x12345678):
    neg.append(('fake_%x_decoded'%addr,addr not in rows,True))
    neg.append(('fake_%x_called'%addr,addr not in call_targets,True))
neg.append(('neg_pe_fake',raw8(0x7ffffff0) is None,True))
for n,ok,want in neg: print(('PASS' if ok else 'FAIL'),n,'got=',ok,'want=',want)
print('NEGATIVE',sum(1 for n in neg if n[1]),'/',len(neg))
