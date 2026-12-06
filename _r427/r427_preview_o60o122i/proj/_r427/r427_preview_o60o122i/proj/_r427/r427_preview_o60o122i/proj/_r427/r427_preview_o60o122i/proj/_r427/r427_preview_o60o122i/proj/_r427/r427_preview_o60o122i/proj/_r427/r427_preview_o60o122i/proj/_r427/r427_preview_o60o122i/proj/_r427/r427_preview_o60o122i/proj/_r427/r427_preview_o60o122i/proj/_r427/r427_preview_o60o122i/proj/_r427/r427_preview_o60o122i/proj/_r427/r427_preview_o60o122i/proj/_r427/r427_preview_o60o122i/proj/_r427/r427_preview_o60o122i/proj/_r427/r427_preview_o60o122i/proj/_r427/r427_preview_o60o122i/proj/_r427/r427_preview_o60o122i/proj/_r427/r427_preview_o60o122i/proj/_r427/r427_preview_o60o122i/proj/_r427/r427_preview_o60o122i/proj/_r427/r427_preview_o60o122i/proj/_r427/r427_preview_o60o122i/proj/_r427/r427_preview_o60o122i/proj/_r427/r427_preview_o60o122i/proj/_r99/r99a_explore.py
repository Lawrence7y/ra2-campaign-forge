#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R99 探针：shift4 表基址 +4 时新增的 12 个目标到底是什么。
只做探索，不入账。"""
import os, io, re, json, struct, hashlib, collections
ROOT='/home/t628/projects/ra2-campaign-forge'; os.chdir(ROOT)
raw=open('ra2bench/gamemd.exe','rb').read()
e=struct.unpack_from('<I',raw,0x3c)[0]
nsec,=struct.unpack_from('<H',raw,e+6); opt_size,=struct.unpack_from('<H',raw,e+20); opt=e+24
IB=struct.unpack_from('<I',raw,opt+28)[0]
SECS=[]; sh=opt+opt_size
for i in range(nsec):
    o=sh+40*i; nm=raw[o:o+8].rstrip(b'\0').decode('ascii','replace')
    vs,va,rsz,roff=struct.unpack_from('<IIII',raw,o+8)
    SECS.append((nm,IB+va,IB+va+vs,IB+va+rsz,roff,rsz))
TLO=[s for s in SECS if s[0]=='.text'][0][1]; HIVS=[s for s in SECS if s[0]=='.text'][0][2]
LINE=re.compile(r'^  ([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$')
MNEM=re.compile(r'^(\w+)\s*(.*)$')
starts=[]; MNS=[]
for ln in io.open('/tmp/r93_disasm.txt',encoding='utf-8',errors='replace'):
    m=LINE.match(ln)
    if not m: continue
    starts.append(int(m.group(1),16))
    MNS.append((MNEM.match(m.group(3).strip()) or [None,''])[1] if MNEM.match(m.group(3).strip()) else '')
SSET=set(starts)
def rd_dw(va):
    for nm,lo,hivs,hirs,roff,rsz in SECS:
        if lo<=va<lo+rsz-3:
            return struct.unpack_from('<I',raw,roff+(va-lo))[0]
    return None
# reuse bases from r98g dump? recompute minimal: parse idx sites
REG32=frozenset({'eax','ebx','ecx','edx','esi','edi','ebp','esp'})
SC=frozenset({'1','2','4','8'})
IDXRE=re.compile(r'^(?:jmp|call)\s+(?:DWORD PTR )?\[([^\]]*\*[^\]]*)\]')
def parse_base(inner):
    toks=[t.strip() for t in inner.replace('-','+-').split('+') if t.strip()]
    nidx=nb=0; im=None
    for t in toks:
        if '*' in t:
            r,_,s=t.partition('*')
            if r.strip() not in REG32 or s.strip() not in SC: return None
            nidx+=1
        elif t in REG32: nb+=1
        else:
            try: im=int(t,0)
            except ValueError: return None
    if nidx!=1 or nb or im is None: return None
    return im
NBASE={}
for ln in io.open('/tmp/r93_disasm.txt',encoding='utf-8',errors='replace'):
    m=LINE.match(ln)
    if not m: continue
    a=int(m.group(1),16); t=m.group(3).strip()
    mm=MNEM.match(t)
    if not mm: continue
    mn=mm.group(1)
    if mn not in ('jmp','call'): continue
    if '*' not in t: continue
    rest=mm.group(2).strip()
    d=0; first=rest
    for k,ch in enumerate(rest):
        if ch=='[': d+=1
        elif ch==']': d-=1
        elif ch==',' and d==0: first=rest[:k]; break
    mo=IDXRE.match(t)
    if not mo: continue
    b=parse_base(mo.group(1))
    if b is not None: NBASE[a]=b
BASES=sorted(set(NBASE.values()))
print('bases',len(BASES))
def build(shift,hi):
    per={}; empty=[]
    for b in BASES:
        ent=[]
        for n in range(4096):
            v=rd_dw(b+4*n+shift)
            if v is None or not (TLO<=v<hi): break
            ent.append(v)
        (per.__setitem__(b,ent) if ent else empty.append(b))
    tg=set()
    for ent in per.values(): tg.update(ent)
    return per,empty,tg
P0,E0,T0=build(0,HIVS)
P4,E4,T4=build(4,HIVS)
print('shift0 targets',len(T0),'shift4 targets',len(T4))
new=sorted(T4-T0); lost=sorted(T0-T4)
print('new',len(new),[hex(x) for x in new])
print('lost',len(lost))
j=json.dump({'new':[hex(x) for x in new],'lost':[hex(x) for x in lost],
             'n0':len(T0),'n4':len(T4)},open('_r99/r99a_explore.json','w'),ensure_ascii=False,indent=1)
# for each new target: which base (shift4) produces it, index, neighbour entries
out=[]
for v in new:
    src=[]
    for b,ent in P4.items():
        if v in ent: src.append((hex(b),ent.index(v),len(ent)))
    out.append({'tgt':hex(v),'srcs':src,'is_start':v in SSET})
print(json.dumps(out,ensure_ascii=False,indent=1)[:4000])
