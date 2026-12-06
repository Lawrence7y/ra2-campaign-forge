#!/usr/bin/env python3
# R296h rule-D: lead recompute of auditor P1..P7 claims. Independent bounded checks, all assertions in one run.
import hashlib, re
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
PE='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
rows=open(TSV,encoding='utf-8',errors='replace').read().splitlines()
pd=open(PE,'rb').read()
res=[]
def chk(tag,cond,detail):
    res.append(('%s %s %s'%('PASS' if cond else 'FAIL',tag,detail)))
    print(res[-1])

# P1
calls={}; jmp_to=0
for l in rows:
    p=l.split('\t')
    if len(p)<4: continue
    addr,mn,op=p[0],p[2],p[3]
    if mn=='call' and op.strip()=='0x7d06e8': calls[addr]=p[1]
    if mn in ('jmp',) and op.strip()=='0x7d06e8': jmp_to+=1
chk('P1',set(calls)=={'7c9461','7d1063','7d33df'} and calls.get('7c9461')=='e882720000' and calls.get('7d1063')=='e880f6ffff' and calls.get('7d33df')=='e804d3ffff' and jmp_to==0,
    'call set %s enc %s jmp_to %d'%(sorted(calls),calls,jmp_to))

# P2: S1 argument push = 0x7c945d push [esp+4]; earlier push esi at 0x7c941f; no 83c60f/83e6f0 in 40 rows before call
s1win=[l for l in rows if (lambda p: len(p)>=4 and 0x7c93f3<=int(p[0],16)<=0x7c9461)(l.split('\t'))]
arg=[l for l in s1win if l.startswith('7c945d\t')]
push_esi=[l for l in s1win if l.split('\t')[2]=='push' and l.split('\t')[3].strip()=='esi']
round16=[l for l in s1win if l.split('\t')[1] in ('83c60f','83e6f0')]
chk('P2',len(arg)==1 and 'ff742404' in arg[0] and any(x.startswith('7c941f\t') for x in push_esi) and len(round16)==0,
    'arg %s push_esi %s round16 %d'%(arg, [x.split('\t')[0] for x in push_esi], len(round16)))

# P3
s2=[l for l in rows if l.startswith('7d103d\t') or l.startswith('7d1040\t')]
s3=[l for l in rows if l.startswith('7d338e\t') or l.startswith('7d3391\t')]
chk('P3',any('7d103d\t83c60f\t' in l for l in s2) and any('7d1040\t83e6f0\t' in l for l in s2) and any('7d338e\t83c60f\t' in l for l in s3) and any('7d3391\t83e6f0\t' in l for l in s3),
    's2 %s s3 %s'%(s2,s3))

# P4
jumps={}
for l in rows:
    p=l.split('\t')
    if len(p)>=4 and p[0] in ('7c9469','7d106b','7d33e7'): jumps[p[0]]=(p[1],p[2],p[3])
chk('P4',set(jumps)=={'7c9469','7d106b','7d33e7'} and jumps['7c9469'][2].strip()=='0x7c9449' and jumps['7d106b'][2].strip()=='0x7d0f75' and jumps['7d33e7'][2].strip()=='0x7d33fd',
    'jumps %s'%jumps)

# P5 real fallthrough: predecessor lands on target and is not ret/jmp/jcc
for t in ['7d06be','7d06e2']:
    ti=int(t,16); ft=[]
    for l in rows:
        p=l.split('\t')
        if len(p)<4: continue
        try: a=int(p[0],16); bl=len(p[1])//2
        except: continue
        if a+bl==ti and p[2]!='ret' and p[2]!='jmp' and not p[2].startswith('j'): ft.append(l)
    direct=[l for l in rows if (lambda p: len(p)>=4 and p[2] in ('call','jmp') and p[3].strip()=='0x'+t)(l.split('\t'))]
    hits=[l for l in rows if (lambda p: len(p)>=4 and t in p[3])(l.split('\t'))]
    chk('P5 '+t,len(ft)==0 and len(direct)==0 and len(hits)==0,
        'ft %d direct %d hits %d'%(len(ft),len(direct),len(hits)))

# P6
slot=[]
for l in rows:
    p=l.split('\t')
    if len(p)>=4 and 'b782c8' in p[3]: slot.append(l)
w=[l for l in slot if (lambda p: p[2]=='mov' and p[3].split(',')[0].strip().endswith('[0xb782c8]'))(l.split('\t'))]
chk('P6',len(slot)==4 and len(w)==1 and w[0].startswith('7d06d2\t'),
    'refs %d writes %d at %s'%(len(slot),len(w),[x.split('\t')[0] for x in w]))

# P7 PE anchors vs TSV bytes
anchors=['7c9461','7d1063','7d33df','7d06be','7d06c6','7d06d2','7d06e2','7d06e8','7d06f5']
bad=[]
for a in anchors:
    off=int(a,16)-0x400000
    b=pd[off:off+16].hex()
    tl=[l for l in rows if l.startswith(a+'\t')]
    tb=tl[0].split('\t')[1] if tl else ''
    if not b.startswith(tb.lower()) or b==pd[off+1:off+17].hex(): bad.append((a,b,tb))
chk('P7',len(bad)==0,'anchors %d mismatches %s'%(len(anchors),bad))

sha=hashlib.sha256(('\n'.join(res)+'\n').encode()).hexdigest()
print('RULE_D_SHA256',sha)
chk('ALL',all(x.startswith('PASS') for x in res),'checks %d'%len(res))
open('/home/t628/projects/ra2-campaign-forge/_r296h/audit/ruleD_recompute_out.txt','w').write('\n'.join(res)+'\nRULE_D_SHA256 '+sha+'\n')
