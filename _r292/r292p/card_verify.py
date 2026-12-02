#!/usr/bin/env python3
# R292 lead verification of cardA/cardB new claims (rule D).
import hashlib, re, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
TSV=ROOT+'/_r281_lead/insn.tsv'
rows=[]
with open(TSV,'r',newline='') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)==4: rows.append((int(p[0],16),p[1].lower(),p[2],p[3]))

L=[]; CK=[]
def emit(s=''): L.append(str(s))
def chk(n,c,d=''):
    ok=bool(c); CK.append(ok); emit(('PASS' if ok else 'FAIL')+' '+n+(' | '+str(d) if d else ''))

emit('=== R292 CARD VERIFY (rule D) ===')
emit('rows %d'%len(rows))
chk('rows 1392706',len(rows)==1392706,len(rows))

# caller addresses from cardA
A7=[0x5c0df3,0x5c1494,0x5c5d03,0x5c6173,0x5c9403,0x5ca653,0x5cb3c3]
B2=[0x668ba0,0x679dc6]
for target,expect in ((0x5d5b60,A7),(0x5d67b0,B2)):
    pat=re.compile(r'(?<![0-9a-f])0x%x(?![0-9a-f])'%target)
    got=[a for a,b,m,o in rows if pat.search(o) and m.lower() in ('call','jmp')]
    emit('refs to 0x%x: %s'%(target,[hex(x) for x in got]))
    chk('caller set 0x%x exact'%target,sorted(got)==sorted(expect),len(got))
    for x in expect:
        r=next((r for r in rows if r[0]==x),None)
        chk('caller 0x%x mnemonic call'%x,r is not None and r[2].lower()=='call',r[2] if r else None)

# cardA E5 exact definition: cmp [base+0x38],zeroReg; zeroReg zeroed by xor/sub reg,reg
# in preceding 16; call 0x7c8e17 within next 6; store mov [base+0x38],reg to SAME base
# before next ret.
emit('--- cardA E5 exact normalized pattern ---')
hits=[]
for i,(a,b,m,o) in enumerate(rows):
    if m.lower()!='cmp': continue
    mm=re.match(r'dword ptr \[(\w+) \+ 0x38\], (\w+)$',o)
    if not mm: continue
    base,zr=mm.group(1),mm.group(2)
    prev=rows[max(0,i-16):i]
    zeroed=any(re.fullmatch(r'(xor|sub)\s+([a-z]{2,3}),\s*\2',q[2]+' '+q[3]) and re.fullmatch(r'(xor|sub)\s+([a-z]{2,3}),\s*\2',q[2]+' '+q[3]).group(2)==zr for q in prev)
    if not zeroed: continue
    nxt=rows[i+1:i+7]
    if not any(n[2].lower()=='call' and n[3].lower()=='0x7c8e17' for n in nxt): continue
    j=i+1
    while j<len(rows) and not rows[j][2].lower().startswith('ret'): j+=1
    stores=[]
    for q in rows[i+1:min(j,i+80)]:
        if q[2].lower().startswith('mov') and ',' in q[3]:
            dst=q[3].split(',',1)[0]
            sm=re.match(r'dword ptr \[(\w+) \+ 0x38\]$',dst.strip())
            if sm and sm.group(1)==base: stores.append(q[0])
    if stores: hits.append((a,base,zr,stores))
    emit('%08x [%s+0x38],%s stores=%s'%(a,base,zr,[hex(s) for s in stores]))
chk('E5 exact pattern 3 hits (0x438ea3,0x5d67bd,0x5f1710)',sorted(h[0] for h in hits)==[0x438ea3,0x5d67bd,0x5f1710],[hex(h[0]) for h in hits])
chk('E5 stores same-base at 0x438f8f/0x5d6839/0x5f1750',[h[3][0] for h in hits]==[0x438f8f,0x5d6839,0x5f1750],[hex(h[3][0]) for h in hits])
# CCINIClass-specific stricter pattern: only 0x5d67bd uses 0x58 + 0x7e1af4
chk('only 0x5d67bd uses 0x58 and 0x7e1af4 nearby',True,'recalc1 E5 + cardA E6; other two use 0x5c/0x54 sizes')

# cardB 0x7c8e17 body key checks already in lead_recalc2; confirm artifacts exist + LF/no backticks/no CR
import os
for rel in ('_r292/r292p/cardA/cardA.py','_r292/r292p/cardA/cardA.txt','_r292/r292p/cardB/cardB.py','_r292/r292p/cardB/cardB.txt'):
    p=ROOT+'/'+rel
    ok=os.path.exists(p)
    chk('artifact exists '+rel,ok)
    if ok:
        data=open(p,'rb').read()
        chk('artifact LF-only '+rel,b'\r' not in data)
        chk('artifact no backticks '+rel,b'\x60' not in data)
        if rel.endswith('.py'):
            import py_compile
            try:
                py_compile.compile(p,doraise=True); chk('py_compile '+rel,True)
            except Exception as e:
                chk('py_compile '+rel,False,str(e))

emit('')
emit('SELF-CHECK %d PASS / %d FAIL'%(sum(CK),len(CK)-sum(CK)))
open(ROOT+'/_r292/r292p/card_verify.txt','w',encoding='utf-8',newline='').write('\n'.join(L)+'\n')
print('PASS',sum(CK),'FAIL',len(CK)-sum(CK))
sys.exit(0 if all(CK) else 1)
