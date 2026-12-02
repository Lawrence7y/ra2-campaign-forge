#!/usr/bin/env python3
# R292 rule-D recalculation of deepseek audit claims 8/10 + extra finding.
import re, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
TSV=ROOT+'/_r281_lead/insn.tsv'
rows=[]
with open(TSV,'r',newline='') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)==4: rows.append((int(p[0],16),p[1].lower(),p[2],p[3]))
idx=[r[0] for r in rows]
import bisect
def find(a):
    i=bisect.bisect_left(idx,a); return rows[i] if i<len(rows) and rows[i][0]==a else None
def rng(lo,hi): return rows[bisect.bisect_left(idx,lo):bisect.bisect_right(idx,hi)]

L=[]; CK=[]
def emit(s=''): L.append(str(s))
def chk(n,c,d=''):
    ok=bool(c); CK.append(ok); emit(('PASS' if ok else 'FAIL')+' '+n+(' | '+str(d) if d else ''))

emit('=== R292 AUDIT RECHECK (rule D) ===')
emit('rows %d'%len(rows))

# Claim 8: add esp,4 present; push esi at 0x5d67c6 not cleaned by add esp,4; pop esi at 0x5d684d
chk('0x5d5bf9 add esp,4 at 0x5d5c00',find(0x5d5c00) is not None and find(0x5d5c00)[3]=='0x4' or (find(0x5d5c00) is not None and '4' in find(0x5d5c00)[3]))
chk('0x5d67c9 add esp,4 at 0x5d67d0',find(0x5d67d0) is not None and '4' in find(0x5d67d0)[3])
chk('push esi at 0x5d67c6',find(0x5d67c6) is not None and find(0x5d67c6)[2].lower()=='push' and find(0x5d67c6)[3]=='esi')
chk('pop esi at 0x5d684d',find(0x5d684d) is not None and find(0x5d684d)[2].lower()=='pop' and find(0x5d684d)[3]=='esi')
# callee two pop ecx
callee=rng(0x7c8e17,0x7c8e24)
pops=[r[0] for r in callee if r[2].lower()=='pop' and r[3]=='ecx']
chk('callee 0x7c8e17 two pop ecx',pops==[0x7c8e22,0x7c8e23],[hex(x) for x in pops])
chk('callee ends bare ret',callee[-1][2].lower()=='ret' and callee[-1][3]=='')
emit('Claim 8 PARTIAL UPHELD: narrow cdecl claim; whole-caller stack balance not statically closed')

# Claim 10: dword stores at +0x38 cover bytes +0x38..+0x3b including +0x39
stores=[0x5d5bde,0x5d5c32,0x5d681d,0x5d6839]
for a in stores:
    r=find(a)
    chk('store 0x%x is dword [reg+0x38]'%a,r is not None and 'dword ptr' in r[3] and '0x38' in r[3],r[3] if r else None)
chk('no encoded displacement 0x39 in A interval',not any('0x39' in o for a,b,m,o in rng(0x5d5b60,0x5d5d1d)))
chk('no encoded displacement 0x39 in B interval',not any('0x39' in o for a,b,m,o in rng(0x5d67b0,0x5d688d)))
emit('Claim 10 semantic upheld: no [reg+0x39] operand, but dword +0x38 stores cover byte +0x39')

# Extra finding: push 0x58 immediately followed by call 0x7c8e17 count
hits=[]
for i,(a,b,m,o) in enumerate(rows):
    if m.lower()!='push' or o.strip()!='0x58': continue
    for j in range(i+1,min(i+7,len(rows))):
        if rows[j][2].lower()=='call' and rows[j][3].lower()=='0x7c8e17':
            hits.append((a,rows[j][0])); break
emit('push0x58-then-call 0x7c8e17 within 6: %d'%len(hits))
emit('addresses: %s'%[hex(h[0]) for h in hits])
expected=[0x48be9c,0x52cbfd,0x52ccdd,0x52cdf3,0x52cf48,0x59820c,0x5d67c9,0x6c103e,0x6c14be,0x6f4136,0x7274e4]
chk('count is 11 (not 0)',len(hits)==11,len(hits))
chk('push->call gaps are 2 or 5 bytes',all(c-p in (2,5) for p,c in hits),[hex(c-p) for p,c in hits])
chk('0x5d67c7 push0x58 next call is 0x5d67c9',(0x5d67c7,0x5d67c9) in hits)
# audit listed call-address offsets (0x48be9c, 0x5d67c9, ...); verify those are the call sites
audit_call_addrs=[0x48be9c,0x52cbfd,0x52ccdd,0x52cdf3,0x52cf48,0x59820c,0x5d67c9,0x6c103e,0x6c14be,0x6f4136,0x7274e4]
chk('audit call-address set matches recomputed call sites',sorted(c for p,c in hits)==sorted(audit_call_addrs),[hex(c) for p,c in hits])
# confirm cardB.txt E5 claim
cb=open(ROOT+'/_r292/r292p/cardB/cardB.txt','r',encoding='utf-8').read()
emit('--- cardB E5 lines ---')
for line in cb.split('\n'):
    if 'RAW_PUSH58' in line or 'SITE_5D67C9' in line or line.startswith('E5'):
        emit(line)
chk('cardB.txt contains RAW_PUSH58_THEN_CALL_COUNT 0','RAW_PUSH58_THEN_CALL_COUNT 0' in cb)
chk('cardB.txt contains SITE_5D67C9_IN_E5 False','SITE_5D67C9_IN_E5 False' in cb)

emit('')
emit('SELF-CHECK %d PASS / %d FAIL'%(sum(CK),len(CK)-sum(CK)))
open(ROOT+'/_r292/r292p/audit_recalc.txt','w',encoding='utf-8',newline='').write('\n'.join(L)+'\n')
print('PASS',sum(CK),'FAIL',len(CK)-sum(CK))
sys.exit(0 if all(CK) else 1)
