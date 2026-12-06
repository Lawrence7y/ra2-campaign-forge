# -*- coding: utf-8 -*-
"""R278 m11: who calls the mdisp=8 / mdisp=12 interface slots? pattern scan lea reg,[reg+K] then call [reg]."""
import re
rows=[]
for ln in open('/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    rows.append((int(p[0],16),p[1],p[2],p[3]))
BY={a:(m,o) for a,b,m,o in rows}
import bisect
ADS=[a for a,_,_,_ in rows]
lea=re.compile(r'^(e[a-z]{2}), \[(e[a-z]{2}) \+ (0x[0-9a-f]+|\d+)\]$')
call=re.compile(r'^dword ptr \[(e[a-z]{2})(?: \+ (0x[0-9a-f]+|\d+))?\]$')
def disp(s):
    if not s: return 0
    return int(s,16) if s.startswith('0x') else int(s)
hits8=[]; hits12=[]; hits4=[]
for i,(a,b,m,o) in enumerate(rows):
    if m!='lea': continue
    mm=lea.match(o)
    if not mm: continue
    dst,src,d=mm.group(1),mm.group(2),disp(mm.group(3))
    if dst!=src: continue
    if d not in (4,8,12): continue
    # look ahead up to 12 instructions for call dword ptr [dst] or [dst+disp]
    for j in range(i+1,min(i+13,len(rows))):
        a2,b2,m2,o2=rows[j]
        if m2 in ('ret','jmp'): break
        if m2!='call': continue
        cm=call.match(o2)
        if not cm: continue
        if cm.group(1)!=dst: continue
        rec=(hex(a),o,hex(a2),o2)
        if d==8: hits8.append(rec)
        elif d==12: hits12.append(rec)
        else: hits4.append(rec)
        break
print('=== lea reg,[reg+8] then call [reg(+k)] :',len(hits8))
for h in hits8[:40]: print('   ',h)
print('=== lea reg,[reg+0xc] then call [reg(+k)] :',len(hits12))
for h in hits12[:40]: print('   ',h)
print('=== lea reg,[reg+4] then call [reg(+k)] :',len(hits4))
for h in hits4[:20]: print('   ',h)
