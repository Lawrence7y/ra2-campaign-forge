# -*- coding: utf-8 -*-
"""R278 m10: corrected indirect-call displacement census (capstone prints small disp as DECIMAL)."""
import re,collections
pat=re.compile(r'^dword ptr \[(e[a-z]{2})(?: \+ (0x[0-9a-f]+|\d+))?\]$')
CALL=collections.Counter(); JMP=collections.Counter(); tot=0; sites=collections.defaultdict(list)
for ln in open('/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4 or p[2] not in ('call','jmp'): continue
    m=pat.match(p[3])
    if not m: continue
    tot+=1
    d=0
    if m.group(2):
        d=int(m.group(2),16) if m.group(2).startswith('0x') else int(m.group(2))
    c=CALL if p[2]=='call' else JMP
    c[d]+=1; sites[d].append((p[0],p[2],p[3]))
print('total call/jmp dword ptr [reg (+ disp)] =',tot)
print('--- slot map (disp/4) ---')
for k in range(0,0x6c,4):
    print('  slot%-2d disp=0x%02x call=%5d jmp=%4d total=%5d'%(k//4,k,CALL[k],JMP[k],CALL[k]+JMP[k]))
print('--- called-elsewhere: disp 0x48 / 0x2c sanity samples ---')
for d in (0x0,0x4,0x8,0xc):
    print(' disp',hex(d),'first 3:',sites[d][:3])
