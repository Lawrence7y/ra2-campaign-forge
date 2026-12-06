# -*- coding: utf-8 -*-
"""R278 m09: live indirect-call displacement census over insn.tsv (mnemonic column) + slot mapping."""
import re,collections
CALL=collections.Counter(); JMP=collections.Counter()
pat=re.compile(r'^dword ptr \[(e[a-z]{2}) \+ (0x[0-9a-f]+)\]$')
tot=0; rows=[]
for ln in open('/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    mn=p[2]
    if mn not in ('call','jmp'): continue
    m=pat.match(p[3])
    if not m: continue
    tot+=1; k=int(m.group(2),16)
    (CALL if mn=='call' else JMP)[k]+=1
    rows.append((p[0],mn,m.group(1),k))
print('total call/jmp dword ptr [reg+disp] =',tot)
V={0x0:'slot0',0x4:'slot1',0x8:'slot2',0xc:'slot3',0x10:'slot4',0x14:'slot5',0x18:'slot6',
   0x1c:'slot7',0x20:'slot8',0x24:'slot9',0x28:'slot10',0x2c:'slot11',0x30:'slot12',
   0x34:'slot13',0x38:'slot14',0x3c:'slot15',0x40:'slot16',0x44:'slot17',0x48:'slot18',
   0x4c:'slot19',0x50:'slot20',0x54:'slot21',0x58:'slot22',0x5c:'slot23',0x60:'slot24',
   0x64:'slot25',0x68:'slot26'}
known=sorted([k for k in CALL if k in V]+[k for k in JMP if k in V])
print('--- vtable-slot displacements (0x00..0x68, step 4) ---')
for k in range(0,0x6c,4):
    print('  disp 0x%02x %-7s call=%5d jmp=%4d'%(k,V.get(k,'?'),CALL[k],JMP[k]))
print('--- top 12 displacement values overall ---')
c=collections.Counter()
for a,mn,r,k in rows: c[k]+=1
for k,n in c.most_common(12): print('  0x%02x -> %d %s'%(k,n,V.get(k,'')))
print('--- 0x4c9150 xrefs: which call sites target slot3/5/6/11/12 tables ---')
# vtable call sites captured earlier by value of table: we cannot know statically; report counts only
print('slot3(0xc)=%d slot5(0x14)=%d slot6(0x18)=%d slot11(0x2c)=%d slot12(0x30)=%d'%(CALL[0xc]+JMP[0xc],CALL[0x14]+JMP[0x14],CALL[0x18]+JMP[0x18],CALL[0x2c]+JMP[0x2c],CALL[0x30]+JMP[0x30]))
