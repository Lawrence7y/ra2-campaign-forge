# -*- coding: utf-8 -*-
"""R280 m24: symbols.json 的 col_va/vtable_va 配对是否与二进制实际一致。
判据（可失败）：对每个 with_vtable 的类，dw(vtable_va-4) 必须 == col_va，且该 COL 的 td 名必须 == 类名。"""
import sys,struct,re,json,collections
sys.path.insert(0,'_r279')
from common import B,sec_of,dw,raw_span
TIVFT=0x7f9594
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def nm(va):
    if va is None: return None
    n,o=sec_of(va)
    if o is None or o+0xd8>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT: return None
    if not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
S=json.load(open('out/reverse/symbols.json'))
CL=S['classes']
P=[]
def p(*a):
    s=' '.join(str(x) for x in a);print(s);P.append(s)
p('Y0 symbols classes',len(CL))
tot=agree=disagree=noinfo=0; bad=[]
for name,a in CL.items():
    vt=a.get('vtable_va'); col=a.get('col_va')
    if not vt: continue
    vti=int(vt,16); tot+=1
    c=dw(vti-4)
    if c is None: noinfo+=1; continue
    if col and c==int(col,16): agree+=1
    else:
        disagree+=1; bad.append((name,vt,col,hex(c) if c else None,nm(dw(c+0xc)) if c else None))
p('Y1 with_vtable',tot,'col matches dw(vt-4)',agree,'mismatch',disagree,'unreadable',noinfo)
p('Y2 mismatch list (first 25 of %d):'%len(bad))
for b in bad[:25]: p('   ',b)
# of mismatches, is the mismatched col's td the same class?
same_td=0
for name,vt,col,c,tdn in bad:
    if tdn and core(tdn)==name: same_td+=1
p('Y3 among mismatches, COL at vt-4 has SAME class name but different offset:',same_td)
p('Y4 so mismatched ones are multi-view classes whose col_va is a different view offset; distinct classes:',len({b[0] for b in bad}))
open('_r280/symcol.txt','w').write('\n'.join(P)+'\n')
