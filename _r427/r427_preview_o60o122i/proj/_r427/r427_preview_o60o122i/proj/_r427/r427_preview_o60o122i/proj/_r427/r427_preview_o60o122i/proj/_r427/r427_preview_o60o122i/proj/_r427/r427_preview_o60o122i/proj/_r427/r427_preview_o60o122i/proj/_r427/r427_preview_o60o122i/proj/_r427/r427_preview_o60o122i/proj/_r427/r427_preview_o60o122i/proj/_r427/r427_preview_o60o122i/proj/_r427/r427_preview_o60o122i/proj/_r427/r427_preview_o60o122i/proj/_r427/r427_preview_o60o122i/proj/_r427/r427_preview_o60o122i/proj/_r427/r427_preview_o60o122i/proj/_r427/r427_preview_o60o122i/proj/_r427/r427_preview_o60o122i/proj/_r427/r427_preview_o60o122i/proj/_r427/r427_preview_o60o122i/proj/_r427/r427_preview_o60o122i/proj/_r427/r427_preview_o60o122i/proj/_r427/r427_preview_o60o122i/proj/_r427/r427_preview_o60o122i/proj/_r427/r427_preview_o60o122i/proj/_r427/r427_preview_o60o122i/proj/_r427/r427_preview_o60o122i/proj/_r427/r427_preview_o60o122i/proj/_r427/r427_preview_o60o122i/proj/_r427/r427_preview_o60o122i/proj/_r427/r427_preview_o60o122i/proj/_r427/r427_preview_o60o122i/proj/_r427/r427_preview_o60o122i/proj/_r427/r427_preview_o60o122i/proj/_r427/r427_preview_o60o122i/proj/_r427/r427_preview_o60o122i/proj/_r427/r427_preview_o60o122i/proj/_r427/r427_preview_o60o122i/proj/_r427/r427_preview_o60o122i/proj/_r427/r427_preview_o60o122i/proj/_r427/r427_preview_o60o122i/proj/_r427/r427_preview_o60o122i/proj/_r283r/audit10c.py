import sys, struct, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True

def sp(s):
    out=[];cur='';d=0
    for ch in s:
        if ch=='[':d+=1
        elif ch==']':d-=1
        if ch==',' and d==0: out.append(cur.strip());cur=''
        else: cur+=ch
    if cur.strip(): out.append(cur.strip())
    return out

# --- A) ebp clobber inside bodyA between 0x40299b and 0x402ad3
nm,base,vsz,raw,rsz=SECS[0]
code=B[raw:raw+min(vsz,rsz)]
a0=0x40299b-base; a1=0x402ad3-base
print('A) instructions writing ebp in 0x40299b..0x402ad3 of 0x402990:')
for va,size,mn,ops in md.disasm_lite(code[a0:a1+8], 0x40299b):
    if not ops: continue
    o=sp(ops)
    d=o[0]
    if (d=='ebp' or d.startswith('ebp ') or d.startswith('ebp,') or (d.startswith('e') and 'ebp' in d and '[' not in d and ',' not in d)) and mn not in ('cmp','test','push'):
        print('   ',hex(va),mn,ops)
    if d.startswith('bp') or d=='ebp':
        print('   W',hex(va),mn,ops)
print('   first instrs:',[(hex(v),m,o) for v,s,m,o in list(md.disasm_lite(code[0x402990-base:0x4029b0-base],0x402990))])

# --- B) dword occurrences of key VAs anywhere in file image (data-side refs)
def find_dw(v):
    t=struct.pack('<I',v); out=[]; i=0
    while True:
        j=B.find(t,i)
        if j<0: break
        va=None
        for n_,bs,vs,rw,rz in SECS:
            if rw<=j<rw+rz: va=(n_,bs+j-rw); break
        out.append(va if va else ('raw',hex(j)))
        i=j+1
    return out
for v in (0x402990,0x532150,0x52cd70,0x52cae4,0x52c95c):
    print('B) dword %s in image:'%hex(v),find_dw(v))

# --- C) 0x815e98 / 0x87de2c / 0x87f668 refs in .detour + .rdata(as 4-byte for ptr table)
for name,bs,vs,rw,rz in SECS[1:]:
    seg=B[rw:rw+min(vs,rz)]
    for tgt in (0x815e98,0x87de2c,0x87f668,0x87f665):
        t=struct.pack('<I',tgt); hits=[]
        i=0
        while True:
            j=seg.find(t,i)
            if j<0: break
            hits.append(hex(bs+j)); i=j+1
        print('C) %s dword %s x%d %s'%(name,hex(tgt),len(hits),hits[:8]))

# --- D) item8 double check: instruction count and ret boundary via re-decoding from 0x533d1d forward
print('D) 5 instrs after 0x533d1d:',[(hex(v),s,m,o) for v,s,m,o in md.disasm_lite(code[0x533d1d-base:0x533d1d-base+24],0x533d1d)])
print('D) 4 instrs before 0x532150:',[(hex(v),s,m,o) for v,s,m,o in md.disasm_lite(code[0x532150-base-12:0x532150-base],0x532150-12)])
# item1: decode from 0x402a90 to 0x402af0 raw
print('D) bodyA tail:',[(hex(v),s,m,o) for v,s,m,o in md.disasm_lite(code[0x402ac0-base:0x402af0-base],0x402ac0)])
