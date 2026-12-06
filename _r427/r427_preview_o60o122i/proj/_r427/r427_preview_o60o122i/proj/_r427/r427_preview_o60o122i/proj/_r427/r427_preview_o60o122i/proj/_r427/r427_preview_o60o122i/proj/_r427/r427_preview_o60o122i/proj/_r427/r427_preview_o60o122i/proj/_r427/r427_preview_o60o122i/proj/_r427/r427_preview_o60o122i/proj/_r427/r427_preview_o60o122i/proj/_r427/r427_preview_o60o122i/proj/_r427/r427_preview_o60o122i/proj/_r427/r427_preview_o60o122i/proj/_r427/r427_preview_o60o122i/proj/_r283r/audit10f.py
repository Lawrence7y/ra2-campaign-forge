import sys, struct, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
nm,base,vsz,raw,rsz=SECS[0]
code=B[raw:raw+min(vsz,rsz)]
def sp(s):
    out=[];cur='';d=0
    for ch in s:
        if ch=='[':d+=1
        elif ch==']':d-=1
        if ch==',' and d==0: out.append(cur.strip());cur=''
        else: cur+=ch
    if cur.strip(): out.append(cur.strip())
    return out

def linear(start, stop):
    """decode from start, stop at first instruction at/after stop; report count and .byte count"""
    instrs=[]; bad=0; jumped=False
    for va,size,mn,ops in md.disasm_lite(code[start-base:stop-base], start):
        instrs.append((va,size,mn,ops))
        if mn=='.byte': bad+=1
        if va+size==stop: break
    return instrs,bad

# item1 / item8 exact linear decodes
A,badA=linear(0x402990,0x402aea+1)
print('A1 body 0x402990..0x402aea: count=%d byte_desync=%d last=%s rets=%d first=%s'%(
   len(A),badA,(hex(A[-1][0]),A[-1][2],A[-1][3]),
   sum(1 for x in A if x[2].startswith('ret')),
   (hex(A[0][0]),A[0][2],A[0][3])))
print('A1 nops after ret:',[(hex(a),m) for a,s,m,o in A if a>0x402aea], ' bytes 0x402aeb..:',B[raw+0x402aeb-base:raw+0x402af0-base].hex(' '))
print()
Bd,badB=linear(0x532150,0x533d1d+1)
print('A8 body 0x532150..0x533d1d: count=%d byte_desync=%d last=%s rets=%d'%(
   len(Bd),badB,(hex(Bd[-1][0]),Bd[-1][2],Bd[-1][3]),
   sum(1 for x in Bd if x[2].startswith('ret'))))
calls=[x for x in Bd if x[2]=='call']
imm=[];ind=collections.Counter()
for a,s,m,o in calls:
    osl=sp(o)
    if osl and osl[0].startswith('0x') and '[' not in osl[0]: imm.append(int(osl[0],16))
    else: ind[osl[0] if osl else o]+=1
print('A8 calls=%d imm=%d distinct_imm=%d ind=%d forms=%s'%(len(calls),len(imm),len(set(imm)),sum(ind.values()),dict(ind)))
print('A8 imm targets:',sorted(hex(t) for t in set(imm)))
print()
# item2: any branch whose target lands in the NOP padding 0x402986..0x40298f (fallthrough entry)
print('A2 branch-targets landing in 0x402980..0x402990 (whole .text):')
found=[]
for va,size,mn,ops in md.disasm_lite(code, base):
    if not ops: continue
    osl=sp(ops)
    if not osl: continue
    t=None
    last=osl[-1].strip()
    if last.startswith('0x') and '[' not in last and mn in ('call','jmp','je','jne','jz','jnz','ja','jb','jae','jbe','jg','jl','jge','jle','js','jns','jo','jno','jp','jnp','jecxz','loop','loope','loopne'):
        try: t=int(last,16)
        except: t=None
    if t is not None and 0x402980<=t<0x402990: found.append((hex(va),mn,ops,hex(t)))
print('  ',found if found else 'NONE')
print('  context before 0x402990 (0x402970..0x402990):',[(hex(a),m,o) for a,s,m,o in md.disasm_lite(code[0x402970-base:0x402990-base],0x402970)])
print()
print('A2 context around 0x406dcc (0x406dc0..0x406dd8):',[(hex(a),s,m,o) for a,s,m,o in md.disasm_lite(code[0x406dc0-base:0x406dd8-base],0x406dc0)])
print()
print('A10 context 0x52cad8..0x52caf0:',[(hex(a),s,m,o) for a,s,m,o in md.disasm_lite(code[0x52cad8-base:0x52caf0-base],0x52cad8)])
print('A10 context 0x52c950..0x52c968:',[(hex(a),s,m,o) for a,s,m,o in md.disasm_lite(code[0x52c950-base:0x52c968-base],0x52c950)])
print()
print('A9 0x87f665 BYTE-write check in body[0x532150,0x533d1d]:')
inb=[(hex(va),mn,ops) for va,size,mn,ops in Bd if '0x87f665' in ops]
print('   ',inb[:6],' total',len(inb))
print('A9 0x87f665 writes anywhere in .text (byte store or dword overlap 0x87f664/0x87f668):')
for va,size,mn,ops in md.disasm_lite(code, base):
    if not ops or '0x87f66' not in ops: continue
    osl=sp(ops)
    if not osl: continue
    d=osl[0].strip()
    if d.startswith('byte ptr [0x87f665]') or (size>=4 and d.endswith(']') and d!='lea'):
        a=None
        if '[0x' in d:
            try: a=int(d[d.index('[0x')+1:d.rindex(']')],16)
            except: a=None
        if a is not None and a<=0x87f668<a+size or (a is not None and 0x87f665-3<=a<=0x87f665+3):
            print('   ',hex(va),size,mn,ops)
