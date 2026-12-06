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
def absmem(o):
    o=o.strip(); i=o.find('[')
    if i<0 or not o.endswith(']'): return None
    inner=o[i+1:-1].strip()
    if not inner.startswith('0x') or any(c in inner for c in '+-*'): return None
    try: return int(inner,16)
    except: return None

# 1) ebp clobber in bodyA
print('== ebp-dest instructions in bodyA 0x402990..0x402aea ==')
for va,size,mn,ops in md.disasm_lite(code[0x402990-base:0x402aea-base+1], 0x402990):
    o=sp(ops)
    if not o: continue
    d=o[0]
    if d.split(',')[0].strip() in ('ebp','bp','bl','ebx','bx'):
        print('  ',hex(va),size,mn,ops)
print()
# 2) absmem dest anywhere in .text touching 0x87f660..0x87f670 (partial overlapping writes)
print('== .text abs-dest touching 0x87f660..0x87f670 ==')
NONW={'cmp','test','push','call','jmp','nop','lea'}
for va,size,mn,ops in md.disasm_lite(code, base):
    if not ops: continue
    o=sp(ops); a=absmem(o[0])
    if a is not None and 0x87f660<=a<0x87f670 and mn not in NONW:
        print('  ',hex(va),size,mn,ops,'  bytes=',B[raw+va-base:raw+va-base+size].hex(' '))
print()
# 3) dword occurrence counts of key globals inside .text (catch reg-loaded address writes)
for g in (0x815e98,0x87de2c,0x87f668,0x87f665,0x87de28):
    t=struct.pack('<I',g); c=0; i=0; vas=[]
    while True:
        j=code.find(t,i)
        if j<0: break
        c+=1; vas.append(hex(base+j)); i=j+1
    print('dwordcount .text %s = %d'%(hex(g),c), vas[:4],'...' if c>4 else '')
print()
# 4) e8/e9 in .detour and whole file targeting 0x402990/0x532150/0x52cd70
print('== e8/e9 whole-file scan for 3 targets (all sections) ==')
for n_,bs,vs,rw,rz in SECS:
    seg=B[rw:rw+min(vs,rz)]
    for i in range(len(seg)-5):
        if seg[i] in (0xE8,0xE9):
            rel=struct.unpack_from('<i',seg,i+1)[0]
            t=bs+i+5+rel
            if t in (0x402990,0x532150,0x52cd70):
                print('  %s %s at %s -> %s'%(n_,'e8' if seg[i]==0xE8 else 'e9',hex(bs+i),hex(t)))
print()
# 5) 0x87f665/0x87f668 neighbourhood bytes in .data (initial values)
for a in (0x87f664,0x87f668,0x87de28,0x87de2c):
    o=sec_of(a)[1]
    print('init bytes at %s:'%hex(a),B[o:o+8].hex(' '),' dword=',hex(dw(a)))
