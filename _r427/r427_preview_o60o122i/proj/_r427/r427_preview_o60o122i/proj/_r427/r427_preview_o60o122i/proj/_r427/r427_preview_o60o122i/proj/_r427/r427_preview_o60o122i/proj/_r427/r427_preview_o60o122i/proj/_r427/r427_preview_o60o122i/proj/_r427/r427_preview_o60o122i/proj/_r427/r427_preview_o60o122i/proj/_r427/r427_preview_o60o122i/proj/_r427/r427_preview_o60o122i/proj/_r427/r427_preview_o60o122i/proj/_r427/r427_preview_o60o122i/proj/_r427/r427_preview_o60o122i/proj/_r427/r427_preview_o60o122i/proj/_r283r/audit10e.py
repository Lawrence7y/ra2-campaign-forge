import sys, struct, json, collections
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
NONW={'cmp','test','push','call','jmp','nop','lea'}
print('== fallthrough into 0x402990? decode 0x402960..0x4029a0 ==')
prev_end=None
for va,size,mn,ops in md.disasm_lite(code[0x402960-base:0x402990-base],0x402960):
    print('  ',hex(va),size,mn,ops); prev_end=va+size
print('  last instr ends at',hex(prev_end),'-> fallthrough into 0x402990' if prev_end==0x402990 else '-> NOT adjacent')
print('  raw byte at 0x40298e..0x402993:',B[raw+0x40298e-base:raw+0x402993-base].hex(' '))
print()
print('== abs-dest writes overlapping 0x87de28..0x87de30 anywhere in .text ==')
for va,size,mn,ops in md.disasm_lite(code, base):
    if not ops: continue
    o=sp(ops)
    if not o: continue
    a=absmem(o[0])
    if a is not None and mn not in NONW and not (a+size<=0x87de28 or a>=0x87de30):
        if 0x87de28<=a<0x87de30 or (a<0x87de2c<a+8):
            print('  ',hex(va),size,mn,ops)
print()
print('== byte-level writes to 0x87f665 scope check: in-bodyA/bodyB? ==')
for va in (0x40bde8,0x40be3d,0x6be365):
    print('  write at',hex(va),' inside 0x532150 body:',0x532150<=va<=0x533d1d)
print()
print('== init dwords in .data raw-backed? ==')
for a in (0x87f664,0x87f668,0x87de28,0x87de2c,0x87dd88,0x815e98):
    print('  ',hex(a),'sec',sec_of(a),'dw',hex(dw(a)) if dw(a) is not None else None)
print()
print('== symbols.json entry for 0x402990 / 0x532150 if present ==')
try:
    sj=json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))
    txt=json.dumps(sj)
    for probe in ('0x402990','402990','0x532150','532150'):
        print('  literal',probe,'in symbols.json:',probe in txt)
    if isinstance(sj,dict):
        print('  top keys:',list(sj)[:8])
except Exception as e:
    print('  symbols.json unavailable:',e)
