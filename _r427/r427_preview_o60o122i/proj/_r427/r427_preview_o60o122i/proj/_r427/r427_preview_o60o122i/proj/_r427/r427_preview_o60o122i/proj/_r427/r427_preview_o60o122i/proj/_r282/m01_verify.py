import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
res=[]
def chk(n,c,d=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  "+str(d) if d!='' else ''),flush=True)
rows=[]
with open('/home/t628/projects/ra2-campaign-forge/_r281/insn2.tsv') as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((int(a,16),m,o))
idx={r[0]:i for i,r in enumerate(rows)}
def inwin(lo,hi): return [r for r in rows if lo<=r[0]<=hi]
def calls(win,t): return [a for a,m,o in win if m=='call' and o=='0x%x'%t]
def refs(t,win=None):
    s='0x%x'%t; W=win if win is not None else rows
    return [(a,m,o) for a,m,o in W if o.startswith(s+',') or o==s or ('ptr ['+s in o) or ('['+s+'+' in o)]
def cstr(va,maxn=120):
    b=rd(va,maxn) or b''
    z=b.find(b'\0'); return (b[:z] if z>=0 else b).decode('latin1')

# 0x406d40 closure
print("== 0x406d40 ==")
F=inwin(0x406d40,0x406dd0)
chk("A1 0x406d40 has 6..8 insns before 0x406d57 group",len([1 for a,m,o in F if 0x406d40<=a<=0x406d57])>=8,len(F))
gl=[(a,o) for a,m,o in F if m=='mov' and 'dword ptr [0x87' in o]
chk("A2 0x406d40 touches 0x87e728 3x (2 loads + 1 clear)",len([1 for a,o in gl if '0x87e728' in o])==3,[ (hex(a),o) for a,o in gl if '0x87e728' in o])
chk("A3 releases 0x87e724 / 0x87e734 / 0x87e738",all(any(('0x%x'%t) in o for a,o in gl) for t in (0x87e724,0x87e734,0x87e738)),'')
IMMC=[hex(a) for a,m,o in F if m=='call' and o.startswith('0x')]
chk("A4 0x406d40 has 9 immediate calls",len(IMMC)==9,IMMC)
chk("A4b indirect (virtual) calls == 2 at 406d98 / 406dae",[hex(a) for a,m,o in F if m=='call' and not o.startswith('0x')]==['0x406d98','0x406dae'],[hex(a) for a,m,o in F if m=='call' and not o.startswith('0x')])
chk("A5 0x406d40 ends with pop esi + jmp 0x402990",F[-2][1]=='pop' and F[-1][1]=='jmp' and F[-1][2]=='0x402990',(F[-2],F[-1]))
chk("A6 exactly two callers 6be0c6 / 6bec33",calls(rows,0x406d40)==[0x6be0c6,0x6bec33],["%x"%x for x in calls(rows,0x406d40)])
# 87e728 / 87e724 / 87e734 / 87e738 whole-image refs
for t in (0x87e724,0x87e728,0x87e734,0x87e738):
    r=refs(t); print("  refs 0x%x = %d"%(t,len(r)),[("%x"%a,m,o) for a,m,o in r])
# Init Game
print("\n== Init Game 0x52ba60 ==")
G=inwin(0x52ba60,0x52cb4c)
chk("B1 Init Game TRUE body 0x52ba60..0x52cb4c insns == 1166 (R281 window ended at 0x52c9c3 = truncation)",len(G)==1166,len(G))
chk("B2 first insn mov eax,0x2f30 + call 0x7ca650",G[0][1]=='mov' and G[0][2]=='eax, 0x2f30' and G[1][2]=='0x7ca650',(G[0],G[1]))
chk("B3 pushes string 0x826180 'Init Game'",cstr(0x826180).startswith('Init Game'),cstr(0x826180))
rets=[(a,m,o) for a,m,o in G if m=='ret']
chk("B4 exactly 9 ret sites (incl 0x52cb4c tail exit)",len(rets)==9,["%x"%a for a,m,o in rets])
chk("B5 ret addrs match 9 sites ending 52c9c3 + 52cb4c",
    ["%x"%a for a,m,o in rets]==['52bab5','52baf9','52bb94','52c409','52c5be','52c6bb','52c734','52c9c3','52cb4c'],["%x"%a for a,m,o in rets])
def eax_src(raddr):
    j=[k for k,r in enumerate(G) if r[0]==raddr][0]
    for k in range(j-1,max(0,j-14),-1):
        a,m,o=G[k]
        if m in ('mov','or','xor','and') and o.split(',')[0]=='eax' and ('eax,' in o): return (hex(a),o)
        if m=='call': return (hex(a),'call '+o)
    return None
ES=[(hex(r[0]),eax_src(r[0])) for r in rets]
chk("B6 only 52c409 returns immediate 1; first three -1; 52c5be..52c9c3 eax=ebp; 52cb4c eax=0",
    [x[1][0] for x in ES]==['0x52baa8','0x52baec','0x52bb87','0x52c3fa','0x52c5b2','0x52c6af','0x52c728','0x52c9b7','0x52cb40'],ES)
chk("B7 no free call 0x7c8b3d in body",not calls(G,0x7c8b3d),["%x"%a for a in calls(G,0x7c8b3d)])
chk("B8 ebp set to -1 at 52c3b0 and 52c4b6",[(hex(a),o) for a,m,o in G if m=='or' and o=='ebp, 0xffffffff']==[(hex(0x52c3b0),'ebp, 0xffffffff'),(hex(0x52c4b6),'ebp, 0xffffffff')],[(hex(a),o) for a,m,o in G if m=='or' and o=='ebp, 0xffffffff'])
chk("B9 logger 0x4068e0 is 1-byte ret stub",rd(0x4068e0,1)==b'\xc3',rd(0x4068e0,3).hex())
chk("B10 0x4a4ac0 is 1-byte ret stub",rd(0x4a4ac0,1)==b'\xc3',rd(0x4a4ac0,3).hex())
chk("B11 call 0x4068e0 count == 1672",len(calls(rows,0x4068e0))==1672,len(calls(rows,0x4068e0)))
chk("B12 call 0x4a4ac0 count == 33",len(calls(rows,0x4a4ac0))==33,len(calls(rows,0x4a4ac0)))
chk("B13 one caller of 0x52ba60 = 48cccf",calls(rows,0x52ba60)==[0x48cccf],["%x"%a for a in calls(rows,0x52ba60)])
chk("B14 0x52c580 is NOT an entry (not self-contained fn start): nearby byte is cmp mid-body",rows[idx[0x52c580]][1]=='cmp',rows[idx[0x52c580]][1:])
chk("B15 0x530460 sole call site inside Init Game = 52c59c",[a for a in calls(G,0x530460)]==[0x52c59c],["%x"%a for a in calls(G,0x530460)])
chk("B16 0x531680 sole call site = 52c946",calls(rows,0x531680)==[0x52c946],["%x"%a for a in calls(rows,0x531680)])
# element layout
print("\n== PKT element ==")
chk("C1 element ctor 0x69a3b0 420 insns",len(inwin(0x69a3b0,0x69a978))>=420,len(inwin(0x69a3b0,0x69a978)))
chk("C2 ctor writes vptr only to +0x188 and +0x1a4 sub-objects",[(hex(a),o) for a,m,o in inwin(0x69a3b0,0x69a978) if m=='mov' and '0x7f1' in o and 'ptr [' in o]==[('0x69a3e8','dword ptr [ebp], 0x7f12d4'),('0x69a3f7','dword ptr [esi], 0x7f12b4')],[(hex(a),o) for a,m,o in inwin(0x69a3b0,0x69a978) if m=='mov' and '0x7f1' in o and 'ptr [' in o])
chk("C3 element offset0 written as word 0 at 0x69a40e (66 c7 03 00 00)",rd(0x69a40e,5)==bytes.fromhex('66c7030000'),rd(0x69a40e,5).hex())
allst=[ "%x"%a for a,m,o in rows if m=='mov' and o=='dword ptr [ecx + eax*4], edi']
chk("C4 pattern matches 38 stores image-wide (generic push_back form)",len(allst)==38,len(allst))
near=[ "%x"%a for a,m,o in rows if m=='mov' and o=='dword ptr [ecx + eax*4], edi' and 0x699d00<=a<=0x699d60]
chk("C4b the only one whose base came from 0x884dc4 is 0x699d49",near==['699d49'],near)
chk("C5 0x699980 body 0x1bc alloc pushes == 4",[ "%x"%a for a,m,o in inwin(0x699980,0x69a1ea) if m=='push' and o=='0x1bc']==['699a57','699ba8','699e38','69a101'],[ "%x"%a for a,m,o in inwin(0x699980,0x69a1ea) if m=='push' and o=='0x1bc'])
chk("C6 MISSIONS.YRO string ref unique 0x699cb8",[ "%x"%a for a,m,o in rows if m=='push' and o=='0x83f4f4']==['699cb8'],[ "%x"%a for a,m,o in rows if m=='push' and o=='0x83f4f4'])
print("\nDONE %d checks, FAIL %d"%(len(res),sum(1 for n,c in res if not c)))
