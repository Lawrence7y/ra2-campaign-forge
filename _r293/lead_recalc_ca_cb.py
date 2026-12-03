#!/usr/bin/env python3
# Lead independent recalc for R293CA/CB. One invocation, all evidence + controls.
import json, struct, hashlib, os, re, sys
from collections import defaultdict
ROOT='/home/t628/projects/ra2-campaign-forge'
EXE=ROOT+'/ra2bench/gamemd.exe'
SYM=ROOT+'/out/reverse/symbols.json'
buf=open(EXE,'rb').read()
sym=json.load(open(SYM))
sha=lambda p: hashlib.sha256(open(p,'rb').read()).hexdigest()
import pefile
pe=pefile.PE(EXE)
IMAGE=pe.OPTIONAL_HEADER.ImageBase
secs=[]
for s in pe.sections:
    secs.append((s.Name.rstrip(b'\0').decode(), IMAGE+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
def off(va):
    for n,a,vs,pr,rs in secs:
        if a<=va<a+vs: return pr+(va-a)
    raise ValueError(hex(va))
def secof(va):
    for n,a,vs,pr,rs in secs:
        if a<=va<a+vs: return n
    return None
def rd(va,n): return buf[off(va):off(va)+n]
text=[s for s in secs if s[0]=='.text'][0]
TVA,TSZ,TRA,TRS=text[1],text[2],text[3],text[4]
tb=buf[TRA:TRA+min(TSZ,TRS)]
import capstone
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
md.detail=False
# lite full scan: collect all E8/E9 edges and instruction starts with size
land=defaultdict(list)
starts={}
for ins in md.disasm(tb,TVA):
    starts[ins.address]=ins.size
    if ins.mnemonic in ('call','jmp') and ins.op_str.startswith('0x'):
        try: land[int(ins.op_str,16)].append((ins.address,ins.mnemonic))
        except: pass
md.detail=True
def insns(a,b):
    for i in md.disasm(buf[off(a):off(b)],a): yield i
out={}
out['sha']={'exe':sha(EXE),'sym':sha(SYM)}
out['sections']=secs
# Q2: vtable 0x7eee74 metadata
cls=sym['classes']['InitializerBase@MultiplayerGameMode']
out['q2_vtable']=cls
VT=0x7eee74
# rdata dword hits
pat=struct.pack('<I',VT)
rdata=[s for s in secs if s[0] in ('.rdata',)]
rhits=[]
for n,a,vs,pr,rs in rdata:
    data=buf[pr:pr+rs]
    for m in re.finditer(re.escape(pat),data):
        rhits.append(hex(a+m.start()))
out['q2_rdata_hits']=rhits
# vptr writes in .text via lite: any instruction operand containing imm 0x7eee74
vwrites=[]
for ins in md.disasm(tb,TVA):
    if ('0x7eee74' in ins.op_str or '0x%x'%VT in ins.op_str) and ins.mnemonic in ('mov','mov dword','movd'):
        vwrites.append({'addr':hex(ins.address),'bytes':ins.bytes.hex(),'text':ins.mnemonic+' '+ins.op_str})
out['q2_vptr_imm_text']=vwrites
# direct edges to vfuncs
vf=[int(x,16) for x in cls['vfuncs']]
out['q2_direct_edges']={hex(v):{'count':len(land[v]),'first10':[[hex(a),m] for a,m in land[v][:10]]} for v in vf}
# function window 0x5d7589..0x5d7cc8 indirect slot reads disp 0/4
win=list(insns(0x5d7589,0x5d7cc8))
ind=[]
for i in win:
    s=i.mnemonic+' '+i.op_str
    if i.mnemonic in ('call','jmp') and ('[' in i.op_str) and ('+ 0x0]' in i.op_str or '+ 0x4]' in i.op_str or i.op_str.endswith(']')):
        ind.append({'addr':hex(i.address),'bytes':i.bytes.hex(),'text':s})
out['q2_indirect_slot']=ind
out['q2_direct_call_to_vfunc_in_win']=[[hex(i.address),i.mnemonic,i.op_str] for i in win if i.mnemonic=='call' and i.op_str in [hex(v) for v in vf]]
# positive control: known 0x5d7582
pc=[{'addr':hex(i.address),'bytes':i.bytes.hex(),'text':i.mnemonic+' '+i.op_str} for i in insns(0x5d757c,0x5d758a) if i.address==0x5d7582]
out['q2_pos_control']=pc
# negative control: impossible VA 0x7eee78 imm32 in .text
neg=0
for m in re.finditer(re.escape(struct.pack('<I',0x7eee78)),tb): neg+=1
out['q2_neg_control_imm32_7eee78_count']=neg
# Q1: six callers of 0x5d7590
SITES=[0x5d7d5a,0x5d7d86,0x5d7db2,0x5d7dde,0x5d7e0a,0x5d7e36]
# find enclosing function: scan backwards from site for ret/int3 boundary then next instruction start
def enclosing(site):
    # walk back by prior instruction using starts dict: find greatest key < site with key+size==something; simpler: scan backward byte-wise to last c3/c2 or cc aligned as instruction end
    # use lite disasm from a conservative window start
    for back in range(0x600,0,-1):
        a=site-back
        if a<TVA: continue
        try:
            il=list(md.disasm(buf[off(a):off(site+8)],a))
        except: continue
        cands=[i for i in il if i.address<=site and i.mnemonic in ('ret','retf','int3','jmp')]
        if cands:
            last=cands[-1]
            nxt=[i for i in il if i.address>last.address]
            if nxt: return nxt[0].address
    return None
def find_end(start):
    # first ret/int3 after start using lite
    for i in md.disasm(buf[off(start):off(min(start+0x800,0x5d8000))],start):
        if i.mnemonic in ('ret','retf','int3'): return i.address+i.size
    return None
vtset={}
for name,c in sym['classes'].items():
    v=c.get('vtable_va')
    if v:
        try: vtset[int(v,16)]=name
        except: pass
q1=[]
for site in SITES:
    st=enclosing(site); en=find_end(st) if st else None
    prev=[]
    for i in insns(st,site+5):
        if i.address<=site: prev.append({'a':hex(i.address),'b':i.bytes.hex(),'t':i.mnemonic+' '+i.op_str})
    # esp+8 write census: textual mov [esp+8], ...
    w=[p for p in prev if re.search(r'mov.*\[esp \+ 0x8\]',p['t'])]
    imm=[]
    for p in prev:
        for m in re.finditer(r'0x([0-9a-f]{6,8})\b',p['t']):
            v=int(m.group(1),16)
            if v in vtset and secof(v)=='.rdata': imm.append((p['a'],vtset[v],hex(v)))
    # callers of st
    callers=land.get(st,[]) if st else []
    q1.append({'site':hex(site),'start':hex(st) if st else None,'end':hex(en) if en else None,
               'esp8_writes':w,'vtable_imm_in_window':imm,'direct_edges_into_func':len(callers),
               'first_callers':[[hex(a),m] for a,m in callers[:6]],'last8':prev[-8:]})
out['q1']=q1
# Q1 pos control: vptr write 0x5d7582 must be caught by detector
pcs=[]
for i in insns(0x5d757c,0x5d758a):
    for m in re.finditer(r'0x([0-9a-f]{6,8})\b',i.op_str):
        v=int(m.group(1),16)
        if v in vtset: pcs.append((hex(i.address),vtset[v],hex(v)))
out['q1_pos_control']=pcs
# Q1 neg control disjoint window 0x5ea0a7..0x5ea7e6 vtable imm count
negc=0
for i in insns(0x5ea0a7,0x5ea7e6):
    for m in re.finditer(r'0x([0-9a-f]{6,8})\b',i.op_str):
        if int(m.group(1),16) in vtset: negc+=1
out['q1_neg_control']=negc
print(json.dumps(out,ensure_ascii=False,indent=2))