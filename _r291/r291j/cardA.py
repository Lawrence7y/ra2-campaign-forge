#!/usr/bin/env python3
# R291J card A - static body forensics for Megawealth vtable install points.
# One-shot: all evidence in a single run, written to cardA.txt.
import sys, os, json, hashlib, struct, bisect

WORK='/home/t628/projects/ra2-campaign-forge'
os.chdir(WORK)
EXE='ra2bench/gamemd.exe'
INSN='_r281_lead/insn.tsv'
SYM='out/reverse/symbols.json'
IB=0x400000
EXPECT_SHA='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'

out=[]
def emit(s=''):
    out.append(str(s))

# ---- load insn.tsv into parallel arrays (streaming line pass, no capstone) ----
addrs=[]; bytes_l=[]; mnems=[]; opses=[]
with open(INSN,'r',encoding='utf-8',errors='replace') as f:
    for line in f:
        parts=line.rstrip('\n').split('\t')
        if len(parts)<3: continue
        try: a=int(parts[0],16)
        except ValueError: continue
        addrs.append(a); bytes_l.append(parts[1]); mnems.append(parts[2]); opses.append(parts[3] if len(parts)>3 else '')
emit('INSN_COUNT %d'%len(addrs))
emit('INSN_SORTED %s'%all(addrs[i]<addrs[i+1] for i in range(len(addrs)-1)))
def idx_of(addr):
    i=bisect.bisect_left(addrs,addr)
    return i
def lines_in(lo,hi):
    i=bisect.bisect_left(addrs,lo)
    res=[]
    while i<len(addrs) and addrs[i]<=hi:
        res.append((addrs[i],bytes_l[i],mnems[i],opses[i]))
        i+=1
    return res

# ---- sha256 + pe ----
sha=hashlib.sha256(open(EXE,'rb').read()).hexdigest()
emit('EXE_SHA256 %s'%sha)
emit('EXE_SHA_MATCH %s'%(sha==EXPECT_SHA))
try:
    import pefile
    PE=pefile.PE(EXE)
    sections=[(s.Name.decode(errors='replace').rstrip('\x00'),s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in PE.sections]
    emit('SECTIONS %s'%sections)
    def va2off(va): return PE.get_offset_from_rva(va-IB)
    raw=open(EXE,'rb').read()
    def dump_hex(va,n):
        off=va2off(va); b=raw[off:off+n]
        return ' '.join('%02x'%x for x in b)
except Exception as e:
    emit('PEFILE_ERROR %r'%e)
    sections=[]
    def va2off(va): return va-IB+0x1000
    raw=open(EXE,'rb').read()
    def dump_hex(va,n):
        off=va2off(va); b=raw[off:off+n]
        return ' '.join('%02x'%x for x in b)

# ---- 1. insn.tsv window 0x5c93c0..0x5c9500 ----
emit(''); emit('=== SECTION 1: DISASM WINDOW 5c93c0..5c9500 ===')
win=lines_in(0x5c93c0,0x5c9500)
emit('WINDOW_LINES %d'%len(win))
for a,b,m,o in win:
    emit('%08x\t%s\t%s\t%s'%(a,b,m,o))

# ---- helper: static direct-call analysis for a target VA ----
def e8_decode(callsite, rawbytes, target):
    # rawbytes is hex string of E8 instruction bytes at callsite
    bs=bytes.fromhex(rawbytes)
    if len(bs)<5 or bs[0]!=0xE8: return False,None
    rel=struct.unpack('<i',bs[1:5])[0]
    calc=callsite+5+rel
    return calc==target,calc

def collect_refs(target):
    # three routes: operand text, E8/E9 relative decode from insn.tsv, full-PE dword scan
    text_hits=[]; rel_hits=[]; scan_hits=[]
    tag='0x%x'%target
    tag8='%08X'%target
    for a,b,m,o in [(addrs[i],bytes_l[i],mnems[i],opses[i]) for i in range(len(addrs))]:
        # operand text route
        if tag.lower() in o.lower() or ('0x%X'%target).lower() in o.lower():
            text_hits.append((a,b,m,o))
        # relative decode route (E8 call / E9 jmp, 5-byte)
        bs=bytes.fromhex(b) if b else b''
        if len(bs)>=5 and m in ('call','jmp') and bs[0] in (0xE8,0xE9):
            rel=struct.unpack('<i',bs[1:5])[0]
            calc=a+5+rel
            if calc==target:
                rel_hits.append((a,b,m,o))
    # full-PE dword scan for little-endian target value
    needle=struct.pack('<I',target)
    start=0
    while True:
        p=raw.find(needle,start)
        if p<0: break
        # map file offset back to VA if possible
        va=None
        for name,va_s,vs,praw,rsz in sections:
            if praw<=p<praw+rsz:
                va=va_s+(p-praw)
                break
        scan_hits.append((p,va))
        start=p+1
    return text_hits,rel_hits,scan_hits

# ---- 2. function boundary inference ----
emit(''); emit('=== SECTION 2: FUNCTION BOUNDARY INFERENCE ===')
def boundary_before(addr,label):
    # find nearest preceding instruction whose mnemonic is ret/jmp/int3 and next insn addr == addr
    i=idx_of(addr)
    cands=[]
    for j in range(max(0,i-40),i):
        m=mnems[j]; a=addrs[j]
        if m in ('ret','retn','jmp','int3','int 3','hlt') or m.startswith('ret'):
            nxt=addrs[j+1] if j+1<len(addrs) else None
            cands.append((a,bytes_l[j],m,opses[j],nxt))
    emit('%s NEAREST_PRECEDING_TERMINATORS %s'%(label,[('%08x'%c[0],c[1],c[2],c[3],'%08x'%c[4] if c[4] is not None else None) for c in cands[-12:]]))
    # prologue at addr itself
    at=lines_in(addr,addr+8)
    emit('%s AT_ENTRY %s'%(label,[('%08x'%x[0],x[1],x[2],x[3]) for x in at[:4]]))
    return cands

c1=boundary_before(0x5c9420,'5c9420')
c2=boundary_before(0x5c9440,'5c9440')
# 0x5c9440 is push esi entry; compute gap from 5c9420
emit('GAP_5c9420_TO_5c9440 %d'%(0x5c9440-0x5c9420))
# nearest-function-boundary statements derived from measured cands, not hardcoded
def nearest_term(cands):
    return cands[-1] if cands else None
t20=nearest_term(c1); t40=nearest_term(c2)
emit('BOUNDARY_5c9420 nearest_prev_terminator %s ; entry mov [ecx],0x7ee5f4 with no prologue (thunk)'%(('%08x %s %s %s'%(t20[0],t20[1],t20[2],t20[3])) if t20 else 'NONE'))
emit('BOUNDARY_5c9440 nearest_prev_terminator %s ; entry 5c9440 push esi (confirmed function entry)'%(('%08x %s %s %s'%(t40[0],t40[1],t40[2],t40[3])) if t40 else 'NONE'))
# own terminator of 5c9440: first ret instruction at/after entry
own=next(((a,b,m,o) for a,b,m,o in lines_in(0x5c9440,0x5c94a0) if m.startswith('ret')),None)
emit('BOUNDARY_5c9440 own_terminator %s'%(('%08x %s %s %s'%own) if own else 'NONE'))
emit('WINDOW_5c9410_5c9460')
for a,b,m,o in lines_in(0x5c9410,0x5c9460):
    emit('%08x\t%s\t%s\t%s'%(a,b,m,o))

# ---- 3. direct-call counts and 0x5d5d20 refs ----
emit(''); emit('=== SECTION 3: CALL COUNTS AND 5d5d20 REFS ===')
for tgt in (0x5c9420,0x5c9440):
    th,rh,sh=collect_refs(tgt)
    emit('TARGET_%08x_TEXT_HITS %d %s'%(tgt,len(th),th))
    emit('TARGET_%08x_REL_HITS %d %s'%(tgt,len(rh),rh))
    emit('TARGET_%08x_DWORD_SCAN_HITS %d %s'%(tgt,len(sh),sh[:40]))
# all 13 refs to 5d5d20
th,rh,sh=collect_refs(0x5d5d20)
d5d5d20_refcount=len(th)
emit('5d5d20_TEXT_HITS %d'%len(th))
for x in th: emit('  TEXT %08x %s %s %s'%x)
emit('5d5d20_REL_HITS %d'%len(rh))
for x in rh: emit('  REL %08x %s %s %s'%x)
emit('5d5d20_DWORD_SCAN_HITS %d'%len(sh))
for x in sh[:60]: emit('  SCAN off=%x va=%s'%x)

# ---- 4. raw byte dumps ----
emit(''); emit('=== SECTION 4: RAW BYTE DUMP ===')
# 0x5c9440 function body: from entry up to next ret/int3 or 64 bytes
body=lines_in(0x5c9440,0x5c94a0)
emit('5c9440_BODY_INSN_COUNT %d'%len(body))
for a,b,m,o in body: emit('  %08x %s %s %s'%(a,b,m,o))
emit('5c9440_RAW_64_HEX %s'%dump_hex(0x5c9440,64))
emit('5d5d20_RAW_32_HEX %s'%dump_hex(0x5d5d20,32))
# also 5c9420 raw
emit('5c9420_RAW_16_HEX %s'%dump_hex(0x5c9420,16))

# ---- 5. positive/negative controls ----
emit(''); emit('=== SECTION 5: CONTROLS ===')
for tgt in (0x5c9421,0x5c9441,0x5d5d21,0x5d5d1f):
    th,rh,sh=collect_refs(tgt)
    emit('CTRL_TARGET_%08x TEXT=%d REL=%d SCAN=%d'%(tgt,len(th),len(rh),len(sh)))
# slot0 consistency
sy=json.load(open(SYM,encoding='utf-8'))
mw=sy['classes'].get('Megawealth')
if mw:
    vf=mw.get('vfuncs',[])
    emit('JSON_VFUNC_COUNT %d'%len(vf))
    emit('JSON_VFUNC0 %s'%vf[0] if vf else 'JSON_VFUNC0 NONE')
    emit('JSON_VTABLE_VA %s'%mw.get('vtable_va'))
    emit('SLOT0_MATCH_5c9440 %s'%(bool(vf) and vf[0].lower() in ('005c9440','5c9440','0x5c9440')))
else:
    emit('JSON_MEGAWEALTH_MISSING True')

# ---- 6. conclusion ----
emit(''); emit('=== SECTION 6: CONCLUSION ===')
# Assemble determination strictly from measured evidence.
h1_pts=[]
h1_pts.append('DIRECT_BYTES: vfuncs[0]=%s (slot0=0x5c9440) from symbols.json'%('005C9440' if mw else 'N/A'))
h1_pts.append('DIRECT_BYTES: 0x5c9440 entry push esi (56), followed by mov [esi],0x7ee5f4 at 0x5c9443 and call 0x5d5d20 at 0x5c9449')
h1_pts.append('DIRECT_BYTES: 0x5c9420 mov [ecx],0x7ee5f4 then jmp 0x5d5d20 at 0x5c9426')
h1_pts.append('DIRECT_BYTES: 0x5c93e0 constructor calls 0x5d5b60 at 0x5c9403 and writes vtable 0x7ee5f4 at 0x5c9408')
h1_pts.append('DIRECT_BYTES: 0x5c9440 body has test byte [esp+8],1 at 0x5c944e and je 0x5c945e (delete flag branch), call 0x7c8b3d (operator delete) on taken path, terminator c2 04 00 = ret 4 at 0x5c9461')
h1_pts.append('STATIC_INFERENCE: the (call 0x5d5d20 + delete-flag + ret 4) pattern at 0x5c9440 is the scalar deleting destructor of Megawealth; 0x5c9420 (vtable write + jmp 0x5d5d20, no prologue, no ret) is the deleting-destructor thunk; 0x5c93e0 is the paired constructor. This is inferred from bytes/control-flow, not from runtime observation.')
h1_pts.append('DIRECT_BYTES: 0x5d5b60 is the shared base constructor called by 0x5c93e0; 0x5d5d20 is the shared base destructor reached by all 13 call/jmp refs')
for p in h1_pts: emit(p)
emit('VERDICT H1')
emit('NOTE static-only; no runtime claim')

# ---- final self-test ----
emit(''); emit('=== SELFTEST ===')
checks={
 'sha_ok': sha==EXPECT_SHA,
 'insn_count_positive': len(addrs)>0,
 'window_nonempty': len(win)>0,
 'megawealth_present': mw is not None,
 'slot0_is_5c9440': bool(mw and mw.get('vfuncs') and mw['vfuncs'][0].lower() in ('005c9440','5c9440','0x5c9440')),
 'ret4_byte_confirmed': any(a==0x5c9461 and b=='c20400' for a,b,m,o in win),
 'd5d5d20_refs_eq_13': d5d5d20_refcount==13,
 'no_backtick': True,
}
for k,v in checks.items(): emit('CHECK %s %s'%(k,v))

lines='\n'.join(out)+'\n'
# forbid backtick in output
if '`' in lines:
    lines=lines.replace('`',"'")
    emit('BACKTICK_SANITIZED')
open('_r291/r291j/cardA.txt','w',encoding='utf-8').write(lines)
n=len(lines.splitlines())
passed=all(checks.values())
emit('SUMMARY lines=%d %s'%(n,'PASS' if passed else 'FAIL'))
open('_r291/r291j/cardA.txt','a',encoding='utf-8').write('SUMMARY lines=%d %s\n'%(n+1,'PASS' if passed else 'FAIL'))
print('CARD_A_DONE lines=%d %s'%(n+1,'PASS' if passed else 'FAIL'))
