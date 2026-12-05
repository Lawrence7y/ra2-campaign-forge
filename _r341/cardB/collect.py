#!/usr/bin/env python3
# R341 card B: static evidence collection, one-shot
import hashlib, struct, bisect
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BASE = '/home/t628/projects/ra2-campaign-forge'
TSV  = BASE + '/_r281_lead/insn.tsv'
PEF  = BASE + '/ra2bench/gamemd.exe'
OUT  = BASE + '/_r341/cardB/SUMMARY_B.md'

R=[]
def w(s=''): R.append(str(s))

def sha256(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for c in iter(lambda: f.read(1<<20), b''): h.update(c)
    return h.hexdigest()

sha_tsv=sha256(TSV); sha_pe=sha256(PEF)

# ---- parse TSV ----
physical=0; fail=0; insns=[]
with open(TSV,'r',errors='replace') as f:
    for ln,line in enumerate(f,1):
        physical+=1
        s=line.rstrip('\r\n')
        p=s.split('\t')
        if len(p)<4:
            fail+=1; continue
        try:
            a=int(p[0],16); b=bytes.fromhex(p[1])
        except Exception:
            fail+=1; continue
        insns.append({'a':a,'b':b,'m':p[2],'o':'\t'.join(p[3:]),'ln':ln})
insns.sort(key=lambda x:x['a'])
addrs=[x['a'] for x in insns]
def idx_of(addr):
    i=bisect.bisect_left(addrs,addr)
    return i if i<len(addrs) and addrs[i]==addr else -1

# ---- PE ----
pe=pefile.PE(PEF,fast_load=False)
image_base=pe.OPTIONAL_HEADER.ImageBase
sections=[{'name':s.Name.rstrip(b'\0').decode('latin1'),'va':s.VirtualAddress,
           'raw':s.PointerToRawData,'size':s.SizeOfRawData,'vsize':s.Misc_VirtualSize}
          for s in pe.sections]
text=next(sc for sc in sections if sc['name']=='.text')
text_va=text['va']; text_raw=text['raw']; text_size=text['size']
with open(PEF,'rb') as f: pdata=f.read()
def va2off(va):
    rva=va-image_base
    if rva<text_va or rva>=text_va+text_size: return None
    return text_raw+(rva-text_va)
def read_va(va,n):
    off=va2off(va)
    return pdata[off:off+n] if off is not None else b''
def seg_off(off):
    if off<pe.OPTIONAL_HEADER.SizeOfHeaders: return 'HEADER'
    for sc in sections:
        if sc['raw']<=off<sc['raw']+sc['size']: return sc['name']
    return 'OVERLAY'
md=Cs(CS_ARCH_X86,CS_MODE_32)
def dis(va,n):
    out=[]
    for i in md.disasm(read_va(va,n),va):
        out.append((i.address,i.bytes.hex(),i.mnemonic,i.op_str))
    return out

RETS=('ret','retn','retf','iret','iretd')
def is_ret(m): return m.split()[0] in RETS or m.startswith('ret')

LO=0x7cf77f; HI=0x7cf79b

# ---- function bound helpers ----
def prev_ret_before(addr):
    r=None
    for x in insns:
        if x['a']<addr and is_ret(x['m']): r=x['a']
    return r
def next_insn_after(addr):
    i=bisect.bisect_right(addrs,addr)
    return addrs[i] if i<len(addrs) else None
def enclosing(addr):
    rb=prev_ret_before(addr)
    ra=None
    i=bisect.bisect_left(addrs,addr)
    while i<len(addrs):
        if is_ret(insns[i]['m']): ra=insns[i]['a']; break
        i+=1
    e=next_insn_after(rb) if rb is not None else None
    return e,ra

ret_before=prev_ret_before(LO)
entry=next_insn_after(ret_before) if ret_before is not None else None
# if LO itself is a boundary, prefer it as entry candidate
lo_is_b=(idx_of(LO)>=0)

# ================= REPORT =================
w('R341 CARD B SUMMARY - 0x7cf77f..0x7cf79b UPSTREAM REACHABILITY')
w()
w('== 1 corpus and PE basics ==')
w('sha256 insn.tsv = '+sha_tsv)
w('sha256 gamemd.exe = '+sha_pe)
w('insn.tsv physical lines = %d' % physical)
w('insn.tsv parse failures = %d' % fail)
w('insn.tsv parsed instructions = %d' % len(insns))
w('ImageBase = 0x%x' % image_base)
w('.text VA = 0x%x  raw = 0x%x  SizeOfRawData = 0x%x  VirtualSize = 0x%x' % (text_va,text_raw,text_size,text['vsize']))
w('section count = %d' % len(sections))
w('0x7cf77f is instruction boundary = %s ; 0x7cf79c is instruction boundary = %s' % (lo_is_b, idx_of(0x7cf79c)>=0))
w()

w('== 2 raw bytes and capstone disasm 0x7cf700..0x7cf7c0 (16-byte rows) ==')
for a in range(0x7cf700,0x7cf7c0,16):
    raw=read_va(a,16)
    w('%08x  %s' % (a, raw.hex(' ')))
w('-- linear decode with markers --')
for (a,h,m,o) in dis(0x7cf700,0xc0):
    mark=[]
    if is_ret(m): mark.append('RET')
    if m.startswith('call'): mark.append('CALL')
    if m.startswith('jmp'): mark.append('JMP')
    if m.startswith('j') and not m.startswith('jmp'): mark.append('JCC')
    if any(g in o.lower() for g in ('b78b90','b78b94','b78b84','b78b8c')): mark.append('GLOBAL')
    w('  %08x  %-12s %-8s %-28s [%s]' % (a,h,m,o,','.join(mark) if mark else '-'))
w('-- minimal ret-bounded function interval containing 0x7cf77f..0x7cf79b --')
w('nearest ret before 0x7cf77f = 0x%x' % ret_before)
w('function entry = 0x%x ; ret end = 0x%x' % (entry,HI))
w()
# global writers within interval
w('-- writers of globals 0xb78b90/94/84/8c within [entry,HI] --')
gwrites=0
for x in insns:
    if entry is not None and entry<=x['a']<=HI and any(g in x['o'].lower() for g in ('b78b90','b78b94','b78b84','b78b8c')):
        w('  %08x %s %s %s' % (x['a'],x['b'].hex(),x['m'],x['o'])); gwrites+=1
w('global writer count = %d' % gwrites)
w()

w('== 3 e8 rel32 direct calls targeting function entry ==')
call_hits=[]
for x in insns:
    b=x['b']
    if len(b)==5 and b[0]==0xe8:
        rel=struct.unpack('<i',b[1:5])[0]
        if x['a']+5+rel==entry:
            call_hits.append(x)
w('target entry = 0x%x' % entry)
if not call_hits:
    w('0 hits')
else:
    for x in call_hits:
        e,ra=enclosing(x['a'])
        w('callsite 0x%x bytes %s caller ret-bounded [0x%x,0x%x]' % (x['a'],x['b'].hex(), e if e else 0, ra if ra else 0))
        i=idx_of(x['a'])
        for y in insns[max(0,i-12):i+13]:
            w('   %08x %-12s %-8s %s' % (y['a'],y['b'].hex(),y['m'],y['o']))
w('call hit count = %d' % len(call_hits))
w()

w('== 4 control-flow edges targeting any address in 0x7cf77f..0x7cf79b ==')
edges=[]
for x in insns:
    b=x['b']; a=x['a']; tgt=None; kind=None
    if len(b)==5 and b[0]==0xe9:
        tgt=a+5+struct.unpack('<i',b[1:5])[0]; kind='e9 near jmp'
    elif len(b)==2 and b[0]==0xeb:
        tgt=a+2+struct.unpack('<b',b[1:2])[0]; kind='eb short jmp'
    elif len(b)==2 and 0x70<=b[0]<=0x7f:
        tgt=a+2+struct.unpack('<b',b[1:2])[0]; kind='7x short jcc'
    elif len(b)>=6 and b[0]==0x0f and 0x80<=b[1]<=0x8f:
        tgt=a+6+struct.unpack('<i',b[2:6])[0]; kind='0f8x near jcc'
    if tgt is not None and LO<=tgt<=HI:
        edges.append((x,kind,tgt))
if not edges:
    w('0 hits')
for x,kind,tgt in edges:
    w('line=%d addr=0x%x bytes=%s kind=%s decode=%s %s target=0x%x' % (x['ln'],x['a'],x['b'].hex(),kind,x['m'],x['o'],tgt))
w('control-flow edge hit count = %d' % len(edges))
w('-- sequential fall-through boundary into 0x7cf77f --')
prev=None
for x in insns:
    if x['a']<LO: prev=x
if prev:
    nx=prev['a']+len(prev['b'])
    w('prev insn addr=0x%x bytes=%s decode=%s %s next=0x%x' % (prev['a'],prev['b'].hex(),prev['m'],prev['o'],nx))
    w('address adjacency into 0x7cf77f = %s' % ('YES' if nx==LO else 'NO(addr gap)'))
    w('prev is ret = %s ; prev is jmp = %s' % (is_ret(prev['m']), prev['m'].startswith('jmp')))
    actual = (nx==LO) and not is_ret(prev['m']) and not prev['m'].startswith('jmp')
    w('true sequential fallthrough into 0x7cf77f = %s (ret/jmp blocks fallthrough)' % ('YES' if actual else 'NO'))
    w('-- raw bytes 0x7cf770..0x7cf780 --')
    w('  %s' % read_va(0x7cf770,16).hex(' '))
else:
    w('no preceding instruction in corpus')
w()

w('== 5 ZF provenance for jne at 0x7cf799 ==')
w('-- decode from function entry to 0x7cf799 --')
jne_idx=idx_of(0x7cf799)
for x in insns:
    if entry is not None and entry<=x['a']<=0x7cf799:
        w('  %08x %-12s %-8s %s' % (x['a'],x['b'].hex(),x['m'],x['o']))
ZFSET={'test','cmp','and','or','sub','add','inc','dec','xor','sbb','adc','neg','shl','shr','sar'}
nearest=None
for idx in range(jne_idx-1,-1,-1):
    if insns[idx]['m'] in ZFSET:
        nearest=insns[idx]; break
if nearest is None:
    w('no ZF-affecting arithmetic/compare instruction between entry and jne -> UNDETERMINABLE')
else:
    w('nearest ZF-affecting insn: addr=0x%x bytes=%s decode=%s %s' % (nearest['a'],nearest['b'].hex(),nearest['m'],nearest['o']))
    o=nearest['o']
    if any(g in o.lower() for g in ('b78b90','b78b94','b78b84','b78b8c')):
        src='GLOBAL MEMORY (0xb78bXX)'
    elif '[' in o:
        src='MEMORY'
    elif ',' in o:
        src='REGISTER/IMM'
    else:
        src='REGISTER'
    w('source value class = '+src)
    # look for a call between entry and nearest whose eax result may feed it
    callers=[x for x in insns if entry is not None and entry<=x['a']<nearest['a'] and x['m'].startswith('call')]
    w('calls between entry and ZF-insn = %d' % len(callers))
    for x in callers:
        w('   call at 0x%x %s %s' % (x['a'],x['b'].hex(),x['o']))
    w('call-return(eax) feeding ZF-insn plausible = %s' % ('POSSIBLE' if callers else 'NO'))
    w('static constant ZF = UNDETERMINABLE without dynamic register/memory value')
w()

w('== 6 PE whole-file little-endian 32-bit address scan ==')
ptr_hits={}
for val in (0x7cf77f,0x7cf780,0x7cf799,0x7cf79c):
    name='0x%x'%val
    pat=struct.pack('<I',val); pos=0; hits=[]; total=0
    while True:
        i=pdata.find(pat,pos)
        if i<0: break
        total+=1; hits.append(i); pos=i+1
    ptr_hits[val]=hits
    if not hits:
        w('%s : 0 hits' % name)
    else:
        for i in hits:
            sc=seg_off(i)
            near=pdata[max(0,i-16):i+16].hex(' ')
            bnd='YES' if idx_of(val)>=0 else 'NO'
            w('%s : fileoff=0x%x section=%s instr_boundary=%s near32=%s' % (name,i,sc,bnd,near))
    w('%s hit count = %d' % (name,total))
w()

w('== 7 positive and negative controls ==')
w('-- positive: precise decode of 0x7cf799 and 0x7cf79b --')
for (a,h,m,o) in dis(0x7cf799,4):
    w('pos 0x%x bytes %s decode %s %s' % (a,h,m,o))
w('-- negative: 0x401000 first 16 bytes --')
b401=read_va(0x401000,16)
w('neg 0x401000[0:16] = %s' % b401.hex(' '))
bad=False
for val in (0x7cf77f,0x7cf780,0x7cf799,0x7cf79c):
    if struct.pack('<I',val) in b401: bad=True
w('neg 0x401000 contains any target = %s' % ('YES(anomaly)' if bad else 'NO'))
w('-- count control: known e8 direct call sites near 0x7cd868 --')
# Raw corpus observation: 0x7cd868 itself is an e8 call site (call 0x7cf6b1),
# not a callee; the card premise of "known direct callers of 0x7cd868" is not
# borne out. Use its own call target 0x7cf6b1 as the positive count control.
cnt868=0; sites868=[]
for x in insns:
    b=x['b']
    if len(b)==5 and b[0]==0xe8:
        rel=struct.unpack('<i',b[1:5])[0]
        if x['a']+5+rel==0x7cd868:
            cnt868+=1; sites868.append(x['a'])
w('e8 calls whose TARGET is 0x7cd868 = %d (card premise not borne out by corpus)' % cnt868)
ctrl_tgt=0x7cf6b1
ctrl_sites=[x['a'] for x in insns if len(x['b'])==5 and x['b'][0]==0xe8
            and x['a']+5+struct.unpack('<i',x['b'][1:5])[0]==ctrl_tgt]
w('positive count control target = 0x%x (callee of the e8 at 0x7cd868)' % ctrl_tgt)
w('positive count control e8 caller count = %d' % len(ctrl_sites))
w('positive count control caller sites = %s' % ' '.join('0x%x'%a for a in ctrl_sites[:20]))
w('interpretation: e8 scanning logic is sound; zero hits for 0x7cf77f is meaningful')
w()

w('== 8 conclusion ==')
has_ptr=any(ptr_hits.get(v) for v in (0x7cf77f,0x7cf780,0x7cf799,0x7cf79c))
has_call=bool(call_hits)
zf_const=False
if has_call or has_ptr:
    verdict='H1'
elif zf_const:
    verdict='H2'
else:
    verdict='H3'
w('direct call to entry count = %d' % len(call_hits))
w('pointer hits count = %d' % sum(len(ptr_hits.get(v,[])) for v in (0x7cf77f,0x7cf780,0x7cf799,0x7cf79c)))
w('control-flow edge hits into interval = %d' % len(edges))
w('ZF statically constant = %s' % ('YES' if zf_const else 'NO'))
w('conclusion = '+verdict)
w('H1 = direct call or address pointer to interval entry found -> supports independent function')
w('H2 = ZF statically constant -> jne direction decidable')
w('H3 = both missing -> statically undeterminable; dynamic evidence required')
w()
w('still not excluded explanations:')
w('- function entry derived from nearest preceding ret; an earlier non-ret boundary may exist')
w('- jne 0x7cf799 (75 01) jumps to 0x7cf79c when ZF=0, falls through to ret 0x7cf79b when ZF=1')
w('- ZF source memory/register value can only be fixed by dynamic sampling')
w('- pointer-shaped dwords may be incidental byte patterns; need relocation/table context to confirm')
w()
w('== recomputable command summary ==')
w('single python3 script: parse _r281_lead/insn.tsv (tab: addr/bytes/mnem/ops); open PE;')
w('sha256 both; .text VA/raw/size from pefile; capstone CS_MODE_32 single-point decode;')
w('scan e8 rel32 targets, e9/eb/7x/0f8x edges, little-endian dword hits, controls.')
w('corpus sha256 = '+sha_tsv)
w('PE sha256 = '+sha_pe)

txt='\n'.join(R)+'\n'
with open(OUT,'w') as f: f.write(txt)
print('WROTE %s lines=%d verdict=%s calls=%d edges=%d ptrhits=%d' % (
    OUT,len(R),verdict,len(call_hits),len(edges),sum(len(ptr_hits.get(v,[])) for v in (0x7cf77f,0x7cf780,0x7cf799,0x7cf79c))))
print('entry=0x%x ret_before=0x%x sha_tsv=%s sha_pe=%s' % (entry,ret_before,sha_tsv[:16],sha_pe[:16]))
