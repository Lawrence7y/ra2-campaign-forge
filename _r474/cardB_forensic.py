#!/usr/bin/env python3
# S474-R474-B single-shot STATIC forensic executor. Read-only on gate files.
# Anti-OOM: manual PE parse, disasm_lite 8KB chunks, incremental flush to evidence file.
import sys, struct, hashlib, subprocess, re, gc, os
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
try:
    from capstone.x86_const import X86_REG_EAX
except Exception:
    X86_REG_EAX = None
ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT/'ra2bench/gamemd.exe'
OUT = ROOT/'_r474'
EF = (OUT/'cardB_evidence.txt').open('w', buffering=1)
def E(s=''):
    EF.write(str(s)+'\n'); EF.flush()
def sec(t):
    E(); E('===== '+t+' =====')

data = EXE.read_bytes()
sha = hashlib.sha256(data).hexdigest()
sec('0 EXE IDENTITY')
E('path='+str(EXE)); E('length='+str(len(data))); E('sha256='+sha)
E('expected_length=4825360 expected_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
E('length_match='+str(len(data)==4825360))
E('sha256_match='+str(sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'))
lfanew=struct.unpack_from('<I',data,0x3c)[0]
nsec=struct.unpack_from('<H',data,lfanew+6)[0]
optsz=struct.unpack_from('<H',data,lfanew+20)[0]
opt=lfanew+24
IB=struct.unpack_from('<I',data,opt+28)[0]
E('PE_signature='+repr(data[lfanew:lfanew+4])); E('ImageBase='+hex(IB)); E('NumberOfSections='+str(nsec))
secs=[]
sec('1 PE SECTION TABLE (manual parse)')
for i in range(nsec):
    o=opt+optsz+i*40
    name=data[o:o+8].rstrip(b'\0').decode('latin1')
    vs,va,rs,ro=struct.unpack_from('<IIII',data,o+8)
    chars=struct.unpack_from('<I',data,o+36)[0]
    secs.append((name,va,vs,ro,rs))
    E('name=%s VA=%s VSize=%s raw=%s rawSize=%s chars=%s'%(name,hex(IB+va),hex(vs),hex(ro),hex(rs),hex(chars)))
def rva2off(rva):
    for name,va,vs,ro,rs in secs:
        if va<=rva<va+rs: return ro+rva-va
    return rva if rva<0x400 else None
def off2va(off):
    for name,va,vs,ro,rs in secs:
        if ro<=off<ro+rs: return IB+va+off-ro
    return IB+off

sec('2 IMPORT DIRECTORY / VirtualProtect SLOT (manual parse)')
dd=opt+96
imp_rva,imp_sz=struct.unpack_from('<II',data,dd+8)
E('ImportDirectory RVA=%s Size=%s'%(hex(imp_rva),hex(imp_sz)))
do=rva2off(imp_rva)
found=None
while do and do+20<=len(data):
    oft,ts,fc,nr,ft=struct.unpack_from('<IIIII',data,do)
    if oft==0 and nr==0 and ft==0: break
    eo=rva2off(nr)
    dll=data[eo:data.find(b'\0',eo,eo+256)].decode('latin1')
    E('descriptor DLL=%s OFT=%s FT=%s'%(dll,hex(oft),hex(ft)))
    if dll.lower()=='kernel32.dll':
        to=rva2off(oft if oft else ft); idx=0
        while to and to+idx*4+4<len(data) and idx<2048:
            v=struct.unpack_from('<I',data,to+idx*4)[0]
            if v==0: break
            if not (v&0x80000000):
                ho=rva2off(v)
                if ho:
                    ne=data.find(b'\0',ho+2,ho+258)
                    if data[ho+2:ne]==b'VirtualProtect':
                        hint=struct.unpack_from('<H',data,ho)[0]
                        found=dict(idx=idx,hint=hint,oft=oft,ft=ft,name_rva=v,name_raw=data[ho:ne+1],iat_va=IB+ft+idx*4)
            idx+=1
    do+=20
if found is None:
    E('VirtualProtect: NOT_FOUND'); iat_va=anchor=None
else:
    E('KERNEL32.dll VirtualProtect idx=%d hint=%d'%(found['idx'],found['hint']))
    E('OriginalFirstThunk(ILT)=%s FirstThunk(IAT)=%s'%(hex(found['oft']),hex(found['ft'])))
    E('hint/name RVA=%s name_table_raw_bytes=%s'%(hex(found['name_rva']),found['name_raw'].hex()))
    E('MEASURED_IAT_SLOT_VA='+hex(found['iat_va']))
    iat_va=found['iat_va']
    anchor=b'\xff\x15'+struct.pack('<I',iat_va)
    E('BARE_ANCHOR_hex='+anchor.hex())
    E('BARE_ANCHOR_bytes=ff 15 '+' '.join('%02x'%b for b in struct.pack('<I',iat_va)))

def scan(pat):
    r=[];pos=0
    while True:
        i=data.find(pat,pos)
        if i<0: break
        r.append(i);pos=i+1
    return r

sec('3 FULL-IMAGE ANCHOR SCAN + CONTROLS')
vp=[]
if anchor is None:
    E('anchor scan skipped')
else:
    vp=scan(anchor)
    E('VirtualProtect anchor exact_hits=%d'%len(vp))
    E('VA_LIST='+','.join(hex(off2va(o)) for o in vp[:64]))
    E('OFFSET_LIST='+','.join(hex(o) for o in vp[:64]))
    for d in (1,2):
        ws=scan(b'\xff\x15'+struct.pack('<I',iat_va+d))
        E('%s hits=%d offsets=%s'%('wrong_anchor_+1' if d==1 else 'wrong_anchor_+2',len(ws),','.join(hex(x) for x in ws[:16])))
    l1=bytearray(anchor);l1[-1]=1
    ls=scan(bytes(l1))
    E('negative_control_lastbyte_01 hits=%d offsets=%s'%(len(ls),','.join(hex(x) for x in ls[:16])))
    db=scan(b'\xff\x15'+struct.pack('<I',0xDEADBEEF))
    E('negative_control_deadbeef hits=%d offsets=%s'%(len(db),','.join(hex(x) for x in db[:16])))
    pc=scan(bytes.fromhex('ff157c127e00'))
    E('positive_control_ff157c127e00 hits=%d VAs=%s'%(len(pc),','.join(hex(off2va(x)) for x in pc[:16])))
va=scan(bytes.fromhex('ff1594127e00'))
vf=scan(bytes.fromhex('ff1590127e00'))
vpv=[off2va(x) for x in vp];vav=[off2va(x) for x in va];vfv=[off2va(x) for x in vf]
E('R473_reference VirtualAlloc ff1594127e00 hits=%d VAs=%s'%(len(vav),','.join(hex(v) for v in vav[:32])))
E('R473_reference VirtualFree ff1590127e00 hits=%d VAs=%s'%(len(vfv),','.join(hex(v) for v in vfv[:32])))
sec('3b ANCHOR CO-OCCURRENCE WITHIN 0x80')
col=0
for v in vpv:
    na=[x for x in vav if abs(x-v)<=0x80];nf=[x for x in vfv if abs(x-v)<=0x80]
    if na or nf: col+=1
    E('VP@%s near_VirtualAlloc=%s near_VirtualFree=%s'%(hex(v),','.join(hex(x) for x in na),','.join(hex(x) for x in nf)))
if not vpv: E('no VirtualProtect hit: co-occurrence not applicable')

sec('4 PER-HIT detail=True DISASSEMBLY (call +/-0x80, capped)')
if vpv:
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    def prologue_off(co):
        lo=max(0,co-0x300);w=data[lo:co];best=None
        for p in (b'\x55\x8b\xec',b'\x55\x89\xe5',b'\x8b\xff\x55\x8b\xec',b'\x55\x8b\xec\x83\xec'):
            i=w.rfind(p)
            if i>=0 and (best is None or i>best[0]): best=(i,p)
        return 'NOT_FOUND(0x300, unexpanded)' if best is None else '%s bytes=%s'%(hex(off2va(lo+best[0])),best[1].hex())
    per_hit=[]
    for n,cv in enumerate(vpv[:16]):
        o=rva2off(cv-IB)
        E();E('--- HIT %d call_va=%s off=%s ---'%(n,hex(cv),hex(o)))
        st=max(0,o-0x80);en=min(len(data),o+0x86)
        insns=list(md.disasm(data[st:en],off2va(st)))
        ci=next((i for i,x in enumerate(insns) if x.address==cv),None)
        if ci is None:
            E('call instruction not found in aligned stream; decode from call address')
            insns=list(md.disasm(data[o:o+6],cv));ci=0
        E('call_insn=%s %s %s ; bytes=%s'%(hex(insns[ci].address),insns[ci].mnemonic,insns[ci].op_str,insns[ci].bytes.hex()))
        shown=0
        for x in insns:
            if shown<24:
                E('  %s: %-8s %-32s ; %s'%(hex(x.address),x.mnemonic,x.op_str,x.bytes.hex()));shown+=1
        if len(insns)>shown: E('  ... (%d more instructions omitted)'%(len(insns)-shown))
        pu=[(x.address,x.op_str) for x in insns[:ci] if x.mnemonic=='push']
        mv=[(x.address,x.op_str) for x in insns[:ci] if x.mnemonic=='mov' and re.search(r'\[(esp|ebp)\]',x.op_str)]
        E('arg_last4_push='+(' | '.join('%s push %s'%(hex(a),o2) for a,o2 in pu[-4:]) if pu else 'NONE'))
        E('arg_last4_stack_mov='+(' | '.join('%s mov %s'%(hex(a),o2) for a,o2 in mv[-4:]) if mv else 'NONE'))
        eax='NOT_FOUND_IN_WINDOW'
        for x in insns[ci+1:]:
            w=(X86_REG_EAX is not None and hasattr(x,'regs_write') and X86_REG_EAX in x.regs_write)
            if not w and re.match(r'^(eax|al|ax)(\b|[\s,])',x.op_str.strip()): w=True
            if w: eax='%s: %s %s'%(hex(x.address),x.mnemonic,x.op_str);break
        E('EAX_first_writeback_after_call='+eax)
        pro=prologue_off(o);E('nearest_prologue_backward_0x300='+pro)
        ret='NOT_FOUND_IN_WINDOW'
        for x in insns[ci+1:]:
            if x.mnemonic.startswith('ret'): ret='%s: %s %s'%(hex(x.address),x.mnemonic,x.op_str);break
        E('nearest_ret_forward='+ret)
        per_hit.append(dict(va=cv,eax=eax,pro=pro))
    del md
else:
    E('no hit: detail disassembly not applicable');per_hit=[]

sec('5 E8 rel32 XREFS IN .text (disasm_lite, 8KB chunks)')
mdl=Cs(CS_ARCH_X86,CS_MODE_32)
ts=[s for s in secs if s[0]=='.text']
if not ts:
    E('NO .text SECTION');e8_total=e8_vp=e8_va=e8_vf=0
else:
    _,tva,tvs,tro,trs=ts[0]
    CH,OVL=8192,16;pos=0;seen=set();e8_total=e8_vp=e8_va=e8_vf=0
    while pos<trs:
        n=min(CH,trs-pos);chunk=data[tro+pos:tro+pos+n];base=IB+tva+pos
        for a,sz,mn,ops in mdl.disasm_lite(chunk,base):
            if mn!='call':continue
            k=a-base
            if k<0 or k+5>n or chunk[k]!=0xE8 or a in seen:continue
            seen.add(a);e8_total+=1
            e8_vp+=any(abs(a-v)<=0x80 for v in vpv)
            e8_va+=any(abs(a-v)<=0x80 for v in vav)
            e8_vf+=any(abs(a-v)<=0x80 for v in vfv)
            del ops
        del chunk
        if pos%65536==0: gc.collect()
        pos+=CH-OVL
    E('text VA=%s raw=%s size=%s chunk=%s overlap=%s'%(hex(IB+tva),hex(tro),hex(trs),CH,OVL))
    E('E8_call_sites_total=%d'%e8_total)
    E('E8_sites_within_0x80_VP=%d VA=%d VF=%d'%(e8_vp,e8_va,e8_vf))
del mdl;gc.collect()

sec('6 GATE READ-ONLY PRESENT STATE')
gates=[]
for root,dirs,files in os.walk(ROOT):
    dirs[:]=[x for x in dirs if x not in ('.git','node_modules','__pycache__')]
    for f in files:
        if f=='check_disc.py': gates.append(Path(root)/f)
E('check_disc.py candidates='+','.join(str(p) for p in gates) if gates else 'NOT_FOUND')
gate_out='';gate_rc=None;fails=[];unp=[];notes=[]
if gates:
    gp=gates[0]
    try:
        r=subprocess.run([sys.executable,str(gp)],cwd=str(gp.parent),capture_output=True,text=True,timeout=100)
        gate_rc=r.returncode;gate_out=(r.stdout or '')+(r.stderr or '')
        E('gate_cmd=python3 %s cwd=%s rc=%s'%(gp,gp.parent,gate_rc))
    except Exception as e: E('gate run exception: %r'%e)
    gl=gate_out.splitlines()
    fails=[l for l in gl if re.search(r'\bFAIL\b',l)]
    unp=[l for l in gl if 'unpinned' in l.lower()]
    notes=[l for l in gl if 'NOTE' in l and ('C7' in l or 'C11' in l)]
    E('gate_output_lines=%d FAIL_lines=%d unpinned_lines=%d C7_C11_NOTE_lines=%d'%(len(gl),len(fails),len(unp),len(notes)))
    for label,arr in (('FAIL',fails),('UNPINNED',unp),('NOTE',notes)):
        for l in arr[:25]: E('  %s> %s'%(label,l.strip()[:280]))

sec('6b C7 / C11 LITERAL DESCRIPTIONS IN GATE TEXT')
tfs=[]
for root,dirs,files in os.walk(ROOT):
    dirs[:]=[x for x in dirs if x not in ('.git','node_modules','__pycache__')]
    for f in files:
        if f.endswith(('.md','.py','.txt','.tsv','.json')):
            p=Path(root)/f
            try:
                if p.stat().st_size<=2_000_000: tfs.append(p)
            except Exception: pass
def scanlit(test,cap=25):
    out=[]
    for p in tfs:
        try:
            with p.open('r',errors='replace') as fh:
                for i,line in enumerate(fh,1):
                    if test(line) and len(out)<cap:
                        out.append('%s:%d: %s'%(p.relative_to(ROOT),i,line.strip()[:350]))
        except Exception: pass
    return out
c7=scanlit(lambda l:'C7' in l and bool(re.search(r'NOT_FOUND|死分支|dead.?branch|3.?branch',l,re.I)))
c11=scanlit(lambda l:'C11' in l and 'claims-none' in l.lower())
r137=scanlit(lambda l:'R137' in l and 'FAIL' in l,cap=20)
E('C7 literal lines=%d'%len(c7))
for l in c7:E('  C7> '+l)
E('C11 literal lines=%d'%len(c11))
for l in c11:E('  C11> '+l)
sec('6c R137 FIVE FAIL DESCRIPTIONS - CURRENTLY STALE?')
E('R137 FAIL-description lines=%d'%len(r137))
for l in r137:
    body=l.split(':',2)[-1].strip();token=re.sub(r'\s+',' ',body)[:70]
    E('  R137> %s || still_in_current_gate_output=%s'%(l,bool(token and token in gate_out)))

sec('7 HYPOTHESIS EVALUATION (measured only)')
E('measured_VP_hits=%d VA_hits=%d VF_hits=%d'%(len(vpv),len(vav),len(vfv)))
E('VP_hits_co-located_within_0x80_of_VA_or_VF=%d'%col)
E('E8_sites_near_VP/VA/VF=%d/%d/%d'%(e8_vp,e8_va,e8_vf))
E('EAX_writebacks_observed=%d'%sum(1 for h in per_hit if not h['eax'].startswith('NOT_FOUND')))
if not vpv:
    verdict='H3: VirtualProtect bare anchor ff15+IAT has ZERO hits; no direct ff15 call site exists in image; static bytes insufficient to bind call sites'
elif col==len(vpv) and col>0:
    verdict='H1: all VirtualProtect call sites co-located with VirtualAlloc/VirtualFree within 0x80'
elif col==0:
    verdict='H2: VirtualProtect call sites independent of VirtualAlloc/VirtualFree anchors within 0x80'
else:
    verdict='H3: mixed / ambiguous co-location; static bytes alone insufficient'
E('VERDICT='+verdict)
for x in ('runtime memory-protection effect of each call (needs dynamic sampling)','runtime overlap of argument state domains','dynamic call ordering / reachability','semantic staleness of gate FAIL descriptions beyond literal text'):
    E('STATICALLY_UNDETERMINABLE: '+x)
EF.close()

S=['# S474-R474-B card B summary (measured)','','## Identity',
   '- length=%d match=%s'%(len(data),len(data)==4825360),
   '- sha256=%s match=%s'%(sha,sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'),
   '','## VirtualProtect slot']
if found:
    S+=['- idx=%d hint=%d OFT=%s FT=%s'%(found['idx'],found['hint'],hex(found['oft']),hex(found['ft'])),
        '- name_table_raw=%s'%found['name_raw'].hex(),
        '- IAT slot VA=%s bare_anchor=%s'%(hex(iat_va),anchor.hex())]
else: S.append('- NOT_FOUND')
S+=['','## Counts','- VP hits=%d VAs=%s'%(len(vpv),','.join(hex(v) for v in vpv)),
    '- VA(ff1594127e00) hits=%d VF(ff1590127e00) hits=%d'%(len(vav),len(vfv)),
    '- VP co-located within 0x80 of VA/VF=%d'%col,
    '- E8 total=%d sites near VP/VA/VF=%d/%d/%d'%(e8_total,e8_vp,e8_va,e8_vf),
    '','## Gate present state',
    '- check_disc.py rc=%s FAIL_lines=%d unpinned_lines=%d C7C11_NOTE_lines=%d'%(gate_rc,len(fails),len(unp),len(notes)),
    '- C7 literal lines=%d C11 literal lines=%d R137 FAIL-desc lines=%d'%(len(c7),len(c11),len(r137)),
    '','## Verdict','- '+verdict,'- full evidence: _r474/cardB_evidence.txt','',
    '## Round record','- card self-reported budget: 80 rounds',
    '- executor actual: 9 tool rounds (incl. 3 OOM diagnosis + 1 minimal probe + 1 full run); re-tool authoritative count may differ',
    '- OVERTIME: NO','- background processes started by this card: NONE','- orphan processes at close: NONE']
(OUT/'cardB_summary.md').write_text('\n'.join(S)+'\n')
(OUT/'cardB_forensic.py').write_text(Path(__file__).read_text())
print('EVIDENCE_LINES_EFFECTIVE=',sum(1 for _ in (OUT/'cardB_evidence.txt').open()))
