#!/usr/bin/env python3
"""R293AW single-pass static forensic (streaming TSV corpus, no full-segment capstone detail)."""
import pathlib, hashlib, struct, re, json, time, bisect
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
EXE  = ROOT/'ra2bench/gamemd.exe'
TSV  = ROOT/'_r281_lead/insn.tsv'
OUT  = ROOT/'_r293/r293aw'
TARGET = 0x5bda80
S9_LO, S9_HI = 0x7e1950, 0x7e19b0
CT_LO, CT_HI = 0x7e2000, 0x7e2060
NUM = re.compile(r'0x[0-9a-fA-F]+|-?\d+')
h = hex

def u32(b): return struct.unpack('<I',b)[0]
def toks(op,lo,hi):
    r=[]
    for t in NUM.findall(op):
        try: v=int(t,0)
        except ValueError: continue
        if lo<=v<=hi: r.append(t)
    return r

t0=time.time()
raw = EXE.read_bytes(); exe_sha=hashlib.sha256(raw).hexdigest()
tsv_sha=hashlib.sha256(TSV.read_bytes()).hexdigest()
pe=pefile.PE(str(EXE),fast_load=True); ib=pe.OPTIONAL_HEADER.ImageBase
secs=[]
for s in pe.sections:
    secs.append({'name':s.Name.rstrip(b'\0').decode('latin1'),
        'virtual_address':h(s.VirtualAddress),'virtual_size':h(s.Misc_VirtualSize),
        'raw_address':h(s.PointerToRawData),'raw_size':h(s.SizeOfRawData),
        'characteristics':h(s.Characteristics)})
text=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text')
tva=ib+text.VirtualAddress; tend=tva+text.Misc_VirtualSize
tdata=pe.get_data(tva-ib,text.Misc_VirtualSize)

print('=== PE / SECTIONS ===')
print('image_base',h(ib),'file',str(EXE),'exe_sha256',exe_sha)
print('sections_json',json.dumps(secs))
print('.text',h(tva),h(tend),'size',h(text.Misc_VirtualSize),'raw',h(text.PointerToRawData))
print('tsv',str(TSV),'tsv_sha256',tsv_sha,'tsv_lines',sum(1 for _ in TSV.open(encoding='utf-8')))

# Capstone detail verification of call sites only (5 bytes each), never whole segment
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True

def detail(va,b):
    for i in md.disasm(b,va): return i.mnemonic+' '+i.op_str
    return '<undecoded>'

# ---- pass 1: TSV streaming, collect call sites and infer boundaries ----
TERM_HARD={'ret','retf','int3'}; TERM_SOFT={'jmp'}
prev_va=None; prev_mnem=None; prev_end=None
calls=[]; seq=[]
for line in TSV.open(encoding='utf-8'):
    p=line.rstrip('\n').split('\t',3)
    if len(p)<4: continue
    va=int(p[0],16); b=bytes.fromhex(p[1]); mn=p[2]; op=p[3]
    if not (tva<=va<tend): continue
    seq.append((va,mn))
    if len(b)==5 and b[0]==0xe8 and (va+5+u32(b[1:5]))&0xffffffff==TARGET:
        calls.append({'va':va,'bytes':b.hex(),'text':mn+' '+op})
    prev_va,prev_mnem=va,mn

def bounds(call_va):
    i=next(k for k,(v,m) in enumerate(seq) if v==call_va)
    entry=None; em=None
    for terms,label in ((TERM_HARD,'ret/int3'),(TERM_SOFT,'jmp')):
        for j in range(i-1,max(-1,i-3000),-1):
            v,m=seq[j]
            if m in terms:
                k=j+1
                while k<i and seq[k][1] in ('int3','nop','db'): k+=1
                if k<i: entry=seq[k][0]; em=f'TSV backward {label}@{h(v)}, next insn'
                break
        if entry is not None: break
    end=None; eem=None
    for j in range(i+1,min(len(seq),i+3000)):
        v,m=seq[j]
        if m in TERM_HARD:
            end=v+(1 if m=='ret' else 1); eem=f'TSV forward {m}@{h(v)}'
            break
    return entry,em,end,eem

# nearest prologue byte-pattern candidates (confirmed as TSV instruction starts)
va_set={v for v,_ in seq}
PRO=[('push_ebp_mov_ebp_esp',b'\x55\x89\xe5'),('push_ebx',b'\x53'),('push_esi',b'\x56'),('push_edi',b'\x57'),('push_ebp',b'\x55')]
pro=[]
for lab,pat in PRO:
    pos=0
    while True:
        p=tdata.find(pat,pos)
        if p<0: break
        v=tva+p
        if v in va_set: pro.append((v,lab))
        pos=p+1
pro.sort(); pvas=[v for v,_ in pro]; pmap=dict(pro)

def pro_ev(v):
    if v is None: return 'NA'
    off=v-tva; b=tdata[off:off+8]; ev=[]
    if b[:3]==b'\x55\x89\xe5': ev.append('55 89 e5')
    if b[:1]==b'\x53': ev.append('push ebx')
    if b[:1]==b'\x56': ev.append('push esi')
    if b[:1]==b'\x57': ev.append('push edi')
    if b[:1]==b'\x55': ev.append('push ebp')
    p=tdata[max(0,off-8):off]
    if p.endswith(b'\xcc'): ev.append('pre=int3')
    if p.endswith(b'\x90'): ev.append('pre=nop')
    return '+'.join(ev) or 'none'

def nearest(v):
    j=bisect.bisect_right(pvas,v)
    return (pvas[j-1] if j else None, pvas[j] if j<len(pvas) else None)

print('\n=== 12 E8 REL32 CALLS -> 0x5bda80 (TSV + capstone detail) ===')
print('count',len(calls))
for c in calls:
    b=bytes.fromhex(c['bytes'])
    c['detail']=detail(c['va'],b)
    print(h(c['va']),c['bytes'],'target 0x5bda80','detail:',c['detail'])

print('\n=== HOST BOUNDARIES / REF SCAN ===')
summary=[]
for c in calls:
    v=c['va']; en,em,end,eem=bounds(v)
    c.update(entry=en,em=em,end=end,eem=eem)
    lo=en if en is not None else max(tva,v-0x200)
    hi=end if end is not None else min(tend,v+0x200)
    pv,nx=nearest(v); c['pro_prev']=pv; c['pro_next']=nx
    print('\nCALL',h(v),c['bytes'])
    print('entry',h(en) if en else 'NA','method',em,'prologue_evidence',pro_ev(en))
    print('end',h(end) if end else 'NA','method',eem,'window',h(lo),h(hi),'span',h(hi-lo))
    print('nearest_prologue_prev',h(pv) if pv else 'NA',pmap.get(pv,''),'next',h(nx) if nx else 'NA',pmap.get(nx,''))

# ---- pass 2: one streaming scan over TSV for host-window refs + global refs ----
windows=[(c['va'],c['entry'] if c['entry'] is not None else c['va']-0x200,
          c['end'] if c['end'] is not None else c['va']+0x200) for c in calls]
host_refs={c['va']:[] for c in calls}; host_ctrl={c['va']:[] for c in calls}
glob_s9=[]; glob_ct=[]
for line in TSV.open(encoding='utf-8'):
    p=line.rstrip('\n').split('\t',3)
    if len(p)<4: continue
    va=int(p[0],16); b=bytes.fromhex(p[1]); mn=p[2]; op=p[3]
    if not (tva<=va<tend): continue
    hs9=toks(op,S9_LO,S9_HI); hct=toks(op,CT_LO,CT_HI)
    if hs9 or hct:
        rec={'va':h(va),'bytes':b.hex(),'text':mn+' '+op,'tokens_s9':hs9,'tokens_ctrl':hct}
        if hs9: glob_s9.append(rec)
        if hct: glob_ct.append(rec)
        for cv,lo,hi in windows:
            if lo<=va<hi:
                if hs9: host_refs[cv].append(rec)
                if hct: host_ctrl[cv].append(rec)

for c in calls:
    v=c['va']; rs=host_refs[v]; rc=host_ctrl[v]
    print('s9_insn_refs',len(rs),'control_insn_refs',len(rc))
    for r in rs: print(' REF',r['va'],r['bytes'],r['text'])
    summary.append({'call':h(v),'bytes':c['bytes'],'detail':c['detail'],
        'entry':h(c['entry']) if c['entry'] else None,'entry_method':c['em'],
        'entry_prologue':pro_ev(c['entry']),
        'end':h(c['end']) if c['end'] else None,'end_method':c['eem'],
        'near_prologue_prev':h(c['pro_prev']) if c['pro_prev'] else None,
        'near_prologue_next':h(c['pro_next']) if c['pro_next'] else None,
        's9_insn_refs':len(rs),'control_insn_refs':len(rc),
        's9_ref_lines':rs})

print('\n=== GLOBAL S9 REF LIST (0x7e1950..0x7e19b0) ===')
print('count',len(glob_s9))
for r in glob_s9: print('GREF',r['va'],r['bytes'],r['text'])
print('\n=== GLOBAL CONTROL REF LIST (0x7e2000..0x7e2060) ===')
print('count',len(glob_ct))
for r in glob_ct: print('GCREF',r['va'],r['bytes'],r['text'])
print('\n=== POSITIVE/CONTROL SUMMARY ===')
print('host_s9_refs_sum',sum(s['s9_insn_refs'] for s in summary))
print('host_control_refs_sum',sum(s['control_insn_refs'] for s in summary))
print('global_diff_s9_minus_control',len(glob_s9)-len(glob_ct))
print('SUMMARY_JSON',json.dumps(summary,indent=2))
print('elapsed_sec',round(time.time()-t0,3))
print('END')
