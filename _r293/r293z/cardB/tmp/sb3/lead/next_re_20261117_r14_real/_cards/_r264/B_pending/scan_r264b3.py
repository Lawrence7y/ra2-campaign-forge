#!/usr/bin/env python3
"""R264-B v2: fixed tab-based objdump parsing + R/W classification."""
import os, re, json, hashlib, struct, collections, bisect
import pefile

BASE='/home/t628/projects/ra2-campaign-forge'
EXE=BASE+'/ra2bench/gamemd.exe'
TEXT='/tmp/text_r264_a.txt'
OUT=BASE+'/lead/next_re_20261117_r14/_cards/_r264/B_pending'
os.makedirs(OUT, exist_ok=True)

TARGETS=[0xabefc0,0xabefc4,0xabf030]
CONTROL=0xabf034
ADDRS=TARGETS+[CONTROL]

def sha256_file(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20), b''): h.update(c)
    return h.hexdigest()

pe=pefile.PE(EXE); IB=pe.OPTIONAL_HEADER.ImageBase
textsec=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text')
TV=IB+textsec.VirtualAddress; TSZ=textsec.Misc_VirtualSize
raw=pe.get_data(textsec.VirtualAddress, TSZ)
print('EXE_SHA256',sha256_file(EXE)); print('TEXT_SHA256',sha256_file(TEXT))
print('TEXTSECTION VA=%#x VSZ=%#x RAWLEN=%d'%(TV,TSZ,len(raw)))

# byte census
occ=collections.defaultdict(list)
for a in ADDRS:
    pat=struct.pack('<I',a); p=0
    while True:
        i=raw.find(pat,p)
        if i<0: break
        occ[a].append(TV+i); p=i+1

# streaming parse using TAB columns: addr:\t bytes \t mnemonic
ins_by_addr={}; ret_addrs=set(); int3_addrs=set(); bad=0; nlines=0
with open(TEXT,'r',errors='replace') as f:
    for line in f:
        if not line.startswith('  ') or ':\t' not in line: continue
        cols=line.split('\t')
        if len(cols)<3: bad+=1; continue
        try:
            a=int(cols[0].strip().rstrip(':'),16)
        except ValueError: continue
        bstr=cols[1].strip(); txt=cols[2].strip()
        try: b=bytes.fromhex(bstr)
        except ValueError: bad+=1; b=b''
        ins_by_addr[a]=(b,txt); nlines+=1
        tl=txt.lower()
        if re.match(r'^(ret|retf|iret)\b',tl): ret_addrs.add(a)
        if re.match(r'^(int3|hlt)\b',tl): int3_addrs.add(a)
print('PARSED_INSN',nlines,'BAD_TAB_LINES',bad,'RET',len(ret_addrs),'INT3',len(int3_addrs))

# map byte occurrence -> instruction start via backwards search (max 15 bytes)
for a in ADDRS:
    mapped=[]
    for va in occ[a]:
        pos=va-TV; found=None
        for back in range(16):
            s=pos-back
            if s<0: break
            ent=ins_by_addr.get(TV+s)
            if ent and back<len(ent[0]):
                found=(TV+s,ent[1],ent[0].hex(),back); break
        mapped.append((va,found))
    occ[a]=mapped

def classify(txt):
    t=txt.lower().strip()
    if re.match(r'^f(st|store|nstcw|nstsw)\w*\b',t): return 'W'   # fst/fstp/fnstcw...
    if re.match(r'^(fld|fild|fadd|fsub|fmul|fdiv|fcom|fcomp|fcomi|fucom|fucomp)\b',t): return 'R'
    mm=re.match(r'^(mov\w*)\s+(.+?)\s*,\s*(.+)$',t)
    if mm and mm.group(1).startswith('mov'):
        dst=mm.group(2).strip(); src=mm.group(3).strip()
        if 'ds:' in dst or re.match(r'^0x[0-9a-f]+$',dst): return 'W'
        if 'ds:' in src or re.match(r'^0x[0-9a-f]+$',src): return 'R'
        return '?'
    if re.match(r'^(add|sub|inc|dec|cmp|xchg|test|and|or|xor|ad\w*)\b',t): return 'RW?'
    return '?'

# function boundaries
sorted_ins=sorted(ins_by_addr)
starts=[TV]
for a in sorted(ret_addrs|int3_addrs):
    nxt=a+1
    while nxt not in ins_by_addr and nxt<TV+TSZ: nxt+=1
    if nxt<TV+TSZ and nxt not in starts: starts.append(nxt)

def _next_ins(va):
    i=bisect.bisect_right(sorted_ins,va)
    return sorted_ins[i] if i<len(sorted_ins) else None

def normalize_start(va):
    seen=set()
    while va in ins_by_addr and va not in seen:
        seen.add(va)
        b,txt=ins_by_addr[va]
        tl=txt.lower().strip()
        if b in (b'\x90', b'\xcc', b'\xf4') or tl in ('nop','int3','hlt'):
            nx=_next_ins(va)
            if nx is None: return va
            va=nx
        else:
            break
    return va

starts=sorted(set(normalize_start(x) for x in starts))
def func_entry(va):
    i=bisect.bisect_right(starts,va)-1
    return starts[i] if i>=0 else None

# startup entries
dsec=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.data')
def rd(va,n): return pe.get_data(va-IB,n)
start_entries=set()
for va in range(0x812004,0x815da0,4):
    v=struct.unpack('<I',rd(va,4))[0]
    if v: start_entries.add(v)
for i in range(4):
    v=struct.unpack('<I',rd(0x815dac+4*i,4))[0]
    if v: start_entries.add(v)
print('STARTUP_ENTRIES',len(start_entries))
for q in [0x5b2ca0,0x5b2cfc,0x5b2d00,0x5b2d52,0x5b2d60,0x5b47b7,0x5b47c0,0x5b47e8,0x5b47f0,0x5b4883,0x5b4890,0x5b48f1,0x5b4900,0x5b4914]:
    print('QUERY_STARTUP',hex(q),q in start_entries)

# assemble sites
sites=collections.defaultdict(list)
for a in TARGETS:
    for va,mp in occ[a]:
        if mp is None:
            sites[a].append(dict(site_va=hex(va),instruction_va=None,bytes=None,disasm=None,rw='?',func_entry=None,in_startup=None,note='no_instruction_start'))
        else:
            ista,txt,hexb,back=mp; rw=classify(txt); fe=func_entry(ista)
            sites[a].append(dict(site_va=hex(va),instruction_va=hex(ista),bytes=hexb,disasm=txt,rw=rw,
                                 func_entry=(hex(fe) if fe else None),in_startup=(fe in start_entries if fe else None),
                                 imm_offset_in_insn=back))
    c=collections.Counter(s['rw'] for s in sites[a])
    print('ADDR',hex(a),'BYTE_OCC',len(occ[a]),'R',c['R'],'W',c['W'],'OTHER',len(sites[a])-c['R']-c['W'])
    for s in sites[a]:
        print('  SITE',s['site_va'],'INSN',s['instruction_va'],'OFF',s['imm_offset_in_insn'],'RW',s['rw'],'FUNC',s['func_entry'],'IN_TABLE',s['in_startup'],'DISASM',repr(s['disasm']))

# negative control
neg=[dict(site_va=hex(va),instruction_va=(hex(mp[0]) if mp else None),disasm=(mp[1] if mp else None)) for va,mp in occ[CONTROL]]
print('NEG_CONTROL',hex(CONTROL),'BYTE_OCC',len(neg),neg)

# 0xabefd0 evidence
pat=struct.pack('<I',0xabefd0)
fd0_disasm=[]; fd0_byte=[]
for lo,hi in [(0x5b2ca0,0x5b2d00),(0x5b2d00,0x5b2d60)]:
    seg=raw[lo-TV:hi-TV]; p=0
    while True:
        i=seg.find(pat,p)
        if i<0: break
        fd0_byte.append(dict(func=hex(lo),va=hex(lo+i))); p=i+1
    for a in sorted_ins:
        if lo<=a<=hi:
            b,txt=ins_by_addr[a]
            if 'abefd0' in txt.lower(): fd0_disasm.append(dict(func=hex(lo),va=hex(a),bytes=b.hex(),disasm=txt))
print('FD0_BYTE_OCC',fd0_byte)
for d in fd0_disasm: print('FD0_DISASM',d)

# local disasm dumps for key ranges
for lo,hi,label in [(0x5b2d40,0x5b2d80,'C0_CLEAR'),(0x5b2d00,0x5b2d30,'C4_WRITE'),(0x5b47d0,0x5b4930,'ABF030_READS')]:
    print('=== DUMP',label,'===')
    for a in sorted_ins:
        if lo<=a<=hi:
            b,txt=ins_by_addr[a]; print('  %s  %-20s %s'%(hex(a),b.hex(),txt))

# non-startup RW functions with first10 + op sequence
non=[]; seen=set()
for a in TARGETS:
    for s in sites[a]:
        if s['func_entry'] and s['in_startup'] is False:
            fe=int(s['func_entry'],16)
            if fe in seen: continue
            seen.add(fe)
            i=bisect.bisect_right(starts,fe); fe_end=starts[i] if i<len(starts) else TV+TSZ
            first=[]
            for x in sorted_ins:
                if fe<=x<fe_end:
                    b,txt=ins_by_addr[x]; first.append(dict(va=hex(x),bytes=b.hex(),disasm=txt))
                    if len(first)>=10: break
            ops=[]
            for tg in TARGETS:
                for s2 in sites[tg]:
                    if s2['func_entry']==s['func_entry']:
                        ops.append(dict(addr=hex(tg),site=s2['site_va'],rw=s2['rw'],disasm=s2['disasm']))
            non.append(dict(func_entry=hex(fe),func_end=hex(fe_end),first10=first,scalar_ops=ops))
print('NONSTARTUP_FUNC_COUNT',len(non))
for ns in non:
    print(' FUNC',ns['func_entry'],'END',ns['func_end'])
    for x in ns['first10']: print('   ',x['va'],x['bytes'],x['disasm'])
    print('  OPS',ns['scalar_ops'])

census={hex(a):dict(R=sum(1 for s in sites[a] if s['rw']=='R'),W=sum(1 for s in sites[a] if s['rw']=='W'),
                    other=sum(1 for s in sites[a] if s['rw'] not in ('R','W')),total=len(sites[a])) for a in TARGETS}
meta=dict(exe_sha256=sha256_file(EXE),text_sha256=sha256_file(TEXT),imagebase=hex(IB),text_va=hex(TV),
          text_vsize=hex(TSZ),startup_entries=len(start_entries),parsed_insn=nlines,ret_count=len(ret_addrs),int3_count=len(int3_addrs))
json.dump(census,open(OUT+'/census_v3.json','w'),indent=2)
json.dump({hex(a):sites[a] for a in TARGETS},open(OUT+'/rw_sites_v3.json','w'),indent=2)
json.dump(dict(meta=meta,negatives=dict(addr=hex(CONTROL),byte_occurrences=len(neg),sites=neg),
               fd0=dict(byte_occurrences=fd0_byte,disasm_refs=fd0_disasm),nonstartup=non),open(OUT+'/negatives_v3.json','w'),indent=2)
json.dump(dict(meta=meta,census=census,sites={hex(a):sites[a] for a in TARGETS},
               negatives=dict(addr=hex(CONTROL),sites=neg),fd0=dict(byte_occurrences=fd0_byte,disasm_refs=fd0_disasm),
               nonstartup=non),open(OUT+'/full_result_v3.json','w'),indent=2)
print('DONE')
