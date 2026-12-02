#!/usr/bin/env python3
"""R264-B: static census of three .data scalars in gamemd.exe .text.
Read-only except for产物写入 _cards/_r264/B_pending/。
"""
import os, re, sys, json, hashlib, struct, collections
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

pe=pefile.PE(EXE)
IB=pe.OPTIONAL_HEADER.ImageBase
textsec=None
for s in pe.sections:
    if s.Name.rstrip(b'\0')==b'.text': textsec=s; break
assert textsec is not None
TV=IB+textsec.VirtualAddress
TSZ=textsec.Misc_VirtualSize
TRW=textsec.PointerToRawData
raw=pe.get_data(textsec.VirtualAddress, TSZ)
print('EXE_SHA256', sha256_file(EXE))
print('TEXT_SHA256', sha256_file(TEXT))
print('TEXTSECTION VA=%#x VSZ=%#x RAWPTR=%#x RAWLEN=%d'%(TV,TSZ,TRW,len(raw)))

# --- byte census: every 4-byte LE immediate occurrence inside .text (all byte offsets) ---
# Occurrence addresses in VA form; we later map to instruction starts via disasm bytes.
occ=collections.defaultdict(list)
for a in ADDRS:
    pat=struct.pack('<I', a)
    start=0
    while True:
        i=raw.find(pat,start)
        if i<0: break
        occ[a].append(TV+i)
        start=i+1

# --- parse full disassembly text once (streaming): instruction bytes + text + ret/int3 boundaries ---
line_re=re.compile(r'^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]+(?:\s+[0-9a-fA-F]+)*)\s*\t?\s*(.*)$')
# objdump emits bytes separated by spaces in a column then tab then mnemonic.
ins_by_addr={}
ret_addrs=set(); int3_addrs=set(); nlines=0
with open(TEXT,'r',errors='replace') as f:
    for line in f:
        m=line_re.match(line)
        if not m: continue
        nlines+=1
        a=int(m.group(1),16)
        bstr=m.group(2)
        txt=m.group(3).strip()
        try:
            b=bytes.fromhex(bstr.replace(' ',''))
        except ValueError:
            b=b''
        ins_by_addr[a]=(b,txt)
        tl=txt.lower()
        if re.match(r'^(ret|retf|iret)\b', tl): ret_addrs.add(a)
        if re.match(r'^(int3|hlt)\b', tl): int3_addrs.add(a)
print('DISASM_INSN_LINES', nlines, 'RET_COUNT',len(ret_addrs),'INT3_COUNT',len(int3_addrs))

# map each byte occurrence to containing instruction start: try all starts whose [start,start+len) covers pos
# optimization: for each occurrence byte position pos (VA->offset), look backwards up to 15 bytes for a parsed instruction start.
for a in ADDRS:
    mapped=[]
    for va in occ[a]:
        pos=va-TV
        found=None
        for back in range(0,16):
            s=pos-back
            if s<0: break
            ent=ins_by_addr.get(TV+s)
            if ent:
                b,txt=ent
                if back < len(b):
                    found=(TV+s, txt, b.hex(), back)
                    break
        mapped.append((va, found))
    occ[a]=mapped

# classify R/W using mnemonic text; explicit abs operand may be part of instruction
def classify(txt):
    t=txt.lower().strip()
    # x87 stores
    if re.match(r'^fstp?\b',t) or re.match(r'^fst\b',t):
        return 'W'
    # x87 loads / arithmetic with source operand = read
    if re.match(r'^(fld|fadd|fsub|fmul|fdiv|fcom|fcomp|fabs|fchs)\b',t):
        return 'R'
    # mov reg, ds:ABS  -> read ; mov ds:ABS, reg/imm -> write
    mm=re.match(r'^(mov[a-z]*)\s+(.*?)\s*,\s*(.*)$',t)
    if mm and mm.group(1).startswith('mov'):
        src=mm.group(3).strip(); dst=mm.group(2).strip()
        if 'ds:' in src or src.startswith('0x'):
            return 'R'
        if 'ds:' in dst or dst.startswith('0x'):
            return 'W'
        # fallback: abs addr as bare hex operand
        return None
    if re.match(r'^(add|sub|inc|dec|cmp|xchg|test|and|or)\b',t):
        return 'RW?'
    return None

# --- function entry estimate from ret/int3 boundaries ---
# Build ordered list of instruction addresses. A function starts at the instruction
# immediately after a ret/int3/hlt, or at .text start.
sorted_ins=sorted(ins_by_addr)
starts=[TV]
for a in sorted_ins:
    prev=a-1
    # boundary if any instruction ended at prev-1; simply use membership of a-? via scanning ret set:
for a in sorted(ret_addrs|int3_addrs):
    nxt=a+1
    while nxt not in ins_by_addr and nxt<TV+TSZ: nxt+=1
    if nxt<TV+TSZ and nxt not in starts: starts.append(nxt)
starts=sorted(set(starts))
import bisect
def func_entry(va):
    i=bisect.bisect_right(starts,va)-1
    return starts[i] if i>=0 else None

# --- startup table entries from .data ---
data_sec=None
for s in pe.sections:
    if s.Name.rstrip(b'\0')==b'.data': data_sec=s; break
assert data_sec is not None
DV=IB+data_sec.VirtualAddress
def read_va(va,n):
    return pe.get_data(va-IB,n)
start_entries=set()
for va in range(0x812004,0x815da0,4):
    v=struct.unpack('<I',read_va(va,4))[0]
    if v: start_entries.add(v)
for i in range(4):
    v=struct.unpack('<I',read_va(0x815dac+4*i,4))[0]
    if v: start_entries.add(v)
print('STARTUP_TABLE_COUNT', len(start_entries))

# --- assemble sites ---
sites=collections.defaultdict(list)
for a in TARGETS:
    for va,mp in occ[a]:
        if mp is None:
            sites[a].append(dict(site_va=hex(va),instruction=None,note='no instruction start found',rw='?',func=None,in_table=None))
            continue
        ista,txt,hexb,back=mp
        rw=classify(txt)
        fe=func_entry(ista)
        sites[a].append(dict(site_va=hex(va),instruction_va=hex(ista),bytes=hexb,disasm=txt,rw=rw,
                             func_entry=(hex(fe) if fe else None), in_startup=(fe in start_entries if fe else None)))
    print('ADDR',hex(a),'BYTE_OCCURRENCES',len(occ[a]),'SITES',len(sites[a]))

# --- negative control occurrences ---
neg=[]
for va,mp in occ[CONTROL]:
    neg.append(dict(site_va=hex(va), instruction_va=(hex(mp[0]) if mp else None), disasm=(mp[1] if mp else None)))
print('NEG_CONTROL',hex(CONTROL),'BYTE_OCCURRENCES',len(occ[CONTROL]))

# --- 0xabefd0 byte-level check in functions 0x5b2ca0 / 0x5b2d00 ---
def dump_range(lo,hi):
    out=[]
    for a in sorted_ins:
        if lo<=a<=hi:
            b,txt=ins_by_addr[a]; out.append((hex(a),b.hex(),txt))
    return out
fd0=[a for a in TARGETS if a==0xabefd0]
# search disasm lines referencing abefd0 in the two funcs
fd0_lines=[]
for lo,hi in [(0x5b2ca0,0x5b2d00),(0x5b2d00,0x5b2d60)]:
    for a in sorted_ins:
        if lo<=a<=hi:
            b,txt=ins_by_addr[a]
            if 'abefd0' in txt.lower(): fd0_lines.append(dict(func=hex(lo),va=hex(a),bytes=b.hex(),disasm=txt))
# byte-level: locate LE imm abefd0 within these ranges
fd0_bytes=[]
pat=struct.pack('<I',0xabefd0)
for lo,hi in [(0x5b2ca0,0x5b2d00),(0x5b2d00,0x5b2d60)]:
    seg=raw[lo-TV:hi-TV]
    p=0
    while True:
        i=seg.find(pat,p)
        if i<0: break
        fd0_bytes.append(dict(func=hex(lo),va=hex(lo+i)))
        p=i+1

# --- non-startup readers/writers: first 10 disasm lines + op sequence ---
nonstartup=[]
seen=set()
for a in TARGETS:
    for s in sites[a]:
        if s.get('func_entry') and s['in_startup'] is False:
            fe=int(s['func_entry'],16)
            if fe in seen: continue
            seen.add(fe)
            # find function end: next entry after fe
            i=bisect.bisect_right(starts,fe)
            fe_end=starts[i] if i<len(starts) else TV+TSZ
            first=[]
            cnt=0
            for x in sorted_ins:
                if fe<=x<fe_end:
                    b,txt=ins_by_addr[x]; first.append(dict(va=hex(x),bytes=b.hex(),disasm=txt)); cnt+=1
                    if cnt>=10: break
            ops=[]
            for tg in TARGETS:
                for s2 in sites[tg]:
                    if s2.get('func_entry')==s['func_entry']:
                        ops.append(dict(addr=hex(tg),site=s2['site_va'],rw=s2['rw'],disasm=s2['disasm']))
            nonstartup.append(dict(func_entry=hex(fe),func_end=hex(fe_end),in_startup=False,first10=first,scalar_ops=ops))

result=dict(
    meta=dict(exe_sha256=sha256_file(EXE),text_sha256=sha256_file(TEXT),imagebase=hex(IB),
              text_va=hex(TV),text_vsize=hex(TSZ),startup_entries=len(start_entries),
              disasm_insn_lines=nlines),
    census={hex(a):dict(R=sum(1 for s in sites[a] if s['rw']=='R'),
                        W=sum(1 for s in sites[a] if s['rw']=='W'),
                        other=sum(1 for s in sites[a] if s['rw'] not in ('R','W')),
                        total=len(sites[a])) for a in TARGETS},
    negatives=dict(addr=hex(CONTROL),byte_occurrences=len(occ[CONTROL]),sites=neg),
    fd0=dict(disasm_refs=fd0_lines,byte_occurrences=fd0_bytes),
    nonstartup=nonstartup,
)
with open(OUT+'/census.json','w') as f: json.dump(result['census'],f,indent=2)
with open(OUT+'/rw_sites.json','w') as f: json.dump({hex(a):sites[a] for a in TARGETS},f,indent=2)
with open(OUT+'/negatives.json','w') as f: json.dump(dict(negatives=result['negatives'],fd0=result['fd0'],nonstartup=result['nonstartup'],meta=result['meta']),f,indent=2)
with open(OUT+'/full_result.json','w') as f: json.dump(result,f,indent=2)

# console summary
print('=== CENSUS ===')
for a in TARGETS:
    c=result['census'][hex(a)]
    print(hex(a),'R=%d W=%d other=%d total=%d'%(c['R'],c['W'],c['other'],c['total']))
    for s in sites[a]:
        print('  SITE',s['site_va'],'INSN',s.get('instruction_va'),'RW',s['rw'],'FUNC',s['func_entry'],'IN_TABLE',s['in_startup'],'DISASM',s.get('disasm'))
print('=== NEG CONTROL ===',hex(CONTROL),len(occ[CONTROL]))
for n in neg[:20]: print('  ',n)
print('=== FD0 ===')
for d in fd0_lines: print('  DISASM',d)
for d in fd0_bytes: print('  BYTE',d)
print('=== NONSTARTUP ===',len(nonstartup))
for ns in nonstartup:
    print(' FUNC',ns['func_entry'],'END',ns['func_end'])
    for x in ns['first10']: print('   ',x['va'],x['bytes'],x['disasm'])
    print('  OPS',ns['scalar_ops'])
print('DONE_OUT',OUT)
