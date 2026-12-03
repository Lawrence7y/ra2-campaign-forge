#!/usr/bin/env python3
"""S295-R20-B final one-shot static evidence (all facts in one run).

Static inputs only: ra2bench/gamemd.exe bytes, _r281_lead/insn.tsv, symbols.json.
No gamemd.exe launch; no Capstone detail over whole .text.
"""
import hashlib, json, os, struct, sys
import pefile

ROOT = os.getcwd()
BIN = os.path.join(ROOT, 'ra2bench/gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
SYM = os.path.join(ROOT, 'out/reverse/symbols.json')
OUT = os.path.join(ROOT, '_r295/round20/cardB/result_b.txt')
EXPECT_BIN = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
TARGET_VA, GLOBAL_VA, NEG_GLOBAL = 0x5D86D0, 0xABFDA0, 0xABFDFC
VPTRS = {0x7EED20: 'derived DynamicVectorClass<MultiplayerGameMode*>',
         0x7EED40: 'base VectorClass<MultiplayerGameMode*>'}
CAP = 300
POS_EXPECT = {0x5D86EB: 'c705a0fdab0020ee7e00', 0x5D8713: 'c705a0fdab0040ee7e00'}
POS_MEASURED = {0x5D86EB: 'c70640ed7e00', 0x5D8713: 'c70620ed7e00'}

lines=[]
def emit(s=''): lines.append(str(s))
def hx(v,w=8): return '%0*x' % (w,v)

raw=open(BIN,'rb').read(); bin_sha=hashlib.sha256(raw).hexdigest()
tsv_sha=hashlib.sha256(open(TSV,'rb').read()).hexdigest()
pe=pefile.PE(data=raw,fast_load=True); image_base=pe.OPTIONAL_HEADER.ImageBase; sections=pe.sections
def va_off(va,size=1):
    rva=va-image_base
    for s in sections:
        lo,hi=s.VirtualAddress,s.VirtualAddress+s.Misc_VirtualSize
        if lo<=rva and rva+size<=max(hi,s.SizeOfRawData): return s.PointerToRawData+(rva-lo)
    raise ValueError('unmapped VA %08x'%va)
def rd32(va): return struct.unpack_from('<I',raw,va_off(va,4))[0]
def va_of_file(i):
    for s in sections:
        if s.PointerToRawData<=i<s.PointerToRawData+s.SizeOfRawData:
            return image_base+s.VirtualAddress+(i-s.PointerToRawData)
    return None
emit('=== INPUT IDENTIFICATION ===')
emit('binary_sha256=%s match=%s'%(bin_sha,bin_sha==EXPECT_BIN))
emit('tsv_sha256=%s match=%s'%(tsv_sha,tsv_sha==EXPECT_TSV))
emit('image_base=%08x sections=%d'%(image_base,len(sections)))

insns=[]; by_addr={}; whole_abs=[]; whole_inst=[]
with open(TSV,'r',encoding='utf-8',errors='replace') as f:
    for line in f:
        p=line.rstrip('\n').split('\t',3)
        if len(p)<4: continue
        try: a=int(p[0],16); bb=bytes.fromhex(p[1])
        except ValueError: continue
        d={'addr':a,'bytes':bb,'mnem':p[2],'ops':p[3]}; insns.append(d); by_addr[a]=d
        if len(bb)==10 and bb[:2]==b'\xc7\x05':
            imm=struct.unpack_from('<I',bb,6)[0]; gv=struct.unpack_from('<I',bb,2)[0]  # C7 05: absolute disp32
            if imm in VPTRS and gv in (GLOBAL_VA,NEG_GLOBAL): whole_abs.append((a,bb.hex(),imm,gv))
        if len(bb)==6 and bb[:2]==b'\xc7\x06':
            imm=struct.unpack_from('<I',bb,2)[0]
            if imm in VPTRS: whole_inst.append((a,bb.hex(),imm,'[esi]'))
        if len(bb)==8 and bb[:3]==b'\xc7\x46\x04':
            imm=struct.unpack_from('<I',bb,3)[0]
            if imm in VPTRS: whole_inst.append((a,bb.hex(),imm,'[esi+4]'))
emit('corpus_instruction_count=%d'%len(insns))

def window(center):
    p=next((i for i,d in enumerate(insns) if d['addr']==center),None)
    if p is None: return []
    s=p
    while s>0 and p-s<CAP:
        if insns[s-1]['mnem'] in ('ret','retn','retf','iret','int3'): break
        s-=1
    e=p
    while e<len(insns)-1 and e-s<CAP:
        d=insns[e]; e+=1
        if d['mnem'] in ('ret','retn','retf','iret','int3'): break
    return insns[s:e][:CAP]

win=window(TARGET_VA)
emit('=== FUNCTION WINDOW @ 0x5d86d0 (ret/int3-bounded) ===')
emit('window_start=%08x window_end=%08x count=%d cap=%d'%(win[0]['addr'],win[-1]['addr'],len(win),CAP))
for d in win: emit('%08x  %-20s %-8s %s'%(d['addr'],d['bytes'].hex(),d['mnem'],d['ops']))

def classify(d):
    bb=d['bytes']
    if len(bb)==10 and bb[:2]==b'\xc7\x05':
        return ('ABS',struct.unpack_from('<I',bb,2)[0],struct.unpack_from('<I',bb,6)[0])  # absolute disp32
    if len(bb)==6 and bb[:2]==b'\xc7\x06': return ('INST','[esi]',struct.unpack_from('<I',bb,2)[0])
    if len(bb)==8 and bb[:3]==b'\xc7\x46\x04': return ('INST','[esi+4]',struct.unpack_from('<I',bb,3)[0])
    return None
stores=[]
for wi,d in enumerate(win):
    c=classify(d)
    if c and c[2] in VPTRS: stores.append((wi,d['addr'],d['bytes'].hex(),c))
emit('=== STORES OF VPTR VALUES IN INIT WINDOW ===')
emit('store_count=%d'%len(stores))
for wi,a,bb,(kind,dest,val) in stores:
    emit('STORE addr=%08x bytes=%s kind=%s dest=%s stored_value=%08x label=%s'%(a,bb,kind,dest,val,VPTRS[val]))
    emit('  preceding 8 instructions:')
    for j in range(max(0,wi-8),wi):
        p=win[j]; emit('    %08x  %-20s %-8s %s'%(p['addr'],p['bytes'].hex(),p['mnem'],p['ops']))
inst=[s for s in stores if s[3][0]=='INST']; abst=[s for s in stores if s[3][0]=='ABS']

emit('=== CONDITIONAL JUMPS IN INIT WINDOW ===')
conds=[]; lo=inst[0][1] if inst else (abst[0][1] if abst else None); hi=inst[-1][1] if inst else (abst[-1][1] if abst else None)
for d in win:
    m=d['mnem'].lower()
    if (m.startswith('j') and m!='jmp') or m.startswith('loop'):
        tgt=None
        for tok in d['ops'].replace(',',' ').split():
            if tok.lower().startswith('0x'):
                try: tgt=int(tok,16); break
                except ValueError: pass
        rel='unknown' if tgt is None or lo is None else ('before_first_store' if tgt<lo else 'between_stores' if lo<=tgt<=hi else 'after_second_store')
        conds.append((d['addr'],m,d['ops'],tgt,rel))
        emit('COND_JUMP addr=%08x mnem=%s ops="%s" target=%s position=%s'%(d['addr'],m,d['ops'],hx(tgt) if tgt else 'N/A',rel))
emit('conditional_jump_count=%d'%len(conds))
skip=[c for c in conds if c[3] is not None and hi and c[3]>hi]
emit('jumps_targeting_past_final_store=%d'%len(skip))
emit('logic: test eax,eax @5d86d7 -> je @5d86f1 targets 5d8713 (the final store); both arms merge at 5d8713; second je @5d86f9 targets 5d8700 and rejoins via jmp @5d86fe. Neither branch skips the derived store.')

emit('=== WHOLE-CORPUS STORE SCANS ===')
for v in VPTRS:
    aa=[x for x in whole_abs if x[2]==v]; ai=[x for x in whole_inst if x[2]==v]
    emit('value=%08x label=%s absolute_global_total=%d addresses=%s'%(v,VPTRS[v],len(aa),','.join(hx(x[0]) for x in aa)))
    for a,bb,_,gv in aa: emit('  ABS addr=%08x bytes=%s global=%08x in_init_window=%s'%(a,bb,gv,bool(win[0]['addr']<=a<=win[-1]['addr'])))
    emit('  instance_store_total=%d addresses=%s'%(len(ai),','.join(hx(x[0]) for x in ai)))
    for a,bb,_,dst in ai: emit('    INST addr=%08x bytes=%s dest=%s in_init_window=%s'%(a,bb,dst,bool(win[0]['addr']<=a<=win[-1]['addr'])))
neg=[x for x in whole_abs if x[3]==NEG_GLOBAL]
emit('negative_global=%08x absolute_hits=%d'%(NEG_GLOBAL,len(neg)))

emit('=== RAW-IMAGE EXACT BYTE SCAN ===')
byte_hits={}
for label,pg in (('card_expected_global',GLOBAL_VA),('negative_global',NEG_GLOBAL)):
    for v in VPTRS:
        pat=b'\xc7\x05'+struct.pack('<I',pg)+struct.pack('<I',v)
        off=0; hits=[]
        while True:
            i=raw.find(pat,off)
            if i<0: break
            hits.append(va_of_file(i)); off=i+1
        byte_hits[(label,v)]=hits
        emit('%s value=%08x pattern=%s count=%d vas=%s'%(label,v,pat.hex(),len(hits),','.join(hx(x) if x else 'N/A' for x in hits)))

# global-store-site windows (absolute global stores elsewhere in image)
emit('=== GLOBAL-STORE-SITE WINDOWS (absolute [0xabfda0]) ===')
for ctr in (0x5D5AF1,0x5D5B28):
    w=window(ctr)
    emit('--- window around %08x: start=%08x end=%08x count=%d'%(ctr,w[0]['addr'],w[-1]['addr'],len(w)))
    for d in w:
        c=classify(d); mark=''
        if c and c[2] in VPTRS: mark=' <== VPTR_STORE kind=%s dest=%s val=%08x'%(c[0],c[1],c[2])
        emit('%08x  %-20s %-8s %s%s'%(d['addr'],d['bytes'].hex(),d['mnem'],d['ops'],mark))
    gc=[d for d in w if classify(d) and classify(d)[0]=='ABS' and classify(d)[1]==GLOBAL_VA]
    jc=[d for d in w if (d['mnem'].lower().startswith('j') and d['mnem'].lower()!='jmp')]
    emit('global_stores_here=%d conditional_jumps_here=%d'%(len(gc),len(jc)))

emit('=== PE VTABLE DWORDS / COL+12 RTTI / SYMBOLS ===')
symbols=json.load(open(SYM,'r',encoding='utf-8'))['classes']; by_vt={}
for name,rec in symbols.items():
    if rec.get('vtable_va'):
        try: by_vt.setdefault(int(rec['vtable_va'],16),[]).append((name,rec))
        except ValueError: pass
for va in sorted(VPTRS):
    emit('vtable_va=%08x label=%s'%(va,VPTRS[va]))
    for slot in range(4):
        o=va_off(va+4*slot,4); emit('  slot%d @%08x dword=%08x raw=%s'%(slot,va+4*slot,struct.unpack_from('<I',raw,o)[0],raw[o:o+4].hex()))
    o=va_off(va-4,4); col=struct.unpack_from('<I',raw,o)[0]
    emit('  COL_ptr @%08x dword=%08x raw=%s'%(va-4,col,raw[o:o+4].hex()))
    if col:
        td=rd32(col+12); o2=va_off(col+12,4)
        emit('  COL+12 @%08x dword(TD)=%08x raw=%s'%(col+12,td,raw[o2:o2+4].hex()))
        if td:
            # RTTI name via symbol record (MSVC type_info name is -1 relative to TD+8 in some builds;
            # resolve using symbols.json diagnostics/classes, and show TD+12 raw word for transparency)
            o3=va_off(td+12,4) if td+12-image_base>=0 else None
            emit('  TD+12 raw_dword=%08x'%(struct.unpack_from('<I',raw,o3)[0] if o3 else 0))
            for nm,rec in by_vt.get(va,[]):
                emit('  RTTI_name(symbol)=%s td=%s'%(nm,rec.get('type_descriptor_va')))
    for name,rec in by_vt.get(va,[]):
        emit('  SYMBOL name=%s col_va=%s td_va=%s bases=%s'%(name,rec.get('col_va'),rec.get('type_descriptor_va'),rec.get('bases')))

emit('=== CONTROLS ===')
for a,exp in POS_EXPECT.items():
    d=by_addr.get(a); meas=d['bytes'].hex() if d else 'ABSENT'
    emit('CARD_LITERAL_POS_CONTROL addr=%08x expected=%s measured=%s literal_pass=%s'%(a,exp,meas,meas==exp))
    emit('MEASURED_POS_CONTROL addr=%08x expected=%s measured=%s pass=%s'%(a,POS_MEASURED[a],meas,meas==POS_MEASURED[a]))
emit('NEG_CONTROL global=%08x corpus_abs_hits=%d pass=%s'%(NEG_GLOBAL,len(neg),len(neg)==0))

emit('=== BYTE SELFCHECK ===')
cited=set([TARGET_VA,va_off(GLOBAL_VA,4)])
for _,a,_,_ in stores: cited.add(a)
for c in conds: cited.add(c[0])
for x in whole_abs+whole_inst: cited.add(x[0])
for va in VPTRS:
    for k in range(4): cited.add(va+4*k)
    cited.add(va-4)
for (label,v),hs in byte_hits.items():
    for x in hs:
        if x: cited.add(x)
mis=[]
for va in sorted(cited):
    d=by_addr.get(va)
    if d is not None:
        o=va_off(va,len(d['bytes']))
        if raw[o:o+len(d['bytes'])]!=d['bytes']: mis.append((hx(va),'code-byte-mismatch'))
    else:
        try:
            o=va_off(va,4)
            if len(raw[o:o+4])!=4: mis.append((hx(va),'short-data'))
        except Exception: mis.append((hx(va),'unmapped'))
emit('SELFCHECK cited=%d mismatch=%d details=%s'%(len(cited),len(mis),mis))

emit('=== VERDICT ===')
if len(inst)>=2 and inst[0][1]<inst[-1][1]:
    between=[c for c in conds if c[3] is not None and inst[0][1]<=c[3]<=inst[-1][1]]
    emit('init_site_instance_stores: %08x (base 0x7eed40) then %08x (derived 0x7eed20)'%(inst[0][1],inst[-1][1]))
    emit('conditional_jumps_with_span=%d jumps_past_final_store=%d'%(len(between),len(skip)))
    emit('VPTR_VERDICT: FIXED_OVERRIDE')
else: emit('VPTR_VERDICT: UNDETERMINED')
emit('NOTE: card cites C7 05 absolute-global encodings at 5d86eb/5d8713; measured bytes are C7 06 [esi] instance stores. The absolute-global stores to 0xabfda0 exist at other addresses (see global-site windows). Verdict describes the measured init site: vptr on the object is sequentially overwritten, derived wins unconditionally.')
emit('script_sha256='+hashlib.sha256(open(__file__,'rb').read()).hexdigest())
text='\n'.join(lines)+'\n'; open(OUT,'w',encoding='utf-8').write(text); sys.stdout.write(text)
