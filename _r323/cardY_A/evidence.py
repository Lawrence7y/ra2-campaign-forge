#!/usr/bin/env python3
# R323Y Card A evidence: strict constructor bodies at 0x477db0 / 0x477be0
import re, hashlib, struct, os
BASE = '/home/t628/projects/ra2-campaign-forge'
TSV  = BASE + '/_r281_lead/insn.tsv'
PE   = BASE + '/ra2bench/gamemd.exe'
OUT  = BASE + '/_r323/cardY_A/result.txt'
ENTRIES = [0x477db0, 0x477be0]
FAKE_ENTRIES = [0x477db1, 0x477be1]
FAKE_IMM = 0x7effff
lines=[]
def emit(s=''): lines.append(str(s))
def sha256_file(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()
def rt(r): return '%08x\t%s\t%s\t%s'%(r['addr'],r['bytes'],r['mnemonic'],r['operands'])
def parse_mem_dest(ops):
    m=re.search(r'\[([^\]]+)\]',ops)
    if not m: return None
    width=None
    w=re.match(r'\s*(byte|word|dword|qword)\s+ptr\b',ops)
    if w: width=w.group(1)
    e=m.group(1)
    regs=[]; disp=None
    for p in re.split(r'\s*\+\s*|\s*-\s*',e):
        p=p.strip()
        if not p: continue
        r=re.match(r'^(eax|ebx|ecx|edx|esi|edi|ebp|esp)$',p,re.I)
        if r: regs.append((r.group(1).lower(),1)); continue
        r=re.match(r'^(eax|ebx|ecx|edx|esi|edi|ebp|esp)\*(\d+)$',p,re.I)
        if r: regs.append((r.group(1).lower(),-int(r.group(2)))); continue
        try: disp=int(p,16) if p.lower().startswith('0x') else int(p,10)
        except ValueError: pass
    base=None
    for r,sg in regs:
        if sg==1 and r!='esp': base=r; break
    if base is None and regs: base=regs[0][0]
    if disp is None:
        mm=re.search(r'\[[^]]*?\-\s*(0x[0-9a-fA-F]+|\d+)\s*\]',e)
        if mm: disp=-(int(mm.group(1),16) if mm.group(1).lower().startswith('0x') else int(mm.group(1)))
    return (base,disp,width)

touched=set(ENTRIES)|set(FAKE_ENTRIES); lo,hi=0x477000,0x478000
window=[]; exact={}; dup=set(); row_count=0
with open(TSV,'r',encoding='utf-8',errors='replace') as f:
    for line in f:
        row_count+=1
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        try: a=int(p[0],16)
        except ValueError: continue
        r={'addr':a,'bytes':p[1],'mnemonic':p[2],'operands':p[3]}
        if a in touched:
            if a in exact: dup.add(a)
            else: exact[a]=r
        if lo<=a<hi: window.append(r)
window.sort(key=lambda r:r['addr'])
exact_addrs=set(exact.keys())

emit('=== R323Y CARD A EVIDENCE ===')
emit('TSV_PATH '+TSV); emit('TSV_SHA256 '+sha256_file(TSV)); emit('TSV_ROW_COUNT %d'%row_count)
emit('PE_PATH '+PE); emit('PE_SHA256 '+sha256_file(PE)); emit('IMAGE_BASE 0x400000'); emit()

bodies={}; h3=[]
for entry in ENTRIES:
    emit('=== ENTRY 0x%08x ==='%entry)
    if entry not in exact or entry in dup:
        emit('BOUNDARY_STATUS H3: exact entry row missing or duplicated'); h3.append('entry 0x%08x missing/duplicated'%entry); bodies[entry]=None; continue
    emit('ENTRY_ROW '+rt(exact[entry]))
    prev=[r for r in window if r['addr']<entry and r['mnemonic'].startswith('ret')]
    nxt=[r for r in window if r['addr']>=entry and r['mnemonic'].startswith('ret')]
    if not prev or not nxt:
        emit('BOUNDARY_STATUS H3: preceding-ret or first-ret missing'); h3.append('entry 0x%08x boundary missing'%entry); bodies[entry]=None; continue
    pr,nr=prev[-1],nxt[0]
    body=[r for r in window if pr['addr']<r['addr']<=nr['addr']]
    bodies[entry]=body
    emit('PRECEDING_RET '+rt(pr)); emit('FIRST_RET '+rt(nr))
    emit('STRICT_BODY_ROW_COUNT %d'%len(body))
    emit('--- STRICT BODY ROWS (inclusive of first ret; exclusive of preceding ret) ---')
    for r in body: emit(rt(r))
    emit('--- END STRICT BODY ROWS ---'); emit()

writes_by={}
for entry in ENTRIES:
    body=bodies.get(entry); emit('=== MEMORY WRITES 0x%08x ==='%entry)
    if body is None: emit('NO_BODY'); writes_by[entry]=[]; continue
    ws=[]
    for r in body:
        m=r['mnemonic'].lower(); ops=r['operands']
        if m.startswith(('push','pop','cmp','lea')): continue
        if not any(m.startswith(x) for x in ('mov','add','sub','and','or','xor','inc','dec')): continue
        if '[' not in ops: continue
        pd=parse_mem_dest(ops.split(',')[0])
        if not pd: continue
        base,disp,width=pd; imm=None
        im=re.search(r',\s*(0x[0-9a-fA-F]+)\b',ops)
        if im: imm=int(im.group(1),16)
        else:
            im=re.search(r',\s*(-?\d+)\b',ops)
            if im: imm=int(im.group(1))
        ws.append({'row':r,'base':base,'disp':disp,'width':width,'imm':imm})
    writes_by[entry]=ws; emit('WRITE_COUNT %d'%len(ws))
    for w in ws:
        emit('WRITE\t%s\tbase=%s\tdisp=%s\twidth=%s\timm=%s'%(rt(w['row']),w['base'],w['disp'],w['width'],('0x%x'%w['imm']) if w['imm'] is not None else 'None'))
    emit('--- GROUP BY IMMEDIATE ---'); g={}
    for w in ws: g.setdefault(w['imm'],[]).append(w)
    for im in sorted(g,key=lambda x:(x is None,x if x is not None else 0)):
        emit('IMM\t%s\tCOUNT=%d'%(('0x%x'%im) if im is not None else 'None',len(g[im])))
        for w in g[im]: emit('  '+rt(w['row']))
    emit('--- GROUP BY DESTINATION BASE ---'); bg={}
    for w in ws: bg.setdefault(w['base'],[]).append(w)
    for b in sorted(bg,key=str):
        emit('BASE\t%s\tCOUNT=%d'%(b,len(bg[b])))
        for w in bg[b]: emit('  '+rt(w['row']))
    emit()

_PE=open(PE,'rb').read()
_po=struct.unpack_from('<I',_PE,0x3c)[0]; _ns=struct.unpack_from('<H',_PE,_po+6)[0]
_osz=struct.unpack_from('<H',_PE,_po+20)[0]; _sec=_po+24+_osz
SECS=[]
for i in range(_ns):
    s=_sec+40*i
    vs,va,rs,ra=struct.unpack_from('<IIII',_PE,s+8)
    SECS.append((va,max(vs,rs),ra))
IMAGE_BASE=0x400000
def pe_area(va,size=64):
    rva=va-IMAGE_BASE
    if rva<0: return None,None
    for v,sp,ra in SECS:
        if v<=rva<v+sp:
            off=ra+(rva-v)
            return off,_PE[off:off+size]
    return None,None
emit('=== PE SECTION TABLE ===')
for v,sp,ra in SECS: emit('SEC VA=0x%08x SPAN=0x%x RAW=0x%08x'%(v,sp,ra))
emit()
emit('=== PE ANCHORS ===')
anchor_specs=[]
for e in ENTRIES: anchor_specs.append(('entry 0x%08x'%e,e))
for e in ENTRIES:
    for w in writes_by.get(e,[]):
        if w['imm'] is not None and 0x7e0000<=w['imm']<=0x7effff:
            anchor_specs.append(('write-row 0x%08x imm 0x%08x'%(w['row']['addr'],w['imm']),w['row']['addr']))
            anchor_specs.append(('vtable-VA 0x%08x (from row 0x%08x)'%(w['imm'],w['row']['addr']),w['imm']))
for label,va in anchor_specs:
    off,ch=pe_area(va); emit('ANCHOR '+label)
    if ch is None or len(ch)<8: emit('  UNMAPPED_OR_SHORT'); continue
    emit('  VA 0x%08x'%va); emit('  FILE_OFFSET 0x%08x'%off)
    emit('  BYTES_64 '+' '.join('%02x'%b for b in ch))
    emit('  DWORDS_LE_8 '+' '.join('%08x'%x for x in struct.unpack_from('<8I',ch,0)))
    emit('  DWORD0_LE 0x%08x'%struct.unpack_from('<I',ch,0)[0])
emit()

emit('=== CONTROLS ==='); callcnt={}
# Card-stipulated positive control applies to the 0x477db0 body only.
e=ENTRIES[0]; body=bodies.get(e)
if body is None:
    emit('POSITIVE_CONTROL 0x%08x FAIL: no body'%e)
else:
    call_rows=[r for r in body if r['mnemonic'].startswith('call')]
    call_to_entry=[r for r in body if r['mnemonic'].startswith('call') and re.search(r'(?:0x)?%x\b'%e,r['operands'].lower())]
    has_w=len(writes_by.get(e,[]))>0; callcnt[e]=len(call_rows)
    ok=len(call_rows)>0 and has_w
    emit('POSITIVE_CONTROL 0x%08x %s: call_rows_in_body=%d memory_writes=%d'%(e,'PASS' if ok else 'FAIL',len(call_rows),len(writes_by.get(e,[]))))
    for r in call_rows: emit('  CALL_IN_BODY '+rt(r))
    emit('  SUPPLEMENTAL call_to_0x477db0_rows=%d'%len(call_to_entry))
for e in ENTRIES[1:]:
    body=bodies.get(e)
    if body is None: emit('POSITIVE_CONTROL_SECONDARY 0x%08x FAIL: no body'%e); continue
    call_rows=[r for r in body if r['mnemonic'].startswith('call')]; callcnt[e]=len(call_rows)
    emit('POSITIVE_CONTROL_SECONDARY 0x%08x: call_rows_in_body=%d memory_writes=%d (card requires call-to-entry for 0x477db0 only)'%(e,len(call_rows),len(writes_by.get(e,[]))))
for f in FAKE_ENTRIES:
    ok=f not in exact_addrs
    emit('NEGATIVE_CONTROL fake_entry 0x%08x %s: exact_row=%s'%(f,'PASS' if ok else 'FAIL',rt(exact[f]) if f in exact else 'absent'))
fw=[(e,w) for e in ENTRIES for w in writes_by.get(e,[]) if w['imm']==FAKE_IMM]
emit('NEGATIVE_CONTROL fake_immediate 0x%08x %s: matching_writes=%d'%(FAKE_IMM,'PASS' if len(fw)==0 else 'FAIL',len(fw)))
for e,w in fw: emit('  0x%08x '%e+rt(w['row']))
emit()

emit('=== OUTPUT HYGIENE ===')
_hyg=open(OUT,'rb').read()
emit('CR_COUNT %d'%_hyg.count(b'\r'))
emit('BACKTICK_COUNT %d'%_hyg.count(bytes([96])))
emit('LF_ONLY %s'%('PASS' if b'\r' not in _hyg else 'FAIL')); emit()
emit('=== VERDICT ===')
if h3:
    emit('VERDICT H3')
    for x in h3: emit('  H3_REASON '+x)
else:
    a,b=writes_by[ENTRIES[0]],writes_by[ENTRIES[1]]
    ia,ib={w['imm'] for w in a},{w['imm'] for w in b}
    ba,bb={w['base'] for w in a},{w['base'] for w in b}
    da,db={(w['base'],w['disp'],w['width']) for w in a},{(w['base'],w['disp'],w['width']) for w in b}
    emit('IMM_SET_477DB0 '+' '.join(sorted('0x%x'%i for i in ia if i is not None)))
    emit('IMM_SET_477BE0 '+' '.join(sorted('0x%x'%i for i in ib if i is not None)))
    emit('BASE_SET_477DB0 '+' '.join(sorted(str(x) for x in ba)))
    emit('BASE_SET_477BE0 '+' '.join(sorted(str(x) for x in bb)))
    emit('DISPFORM_SET_477DB0_COUNT %d'%len(da)); emit('DISPFORM_SET_477BE0_COUNT %d'%len(db))
    emit('DISPFORM_SET_477DB0 '+' '.join(sorted('%s|%s|%s'%(x[0],x[1],x[2]) for x in da)))
    emit('DISPFORM_SET_477BE0 '+' '.join(sorted('%s|%s|%s'%(x[0],x[1],x[2]) for x in db)))
    diff=(ia!=ib) or (ba!=bb) or (da!=db)
    emit('VERDICT '+('H1' if diff else 'H2'))
    emit('REASON immediate_sets_differ=%s base_sets_differ=%s dispform_sets_differ=%s'%(ia!=ib,ba!=bb,da!=db))
    emit('CALL_COUNT_477DB0 %d'%callcnt.get(ENTRIES[0],-1)); emit('CALL_COUNT_477BE0 %d'%callcnt.get(ENTRIES[1],-1))
with open(OUT,'w',encoding='utf-8',newline='\n') as f: f.write('\n'.join(lines)+'\n')
outb=open(OUT,'rb').read()
assert b'\r' not in outb and bytes([96]) not in outb, 'hygiene violation'
print('WROTE',OUT,'LINES',len(lines),'BYTES',len(outb),'CR',outb.count(b'\r'),'BT',outb.count(bytes([96])))
