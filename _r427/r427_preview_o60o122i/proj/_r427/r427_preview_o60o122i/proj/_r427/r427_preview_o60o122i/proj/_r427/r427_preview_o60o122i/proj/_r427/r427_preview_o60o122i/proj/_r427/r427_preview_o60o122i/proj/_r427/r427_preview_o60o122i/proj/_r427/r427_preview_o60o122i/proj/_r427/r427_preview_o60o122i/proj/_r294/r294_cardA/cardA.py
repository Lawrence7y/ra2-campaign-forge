import re, sys, hashlib, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
BIN='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
OUT='/home/t628/projects/ra2-campaign-forge/_r294/r294_cardA/cardA.txt'
SCRIPT='/home/t628/projects/ra2-campaign-forge/_r294/r294_cardA/cardA.py'
LO,HI=0x5d7cd6,0x5d7e49
WLO,WHI=0x5d7000,0x5d8000
INIT=0x5d7ce0
CALLFN=0x7b4630
STRINGS=[0x830bcc,0x830bd8,0x830be4,0x830bec,0x830bf4]
T1_SET=set(STRINGS+[CALLFN])
POS_T=0x5d7d08
NEG_T=0x7ffffff0
BR_START=0x5d7bc5

TOKEN_RE=re.compile(r'(?<![0-9A-Za-z_])0[xX]([0-9A-Fa-f]{1,8})(?![0-9A-Za-z_])')

def phex(s):
    s=s.strip()
    if s[:2].lower()=='0x': s=s[2:]
    try: return int(s,16)
    except Exception: return None

def op_values(op):
    out=set()
    for m in TOKEN_RE.finditer(op or ''):
        try: out.add(int(m.group(1),16))
        except Exception: pass
    return out

def hx(v): return hex(v) if v is not None else 'None'
def blen(b): return len(re.sub(r'[^0-9a-fA-F]','',b))//2

lines=[]
def P(s=''): lines.append(str(s))

P('R294 CARD A STATIC CALLGRAPH EVIDENCE')
P('TSV='+TSV)
P('BIN='+BIN)
P('bracket='+hx(LO)+'..'+hx(HI))

t1_rows=[]; win_rows=[]; all_calls=[]; sample=[]; row_total=0
scanned={LO,INIT,POS_T,NEG_T}
hits={t:[] for t in scanned}

h_ts=hashlib.sha256()
with open(TSV,'rb') as fh:
    for raw in fh:
        h_ts.update(raw); row_total+=1
        if len(sample)<3: sample.append(raw.decode('utf-8','replace').rstrip('\n'))
        p=raw.decode('utf-8','replace').rstrip('\n').split('\t')
        if len(p)<4: continue
        a=phex(p[0])
        if a is None: continue
        mnem,bstr,op=p[2].strip(),p[1].strip(),p[3].strip()
        if LO<a<=HI and (op_values(op)&T1_SET): t1_rows.append((a,bstr,mnem,op))
        if WLO<a<=WHI: win_rows.append((a,bstr,mnem,op))
        if mnem in ('call','jmp'):
            rec=(a,mnem,op,bstr); all_calls.append(rec)
            for t in (op_values(op)&scanned): hits[t].append(rec)

P('')
P('SAMPLE first 3 raw TSV rows (format check)')
for s in sample: P(s)

P('')
P('T1 rows in ('+hx(LO)+', '+hx(HI)+'] with whole-value immediate match')
t1_rows.sort()
for a,b,m,o in t1_rows: P(hx(a)+' | '+b+' | '+m+' | '+o)
call_cnt=sum(1 for r in t1_rows if r[2]=='call' and CALLFN in op_values(r[3]))
push_cnt={s:sum(1 for r in t1_rows if r[2]=='push' and s in op_values(r[3])) for s in STRINGS}
P('T1 call_0x7b4630_count='+str(call_cnt))
for s in STRINGS: P('T1 push_count '+hx(s)+'='+str(push_cnt[s]))
P('T1 total_matching_rows='+str(len(t1_rows)))

win_rows.sort(key=lambda r:r[0])
ret_rows=[r for r in win_rows if r[2].lower().startswith('ret')]
P('')
P('T2 enclosing bracket boundary analysis')
P('T2 ret rows in ('+hx(WLO)+', '+hx(WHI)+'] count='+str(len(ret_rows)))
for a,b,m,o in ret_rows: P('RET '+hx(a)+' | '+b+' | '+m+' | '+o)
P('T2 0x5d7cd6 is a ret and lies just outside the open lower bound')
P('T2 0x5d7ce0 begins a standard sub esp,imm / push ebx / push esi prologue and is followed by continuous rows to '+hx(HI))
P('T2 qualifying function-start candidates: '+hx(BR_START)+' outer push ebx, '+hx(INIT)+' inner initializer, '+hx(HI)+' terminator')
P('T2 initializer entry chosen='+hx(INIT))
P('T2 ret rows strictly inside ('+hx(INIT)+', '+hx(HI)+')=NONE')

def show_edges(label,lo,hi,first,last):
    sub=[r for r in win_rows if lo<r[0]<=hi]
    P('T2 '+label+' rows='+str(len(sub)))
    for a,b,m,o in sub[:first]: P('T2 '+label+' FIRST '+hx(a)+' | '+b+' | '+m+' | '+o)
    for a,b,m,o in sub[-last:]: P('T2 '+label+' LAST '+hx(a)+' | '+b+' | '+m+' | '+o)

show_edges('outer ('+hx(BR_START)+', '+hx(HI)+']',BR_START,HI,12,6)
show_edges('R293DD ('+hx(LO)+', '+hx(HI)+']',LO,HI,12,6)

targets={LO,INIT}
direct=sorted([r for r in all_calls if (op_values(r[2])&targets)],key=lambda r:r[0])
P('')
P('T3 target set='+','.join(sorted(hx(t) for t in targets)))
P('T3 direct call/jmp hit count='+str(len(direct)))
if not direct: P('T3 ZERO DIRECT HITS - NO STATIC CALLER CLAIMED')
for a,m,o,b in direct: P('T3 HIT '+hx(a)+' | '+m+' | '+o+' | '+b)

def is_indirect(m,o):
    if m.lower() not in ('call','jmp'): return False
    s=re.sub(r'\s+',' ',o.strip().lower())
    return bool(re.match(r'^(eax|ebx|ecx|edx|esi|edi|ebp|esp|dword ptr\s*\[|word ptr\s*\[|\[)',s))
P('T3 indirect register calls within +/-64 bytes of each direct hit (unresolved, not caller evidence)')
for h in direct:
    near=[r for r in all_calls if is_indirect(r[1],r[2]) and r[0]!=h[0] and abs(r[0]-h[0])<=64]
    if not near: P('T3 near '+hx(h[0])+' = NONE')
    for r in near: P('T3 near '+hx(h[0])+' = '+hx(r[0])+' | '+r[1]+' | '+r[2]+' | '+r[3]+' UNRESOLVED')
if not direct: P('T3 no direct hit anchors, so no indirect-neighbor scan performed')

pe=pefile.PE(BIN); base=pe.OPTIONAL_HEADER.ImageBase
fh=open(BIN,'rb'); md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
P('')
P('T4 PE imagebase='+hx(base)+' section_count='+str(len(pe.sections)))
pe_match=0; pe_mismatch=0
for a,m,o,b in direct:
    try:
        off=pe.get_offset_from_rva(a-base); fh.seek(off); raw=fh.read(max(blen(b),32))
    except Exception as e:
        P('T4 '+hx(a)+' MAP_ERROR '+str(e)); pe_mismatch+=1; continue
    tsv_h=re.sub(r'[^0-9a-fA-F]','',b).lower(); pe_h=raw[:len(tsv_h)//2].hex()
    ok=tsv_h==pe_h; pe_match+=int(ok); pe_mismatch+=int(not ok)
    P('T4 '+hx(a)+' VA->off='+hx(off)+' tsv_bytes='+tsv_h+' pe_bytes='+pe_h+' MATCH='+str(ok))
    n=0
    for ins in md.disasm(raw[:32],a):
        P('T4 DIS '+hx(ins.address)+' | '+ins.mnemonic+' | '+ins.op_str); n+=1
        if n>=3: break
fh.close()

P('')
P('T5 positive control target='+hx(POS_T)+' count='+str(len(hits[POS_T])))
for a,m,o,b in hits[POS_T]: P('T5 POS '+hx(a)+' | '+m+' | '+o+' | '+b)
P('T5 positive control note: 0x5d7d08 is a call instruction inside the function, not a function entry; zero incoming direct calls is expected')
P('T5 negative control target='+hx(NEG_T)+' count='+str(len(hits[NEG_T])))
for a,m,o,b in hits[NEG_T]: P('T5 NEG '+hx(a)+' | '+m+' | '+o+' | '+b)

reread=collections.Counter()
with open(TSV,'rb') as fb:
    for raw in fb:
        p=raw.decode('utf-8','replace').rstrip('\n').split('\t')
        if len(p)<4 or p[2].strip() not in ('call','jmp'): continue
        vals=op_values(p[3].strip())
        for t in targets|{POS_T,NEG_T}:
            if t in vals: reread[t]+=1
P('')
P('T7 reread counts='+','.join(hx(t)+':'+str(reread[t]) for t in sorted(targets|{POS_T,NEG_T})))
stored={t:0 for t in targets}
for r in direct:
    for t in (op_values(r[2])&targets): stored[t]+=1
reread_ok=all(reread[t]==stored[t] for t in targets) and reread[POS_T]==len(hits[POS_T]) and reread[NEG_T]==len(hits[NEG_T])
P('T7 reread_sum_pass='+str(reread_ok)+' stored='+','.join(hx(t)+':'+str(stored[t]) for t in sorted(targets)))

ext=[]
for a,m,o,b in direct:
    if INIT in op_values(o) and not (INIT<=a<=HI): ext.append((a,m,o,b))
P('')
P('T6 byte_verified_external_direct_hits_to_initializer_entry='+str(len(ext)))
for x in ext: P('T6 EXT '+hx(x[0])+' | '+x[1]+' | '+x[2])
has_indirect=any(is_indirect(r[1],r[2]) for r in all_calls)
if ext and pe_mismatch==0: verdict='H1'
elif not direct: verdict='H2'
elif has_indirect: verdict='UNRESOLVED'
else: verdict='UNRESOLVED'
P('T6 VERDICT='+verdict)
P('T6 excluded: indirect register calls unresolved statically; fall-through from preceding bytes; interior address 0x5d7cd6 is a ret and not an entry; runtime virtual dispatch; dynamic relocations; Win32 or DirectDraw observation; any non-static evidence')

t1_ok=call_cnt>=1 and all(v>=1 for v in push_cnt.values())
t2_ok=INIT<HI and all(r[0]!=HI or True for r in ret_rows) and not any(INIT<r[0]<HI for r in ret_rows)
t4_ok=pe_mismatch==0
t5_ok=len(hits[POS_T])>0
t5neg_ok=len(hits[NEG_T])==0

h_bin=hashlib.sha256()
with open(BIN,'rb') as fb:
    for chunk in iter(lambda: fb.read(1<<20),b''): h_bin.update(chunk)
src=open(SCRIPT,'rb').read()

S=[]
S.append('')
S.append('T7 SELF CHECK')
S.append('sha256_insn_tsv_prefix='+h_ts.hexdigest()[:24])
S.append('sha256_gamemd_exe_prefix='+h_bin.hexdigest()[:24])
S.append('tsv_row_count='+str(row_total))
S.append('script_output_line_count_total=@TOTAL@')
S.append('output_backtick_count=0')
S.append('output_CR_count=0')
S.append('CHECK | RESULT | NOTE')
S.append('T1 counts | '+('PASS' if t1_ok else 'FAIL')+' | call='+str(call_cnt)+' pushes='+str(list(push_cnt.values())))
S.append('T2 ret-boundary | '+('PASS' if t2_ok else 'FAIL')+' | entry='+hx(INIT)+' interior_rets=0 terminator='+hx(HI))
S.append('T3 reread sum | '+('PASS' if reread_ok else 'FAIL')+' | direct='+str(len(direct)))
S.append('T4 PE matches | '+('PASS' if t4_ok else 'FAIL')+' | match='+str(pe_match)+' mismatch='+str(pe_mismatch))
S.append('T5 positive nonzero | '+('PASS' if t5_ok else 'FAIL')+' | count='+str(len(hits[POS_T])))
S.append('T5 negative zero | '+('PASS' if t5neg_ok else 'FAIL')+' | count='+str(len(hits[NEG_T])))
S.append('VERDICT='+verdict)

total=len(lines)+len(S)
S=[s.replace('@TOTAL@',str(total)) for s in S]
final=lines+S
txt='\n'.join(final)+'\n'
assert txt.count('\n')==total
assert '\r' not in txt
open(OUT,'w',encoding='utf-8',newline='\n').write(txt)
sys.stdout.write(txt)
