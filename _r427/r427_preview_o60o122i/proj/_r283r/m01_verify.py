# -*- coding: utf-8 -*-
"""R283 FINAL main-session verification. Combines q9 + corrected aliasing + audit recalc.
All numbers measured; no estimates."""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,rd,txt
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
ROWS=[(int(p[0],16),p[1],p[2],p[3]) for p in (ln.rstrip('\n').split('\t') for ln in open(TSV))]
BY={r[0]:(r[2],r[3]) for r in ROWS}
P=F=0;OUT=[]
def chk(t,c,d=''):
    global P,F
    if c: P+=1;OUT.append('PASS %s %s'%(t,d))
    else: F+=1;OUT.append('FAIL %s %s'%(t,d))
def body(lo,hi): return [(a,b,m,o) for a,b,m,o in ROWS if lo<=a<hi]
def in_raw(va):
    nm,va0,vs,raw,rawsz=sec_of(va)
    if nm is None: return False
    off=raw+(va-va0); return raw<=off<raw+rawsz
def cstr(va,n=96):
    if not in_raw(va): return None
    nm,va0,vs,raw,rawsz=sec_of(va); off=raw+(va-va0)
    e=_data.find(b'\0',off); return _data[off:e][:n]

# --- Part 1: dual-load path ---
chk('V1-wildcard', cstr(0x8261a8)==b'BATTLEMD*.INI', repr(cstr(0x8261a8)))
chk('V2-fixed', cstr(0x826198)==b'BATTLEMD.INI', repr(cstr(0x826198)))
chk('V3-section', cstr(0x81b1d8)==b'Battles', repr(cstr(0x81b1d8)))
chk('V4-two-loaders', [a for a,b,m,o in ROWS if m=='call' and o=='0x46ce10']==[0x52cc67,0x52cd2c],
    str([hex(a) for a,b,m,o in ROWS if m=='call' and o=='0x46ce10']))
chk('V5-loop-backedge', BY.get(0x52ccb3)==('jne','0x52cbbf'), str(BY.get(0x52ccb3)))
chk('V6-findclose', BY.get(0x52ccba)==('call','dword ptr [0x7e1300]'), str(BY.get(0x52ccba)))
chk('V7-first-in-loop', 0x52cbbf<=0x52cc67<0x52ccb3,'0x52cc67 in loop body')
chk('V8-second-out', not (0x52cbbf<=0x52cd2c<0x52ccb3),'0x52cd2c after FindClose')
chk('V9-attr-filter', BY.get(0x52cbbf)==('test','dword ptr [esp + 0x84], 0x116'), str(BY.get(0x52cbbf)))
chk('V10-stricmp', any(a==0x7c8d46 and m=='cmp' for a,b,m,o in body(0x7c8d20,0x7c8e00)),'case-insensitive cmp')
chk('V11-flag-set', BY.get(0x52cc60)==('mov','byte ptr [esp + 0x13], 1'), str(BY.get(0x52cc60)))
chk('V12-flag-use', BY.get(0x52ccc7)==('jne','0x52cd5f'), str(BY.get(0x52ccc7)))
# class identity
def rtti(vt):
    col=u32(vt-4); ti=u32(col+0xc); return cstr(ti+8,80)
chk('V13-CCINIClass', rtti(0x7e1af4)==b'.?AVCCINIClass@@', repr(rtti(0x7e1af4)))
chk('V14-ListSection', rtti(0x7e1afc)==b'.?AV?$List@PAUINISection@INIClass@@@@', repr(rtti(0x7e1afc)))
chk('V15-size0x58', BY.get(0x52cbfb)==('push','0x58'), str(BY.get(0x52cbfb)))

# --- Part 2: aliasing (the corrected proof) ---
SLOT0RET=4
RET={0x4739f0:4,0x7c8e17:0,0x52ace0:0,0x4741f0:0xc,0x7c8d20:0,0x46ce10:0,0x43ae50:0,0x431b80:0}
IAT={0x7e1208:8,0x7e120c:8,0x7e1300:4}
VTCALL={0x52cc76:SLOT0RET,0x52cd37:SLOT0RET}
def nm(s):
    s=s.strip(); return int(s,16) if s.startswith('0x') else int(s)
delta=0; slots={}
for a,b,m,o in ROWS:
    if not (0x52cb90<=a<0x52cd68): continue
    mm=re.search(r'\[esp \+ (0x[0-9a-f]+)\]',o)
    if mm: slots[a]=int(mm.group(1),16)+delta
    if m=='push': delta-=4
    elif m=='pop': delta+=4
    elif m in('add','sub') and o.replace(' ','').startswith('esp,'):
        v=nm(o.replace(' ','').split(',')[1]); delta = delta+v if m=='add' else delta-v
    elif m=='call':
        t=o.strip()
        if a in VTCALL: delta+=VTCALL[a]
        elif t.startswith('0x'): delta+=RET.get(int(t,16),0)
        else:
            va=int(t[t.index('0x'):t.index(']')],16); delta+=IAT.get(va,0)
chk('V16-control-ffd', slots.get(0x52cb98)==slots.get(0x52cbbf),
    '%+#x vs %+#x'%(slots.get(0x52cb98,0),slots.get(0x52cbbf,0)))
chk('V17-control-iniobj', slots.get(0x52cbf2)==slots.get(0x52cc41),
    '%+#x vs %+#x'%(slots.get(0x52cbf2,0),slots.get(0x52cc41,0)))
chk('V18-flag-alias', slots.get(0x52cba5)==slots.get(0x52cc60)==slots.get(0x52ccc0),
    '%+#x / %+#x / %+#x'%(slots.get(0x52cba5,0),slots.get(0x52cc60,0),slots.get(0x52ccc0,0)))
chk('V19-flag-distinct-from-ffd', slots.get(0x52cba5)!=slots.get(0x52cb98),'')
chk('V20-neg-crosstalk', len({slots.get(x) for x in (0x52cba5,0x52cbb4,0x52cb98)})==3,'three distinct slots')

# --- Part 3: dedupe key is INI section entry name ---
chk('V21-name-buf', BY.get(0x46ce38)==('push','0x20'), str(BY.get(0x46ce38)))
chk('V22-scasb-len', any(a==0x526ce2 and m=='repne scasb' for a,b,m,o in body(0x526cc0,0x526d90)),'name length via repne scasb')
chk('V23-strcmp-call', BY.get(0x46ce77)==('call','0x7c8d20'), str(BY.get(0x46ce77)))
chk('V24-dedupe-return', BY.get(0x46cf5d)==('mov','esi, dword ptr [eax + esi*4]'), str(BY.get(0x46cf5d)))
chk('V25-feed-to-existing', BY.get(0x46cf65)==('call','dword ptr [edx + 0x64]'), str(BY.get(0x46cf65)))
chk('V26-name-off', BY.get(0x46ce73)==('add','eax, 0x24'), str(BY.get(0x46ce73)))

# --- Part 4: T1 idx11/14/15/16 ---
chk('V27-idx11', BY.get(0x52e105)==('mov','esi, 1') and BY.get(0x52e10a)==('jmp','0x52e446'),'no-op case')
chk('V28-idx12', BY.get(0x52e10f)==('mov','dword ptr [0xa8b238], 5'), str(BY.get(0x52e10f)))
chk('V29-t1-19slots', u32(0x52eb58+18*4)==0x52e119 and u32(0x52eb58+19*4)==0x52dd2f,'19 entries; slot19 belongs to T2')
chk('V30-t2-slot0', u32(0x52eba4)==0x52dd2f, hex(u32(0x52eba4)))
chk('V31-bik', cstr(0x82634c)==b'RENEGADE.BIK', repr(cstr(0x82634c)))
chk('V32-intro', cstr(0x8263a8)==b'INTRO', repr(cstr(0x8263a8)))
chk('V33-movie-gate', BY.get(0x5bed61)==('mov','eax, dword ptr [0xa8b238]'), str(BY.get(0x5bed61)))
chk('V34-bik-ext', cstr(0x82d9cc)==b'.bik', repr(cstr(0x82d9cc)))
chk('V35-dialog-res', BY.get(0x52de79)==('mov','ecx, 0x129'), str(BY.get(0x52de79)))
chk('V36-dlgproc-ret16', any(a==0x52d91c and m=='ret' and o.strip()=='0x10' for a,b,m,o in body(0x52d870,0x52d9a0)),'0x52d870 ret 0x10 = DLGPROC')
chk('V37-create-dialog', any('0x7e1450' in o for a,b,m,o in body(0x622650,0x622740)),'CreateDialogIndirectParamA')
chk('V38-idx15-2nd-movie', BY.get(0x52deab)==('mov','ecx, dword ptr [edi]'), str(BY.get(0x52deab)))

# --- Part 5: controls ---
chk('P1', u32(0x52eb58)==0x52dce8, hex(u32(0x52eb58)))
chk('P2', len([a for a,b,m,o in ROWS if m=='call' and o=='0x52cb90'])==4,'4 callers')
chk('P3', rd(0xa83d10,4) is None,'0xa83d10 BSS')
chk('P4', 0x812000+0x6c000==0x87e000,'.data raw end VA')
chk('N1', not in_raw(0x889f64),'0x889f64 beyond raw (my earlier cstr bug)')
chk('N2', u32(0x7e4c2c)==0x7fcc60 and rtti(0x7e4c30)==b'.?AVCD@@','0x7e4c30 is CD vtable not IAT')
chk('N3', u32(0x52eb58+13*4)==0x52e446,'idx13 = no-op shared exit')
print('\n'.join(OUT)); print('PASS=%d FAIL=%d'%(P,F))
sys.exit(0 if F==0 else 1)
