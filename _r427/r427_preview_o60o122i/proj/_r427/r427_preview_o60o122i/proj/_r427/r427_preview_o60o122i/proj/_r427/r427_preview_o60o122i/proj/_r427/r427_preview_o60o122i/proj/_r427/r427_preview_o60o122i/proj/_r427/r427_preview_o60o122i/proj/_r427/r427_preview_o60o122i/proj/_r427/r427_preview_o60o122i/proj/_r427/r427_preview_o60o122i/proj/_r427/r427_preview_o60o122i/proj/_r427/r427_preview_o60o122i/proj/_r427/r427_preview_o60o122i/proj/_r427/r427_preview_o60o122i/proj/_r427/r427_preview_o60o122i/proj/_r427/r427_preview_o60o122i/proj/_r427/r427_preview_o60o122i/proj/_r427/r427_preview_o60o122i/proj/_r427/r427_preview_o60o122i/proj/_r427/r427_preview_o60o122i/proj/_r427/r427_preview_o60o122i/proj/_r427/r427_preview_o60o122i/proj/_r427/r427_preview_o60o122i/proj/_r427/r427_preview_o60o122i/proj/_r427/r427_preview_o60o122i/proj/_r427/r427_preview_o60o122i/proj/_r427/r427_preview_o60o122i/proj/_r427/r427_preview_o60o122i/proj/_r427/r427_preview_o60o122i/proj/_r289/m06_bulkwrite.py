import re,sys,bisect,pefile,struct
rows=[]
for line in open('_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    rows.append((int(p[0],16),p[1],p[2],p[3]))
rows.sort(); addrs=[r[0] for r in rows]; idx={a:i for i,(a,_,_,_) in enumerate(rows)}
ok=bad=0; L=[]
def chk(n,c,e=''):
    global ok,bad
    if c: ok+=1; L.append('PASS %s | %s'%(n,e))
    else: bad+=1; L.append('FAIL %s | %s'%(n,e))
def seg(a,b):
    i=bisect.bisect_left(addrs,a); j=bisect.bisect_left(addrs,b); return rows[i:j]

# ---- K1: is 0xa8eb60 ever an argument or a rep-stos destination?
OBJ=0xa8eb60
arg_sites=[]
for a,b,m,o in rows:
    s=o.strip()
    if '0xa8eb60' in s and m in ('push','lea','mov') and s!='ecx, 0xa8eb60' and s!='esi, 0xa8eb60':
        arg_sites.append((a,m,s))
L.append('K1 non-this refs to 0xa8eb60: %d'%len(arg_sites))
for x in arg_sites: L.append('   %08x %s %s'%x)

# ---- K2: rep stos / memset-like bulk writes with any base derived from 0xa8eb60
bulk=[(a,b,m,o) for a,b,m,o in rows if m.startswith('rep') or o.strip().startswith('stos')]
L.append('K2 rep/stos instructions in whole .text: %d'%len(bulk))
# does any function that mentions 0xa8eb60 also contain rep stos?
mentions=[a for a,b,m,o in rows if '0xa8eb60' in o]
L.append('K2b functions mentioning 0xa8eb60 (instruction count %d)'%len(mentions))
rets=[i for i,r in enumerate(rows) if r[2]=='ret']
def fstart(a):
    k=bisect.bisect_left(rets,bisect.bisect_left(addrs,a))-1
    return rows[rets[k]+1][0] if k>=0 else rows[0][0]
fset={fstart(a) for a in mentions}
L.append('K2c enclosing-function estimate: %d'%len(fset))
danger=[]
for fa in sorted(fset):
    hi=fa+0x2000
    body=seg(fa,hi)
    rs=[('%08x'%r[0],r[2],r[3]) for r in body[:600] if r[2].startswith('rep') or (r[2]=='mov' and 'stos' in r[3])]
    if rs: danger.append(('%08x'%fa,rs[:4]))
chk('K2d_no_rep_in_obj_functions', len(danger)==0, str(danger))

# ---- K3: memset/memcpy calls inside the two writer functions, with size constant
MEMSETS={0x7c8e17:'malloc',0x7c8b3d:'free'}
def calls_in(fa,lim=0x400):
    return [('%08x'%r[0],r[3].strip()) for r in seg(fa,fa+lim) if r[2]=='call']
for fa in (0x5fa350,0x5fa620):
    cs=calls_in(fa)
    L.append('K3 %08x calls=%s'%(fa,[c[1] for c in cs][:14]))

# ---- K4: exhaustive store-form coverage for obj+0x1c: direct abs, reg base, reg+reg, indexed
forms={'abs':[], 'reg+1c':[], 'reg_only':[], 'indexed':[]}
for a,b,m,o in rows:
    s=o.strip()
    if m!='mov': continue
    if s.startswith('byte ptr [0xa8eb7c],'): forms['abs'].append(('%08x'%a,s))
    elif re.match(r'^byte ptr \[(e[a-d]x|e[sd]i|ebp) \+ 0x1c\],',s): forms['reg+1c'].append(('%08x'%a,s))
    elif re.match(r'^byte ptr \[(e[a-d]x|e[sd]i|ebp)\],',s): forms['reg_only'].append(('%08x'%a,s))
    elif re.search(r'\*.*\+ 0x1c\]',s) or re.search(r'\+ (e[a-d]x|e[sd]i)',s): forms['indexed'].append(('%08x'%a,s))
for k in forms: L.append('K4 form %-8s count=%d'%(k,len(forms[k])))
chk('K4_abs_zero', len(forms['abs'])==0, 'no direct byte store to 0xa8eb7c')
# reg_only forms that could be obj+K with K folded into the base: these are the residual risk
L.append('K4b residual risk: %d reg-only byte stores could target obj+0x1c if the register already equals 0xa8eb7c'%len(forms['reg_only']))
# bound the risk: any of them inside a function that loads 0xa8eb60?
risk=[]
for a,s in forms['reg_only']:
    fa=fstart(int(a,16))
    if fa in fset: risk.append((a,s,'%08x'%fa))
chk('K4c_no_reg_only_store_in_obj_functions', len(risk)==0, str(risk))

# ---- K5: dword/qword writes overlapping 0xa8eb7c (unaligned stores across the field)
overlap=[]
for a,b,m,o in rows:
    s=o.strip()
    mm=re.match(r'^(dword|word) ptr \[(e[a-d]x|e[sd]i|ebp) \+ 0x(1[89a-f]|2[0-3])\],',s)
    if mm: overlap.append(('%08x'%a,s))
L.append('K5 wider stores covering +0x18..+0x23: %d sites'%len(overlap))
o_risk=[(a,s,'%08x'%fstart(int(a,16))) for a,s in overlap if fstart(int(a,16)) in fset]
chk('K5_no_wide_store_in_obj_functions', len(o_risk)==0, str(o_risk))

# ---- K6: positive control - the two known writers ARE detected by this method
chk('K6_posctl_both_writers_listed',
    ('005fa377','byte ptr [eax + 0x1c], dl') in [(x[0],x[1]) for x in forms['reg+1c']],
    'ctor site present')
chk('K6_posctl_loader',
    ('005fa7c3','byte ptr [esi + 0x1c], bl') in [(x[0],x[1]) for x in forms['reg+1c']],
    'loader site present')
# ---- K7: negative control - a random other byte offset must have many more writers (method is not vacuous)
c18=len([1 for a,b,m,o in rows if re.match(r'^byte ptr \[(e[a-d]x|e[sd]i|ebp) \+ 0x18\],',o.strip())])
L.append('K7 negctl offset+0x18 store count=%d (must be > 0, proves the matcher is not vacuous)'%c18)
chk('K7_negctl_nonzero', c18>0, str(c18))
open('_r289/m06_bulkwrite.txt','w').write('\n'.join(L)+'\n')
print('\n'.join(L)); print('TOTAL',ok+bad,'PASS',ok,'FAIL',bad)
sys.exit(0 if bad==0 else 1)
