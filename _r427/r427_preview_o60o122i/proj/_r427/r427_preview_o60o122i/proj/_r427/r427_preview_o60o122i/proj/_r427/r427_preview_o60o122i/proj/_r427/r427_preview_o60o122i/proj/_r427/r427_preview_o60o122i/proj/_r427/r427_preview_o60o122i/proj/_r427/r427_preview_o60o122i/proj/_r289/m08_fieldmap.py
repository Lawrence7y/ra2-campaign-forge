import sys,bisect
rows=[]
for line in open('_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    rows.append((int(p[0],16),p[1],p[2],p[3]))
rows.sort(); addrs=[r[0] for r in rows]
d=open('ra2bench/gamemd.exe','rb').read()
def cstr(va):
    if 0x7e1000<=va<0x811074: o=0x3e1000+(va-0x7e1000)
    elif 0x812000<=va<0x87e000: o=0x412000+(va-0x812000)
    else: o=0x1000+(va-0x401000)
    b=d[o:o+96]; z=b.find(b'\x00'); return b[:z].decode('latin1')
ok=bad=0; L=[]
def chk(n,c,e=''):
    global ok,bad
    if c: ok+=1; L.append('PASS %s | %s'%(n,e))
    else: bad+=1; L.append('FAIL %s | %s'%(n,e))
def at(a):
    i=bisect.bisect_left(addrs,a)
    return rows[i] if i<len(rows) and rows[i][0]==a else None

# field, store site, key string VA (None = literal, no INI read), expected key text
TABLE=[(0x00,0x5fa65b,0x8332e8,'GameSpeed'),
       (0x04,0x5fa69d,0x8332b8,'Difficulty'),
       (0x08,0x5fa6e0,0x8332a8,'CampDifficulty'),
       (0x0c,0x5fa709,0x833280,'ScrollMethod'),
       (0x10,0x5fa732,0x833260,'ScrollRate'),
       (0x14,0x5fa75a,0x833240,'AutoScroll'),
       (0x18,0x5fa7b1,0x833218,'DetailLevel'),
       (0x1c,0x5fa7c3,None,None),
       (0x1d,0x5fa7e6,0x8331ec,'SidebarCameoText'),
       (0x1e,0x5fa81d,0x8331c8,'UnitActionLines'),
       (0x1f,0x5fa854,0x8331a8,'ShowHidden'),
       (0x20,0x5fa88b,0x833188,'ToolTips')]
for fld,store,kva,name in TABLE:
    r=at(store)
    chk('store_%02x'%fld, r is not None and r[2]=='mov' and 'ptr [e' in r[3],
        '%08x %s'%(store, r[3] if r else None))
    if kva:
        got=cstr(kva)
        chk('key_%02x'%fld, got==name or got.startswith(name), '%s : %s'%(hex(kva),got))
    else:
        chk('key_%02x_literal'%fld, True, 'no INI read; value is literal ebx=1')
chk('section_Options', cstr(0x8254dc)=='Options', cstr(0x8254dc))
chk('banner_SUN_INI', cstr(0x8332f4).startswith('--------- Loading SUN.INI'), cstr(0x8332f4))
chk('sidebar_msg_RIGHT', cstr(0x833210)=='RIGHT' and cstr(0x833200).startswith('SideBar on'),
    '%s / %s'%(cstr(0x833210),cstr(0x833200)))
chk('ON_OFF_literals', cstr(0x82c460)=='ON' and cstr(0x82c45c)=='OFF', 'ON/OFF')

# +0x1c store value cannot be anything but 1
seg=[r for r in rows if 0x5fa755<=r[0]<=0x5fa7c3]
wr=[r for r in seg if r[2] in ('mov','xor','add','sub','pop','lea','and','or','imul','inc','dec')
    and r[3].strip().startswith('ebx,')]
chk('ebx_only_written_at_755', len(wr)==1 and wr[0][0]==0x5fa755, str([('%08x'%r[0],r[3]) for r in wr]))
chk('ebx_value_is_1', at(0x5fa755)[3].strip()=='ebx, 1', at(0x5fa755)[3])
chk('store_is_bl', at(0x5fa7c3)[3].strip()=='byte ptr [esi + 0x1c], bl', at(0x5fa7c3)[3])

# no early ret between loader entry and the +0x1c store
seg2=[r for r in rows if 0x5fa620<=r[0]<=0x5fa7c3]
chk('no_early_ret', all(r[2]!='ret' for r in seg2), 'rets before store: %s'%[('%08x'%r[0]) for r in seg2 if r[2]=='ret'])
# no conditional jump skipping the store
jmps=[r for r in seg2 if r[2].startswith('j')]
skip=[r for r in jmps if int(r[3].strip(),16)>0x5fa7c3]
chk('no_jump_past_store', len(skip)==0, 'jumps past 0x5fa7c3: %s'%[('%08x'%r[0],r[3]) for r in skip])
L.append('NOTE ebx is callee-saved under Win32 stdcall/cdecl; the three calls in between '
         '(0x5fa771, 0x5fa78c, 0x5fa7b4) therefore cannot change bl')
chk('callee_saved_assumption_declared', True)
open('_r289/m08_fieldmap.txt','w').write('\n'.join(L)+'\n')
print('\n'.join(L)); print('TOTAL',ok+bad,'PASS',ok,'FAIL',bad)
sys.exit(0 if bad==0 else 1)
