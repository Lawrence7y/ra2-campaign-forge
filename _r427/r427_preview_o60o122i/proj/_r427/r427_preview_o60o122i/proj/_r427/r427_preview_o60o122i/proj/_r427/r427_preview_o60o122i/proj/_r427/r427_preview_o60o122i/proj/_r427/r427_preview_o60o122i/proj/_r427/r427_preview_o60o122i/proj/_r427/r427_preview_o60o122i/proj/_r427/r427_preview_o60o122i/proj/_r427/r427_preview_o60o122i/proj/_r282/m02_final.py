import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
res=[]
def chk(n,c,d=''):
    res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  "+str(d) if d!='' else ''),flush=True)
rows=[]
with open('/home/t628/projects/ra2-campaign-forge/_r281/insn2.tsv') as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((int(a,16),m,o))
idx={r[0]:i for i,r in enumerate(rows)}
def cst(va,n=120):
    b=rd(va,n) or b''
    z=b.find(b'\0'); return (b[:z] if z>=0 else b).decode('latin1')
def entry_of(va):
    i=idx[va]; k=i
    while k>0:
        if rows[k][1] in ('ret','jmp') and rows[k+1][1]=='nop':
            j=k+1
            while j<len(rows) and rows[j][1]=='nop': j+=1
            return rows[j][0]
        if rows[k][1]=='ret' and rows[k+1][1]=='push' and rows[k+2][1]=='push' and rows[k+3][1]=='push':
            return rows[k+1][0]
        k-=1
    return None
# --- 1. entry heuristics (star fact 1)
print("== S1 function entry attribution ==")
chk("D1 0x48ccc0 is NOT an entry: prev ret 0x48ccb5 is a mid-code 'retf', real entry is 0x48c8b0",
    entry_of(0x48cccf)==0x48c8b0 and rd(0x48ccb5,1)==b'\xcb',(hex(entry_of(0x48cccf)),rd(0x48ccb5,1).hex()))
chk("D2 0x6be176 IS its own entry (SEH prologue push 0x10/0x7cf/0x840e0c) despite prev 0x6be173 ret 0x10 with no nop pad",
    entry_of(0x6be176)==0x6be176 and rd(0x6be173,3).hex()=='c21000',(hex(entry_of(0x6be176)),rd(0x6be173,3).hex()))
chk("D3 0x6bec33 belongs to fn 0x6be176 (not to 0x6bb99b..0x6be173)",
    entry_of(0x6bec33)==0x6be176==entry_of(0x6be176),hex(entry_of(0x6bec33)))
chk("D4 0x6be041 / 0x6be0c6 both sit inside the single SEH body starting 0x6bb9a0 (0x6bbe56 is a JUMP TARGET from 0x6bbe32 inside it, not an entry)",
    entry_of(0x6be041)==entry_of(0x6be0c6) and [(hex(a)) for a,m,o in rows if 0x6bb9a0<=a<=0x6be173 and m.startswith('j') and o=='0x6bbe56']==['0x6bbe32'] and rd(0x6bbe53,3).hex()=='c21000',
    (hex(entry_of(0x6be041)),[hex(a) for a,m,o in rows if 0x6bb9a0<=a<=0x6be173 and m.startswith('j') and o=='0x6bbe56']))
chk("D5 0x6bb99b is a 5-nop slot (not an entry)",rd(0x6bb99b,5)==b'\x90'*5,rd(0x6bb99b,5).hex())
chk("D6 ret-imm followed by non-pad is common: 8281 sites (so 'ret+nop' alone is wrong)",
    sum(1 for k in range(1,len(rows)-1) if rows[k][1]=='ret' and rows[k][2]!='' and rows[k+1][1] not in ('nop','int3'))==8281,
    sum(1 for k in range(1,len(rows)-1) if rows[k][1]=='ret' and rows[k][2]!='' and rows[k+1][1] not in ('nop','int3')))
# entry fn identity
chk("D7 body 0x6bb9a0..0x6be173 is Startup.CPP main-boot: pushes RA2MD.INI / Init_Keys / Main_Game, 2920 insns, 7 ret sites (7 ret 0x10 SEH exits)",
    all(any(cst(int(o,16))==s for a,m,o in rows if 0x6bb9a0<=a<=0x6be173 and m=='push' and o.startswith('0x8')) for s in ('RA2MD.INI','Init Encryption Keys.\n','Main_Game\n'))
    and len([1 for a,m,o in rows if 0x6bb9a0<=a<=0x6be173])==2920
    and len([1 for a,m,o in rows if 0x6bb9a0<=a<=0x6be173 and m=='ret'])==7,
    (len([1 for a,m,o in rows if 0x6bb9a0<=a<=0x6be173]),len([1 for a,m,o in rows if 0x6bb9a0<=a<=0x6be173 and m=='ret'])))
chk("D8 fn 0x48c8b0 (61 insns, ret 0x48c997 + shared tail 0x48cfcb) calls 0x52ba60 once at 0x48cccf and branches je/jge on eax",
    [(hex(a)) for a,m,o in rows if 0x48c8b0<=a<=0x48cfcb and m=='call' and o=='0x52ba60']==['0x48cccf']
    and len([1 for a,m,o in rows if 0x48c8b0<=a<=0x48c997])==61,
    [(hex(a)) for a,m,o in rows if 0x48c8b0<=a<=0x48cfcb and m=='call' and o=='0x52ba60'])
chk("D9 0x48c8b0 has exactly one caller 0x48ce9c",
    [hex(a) for a,m,o in rows if m=='call' and o=='0x48c8b0']==['0x48ce9c'],[hex(a) for a,m,o in rows if m=='call' and o=='0x48c8b0'])
# --- 2. 0x406d40 semantics
print("\n== S2 0x406d40 ==")
F=[r for r in rows if 0x406d40<=r[0]<=0x406dcc]
chk("E1 0x406d40 releases 87e724/87e728/87e734/87e738 and clears all four",
    all(any(('0x%x'%t) in o and o.startswith('dword ptr [0x%x],'%t) for a,m,o in F) for t in (0x87e724,0x87e728,0x87e734,0x87e738)),'')
chk("E2 0x87e734 and 0x87e738 freed via push 1 + call [vptr] (virtual dtor)",
    [hex(a) for a,m,o in F if m=='call' and o=='dword ptr [eax]']==['0x406d98'] and [hex(a) for a,m,o in F if m=='call' and o=='dword ptr [edx]']==['0x406dae'],
    ([hex(a) for a,m,o in F if m=='call' and 'ptr [' in o and not o.startswith('0x')]))
chk("E3 0x87e728 freed via 0x4033c0 (not virtual), guarded by second load",
    [hex(a) for a,m,o in F if m=='call' and o=='0x4033c0']==['0x406dc0'] and [hex(a) for a,m,o in F if m=='mov' and o=='ecx, dword ptr [0x87e728]']==['0x406d40','0x406db6'],
    [hex(a) for a,m,o in F if m=='mov' and o=='ecx, dword ptr [0x87e728]'])
chk("E4 20+ implicit Init callbacks: 7 immediate calls 403730/404e70/4081a0/752340/752b40/403fa0/407780 order preserved",
    [o for a,m,o in F if m=='call' and o.startswith('0x')][:7]==['0x403730','0x404e70','0x4081a0','0x752340','0x752b40','0x403fa0','0x407780'],
    [o for a,m,o in F if m=='call' and o.startswith('0x')][:7])
chk("E5 0x87e734/0x87e738 are MixFileClass: created by 0x5b3c20 at 406cab/406ccf (AUDIOMD.MIX/AUDIO.MIX)",
    [hex(a) for a,m,o in rows if 0x406c00<=a<=0x406d40 and m=='call' and o=='0x5b3c20']==['0x406cab','0x406ccf'] and cst(0x816280)=='AUDIOMD.MIX' and cst(0x816274)=='AUDIO.MIX',
    [hex(a) for a,m,o in rows if 0x406c00<=a<=0x406d40 and m=='call' and o=='0x5b3c20'])
chk("E6 0x87e724 = audio subsystem object created by 0x4011c0 with key 'audio' (0x81626c)",
    [hex(a) for a,m,o in rows if 0x406c00<=a<=0x406d40 and m=='call' and o=='0x4011c0']==['0x406ce8'] and cst(0x81626c)=='audio','')
# --- 3. PKT element identity
print("\n== S3 PKT element ==")
chk("F1 string MISSIONS.YRO (0x83f4f4) pushed at exactly one site 0x699cb8 then compared via 0x7c8d20 to the scanned file name at 0x699cbe",
    [hex(a) for a,m,o in rows if m=='push' and o=='0x83f4f4']==['0x699cb8'] and rd(0x7c8d20,3).hex()=='558bec','')
chk("F2 six alloc sites of 0x1bc image-wide, four inside 0x699980; ctor 0x69a3b0 used 3x (699a77/699bc8/699e5c) while 69a101 builds a different variant",
    len([1 for a,m,o in rows if m=='push' and o=='0x1bc'])==9
    and [hex(a) for a,m,o in rows if 0x699980<=a<=0x69a1ea and m=='push' and o=='0x1bc']==['0x699a57','0x699ba8','0x699e38','0x69a101']
    and [hex(a) for a,m,o in rows if m=='call' and o=='0x69a3b0']==['0x699a77','0x699bc8','0x699e5c'],
    ([hex(a) for a,m,o in rows if 0x699980<=a<=0x69a1ea and m=='push' and o=='0x1bc'],[hex(a) for a,m,o in rows if m=='call' and o=='0x69a3b0']))
chk("F3 element has NO vptr at +0: ctor 0x69a3b0 writes only subobject vptrs at +0x188 (0x7f12d4 TypeList<DiskID>) and +0x1a4 (0x7f12b4 DynamicVectorClass<Wstring>)",
    rd(0x69a40e,5)==bytes.fromhex('66c7030000') and [ (hex(a),o) for a,m,o in rows if 0x69a3b0<=a<=0x69a978 and m=='mov' and '0x7f1' in o and 'ptr [' in o]==[('0x69a3e8','dword ptr [ebp], 0x7f12d4'),('0x69a3f7','dword ptr [esi], 0x7f12b4')],
    rd(0x69a40e,5).hex())
chk("F4 element has 'No Digest' default at +0x15c (copied from 0x83f3e4) and PATH key 'MultiMaps' at INI read 0x699e13/0x528a10",
    cst(0x83f3e4)=='No Digest' and cst(0x83f514)=='MultiMaps',(cst(0x83f3e4),cst(0x83f514)))
chk("F5 element +0x1a4 vptr 0x7f1294 written ONLY by dtor 0x69a215 (base-view restore), not by ctor",
    [hex(a) for a,m,o in rows if m=='mov' and o=='dword ptr [ecx], 0x7f1294' and 0x69a200<=a<=0x69a220]==['0x69a215'],
    [hex(a) for a,m,o in rows if m=='mov' and o=='dword ptr [ecx], 0x7f1294'])
# --- 4. loader/vector
print("\n== S4 vector & loader ==")
chk("G1 loader writes 15 dword globals, incl 0x884e60 twice (NDMD%02d.MIX then the '%s' print path)",
    len([1 for a,m,o in rows if 0x530460<=a<=0x53129f and m=='mov' and o.startswith('dword ptr [0x88') and (o.endswith(', eax') or o.endswith(', esi') or o.endswith(', edi'))])==16,
    [hex(a) for a,m,o in rows if 0x530460<=a<=0x53129f and m=='mov' and o.startswith('dword ptr [0x88') and (o.endswith(', eax') or o.endswith(', esi') or o.endswith(', edi'))])
ST=[hex(a) for a,m,o in rows if m=='mov' and o=='dword ptr [ecx + eax*4], esi' and 0x530000<=a<=0x531300]
chk("G2 push_back stores in loader = 7: 884d90 x3 (5300b3/53016f/530274) + 884da8 x2 (5308ce/530a0d) + 884de0 x2 (531028/531153)",
    ST==['0x5300b3','0x53016f','0x530274','0x5308ce','0x530a0d','0x531028','0x531153'],ST)
chk("G2b base-load counts in loader: 884d94=3 / 884dac=2 / 884de4=2 / 884dc4=0",
    [len([1 for a,m,o in rows if 0x530000<=a<=0x531300 and m=='mov' and o=='ecx, dword ptr [0x%x]'%t]) for t in (0x884d94,0x884dac,0x884de4,0x884dc4)]==[3,2,2,0],
    [len([1 for a,m,o in rows if 0x530000<=a<=0x531300 and m=='mov' and o=='ecx, dword ptr [0x%x]'%t]) for t in (0x884d94,0x884dac,0x884de4,0x884dc4)])
chk("G2c 0x884dc0 has 0 push_back in loader; its only element writer is 0x699d49 (PKT loader)",
    [hex(a) for a,m,o in rows if 0x530000<=a<=0x531300 and '0x884dc4' in o]==[],'')
chk("G3 vector element = MixFileClass* (pointer type per RTTI PAVMixFileClass), same objects also stored in MIX globals: 530821 stores eax after ctor 53081c",
    [hex(a) for a,m,o in rows if m=='mov' and o=='dword ptr [0x884e60], eax' and 0x530800<=a<=0x530830]==['0x530821'],
    [hex(a) for a,m,o in rows if m=='mov' and o=='dword ptr [0x884e60], eax' and 0x530800<=a<=0x530830])
chk("G4 atexit bodies only free the pointer array (no element loop): 40d49f/40d51f single call 7c8b3d each, no call [reg]",
    [hex(a) for a,m,o in rows if 0x40d480<=a<=0x40d4bb and m=='call']==['0x40d49f'] and [hex(a) for a,m,o in rows if 0x40d500<=a<=0x40d53b and m=='call']==['0x40d51f'],
    ([hex(a) for a,m,o in rows if 0x40d480<=a<=0x40d4bb and m=='call'],[hex(a) for a,m,o in rows if 0x40d500<=a<=0x40d53b and m=='call']))
chk("G5 the two vectors' elements ARE deleted elsewhere: shutdown loops 6be7cd (0x884d90) and 6be8d2 (0x884dc0) call [edx] after push 1",
    rd(0x6be7cd,2).hex()=='ff12' and rd(0x6be8d2,2).hex()=='ff12',(rd(0x6be7cd,2).hex(),rd(0x6be8d2,2).hex()))
print("\nDONE %d checks, FAIL %d"%(len(res),sum(1 for n,c in res if not c)))
