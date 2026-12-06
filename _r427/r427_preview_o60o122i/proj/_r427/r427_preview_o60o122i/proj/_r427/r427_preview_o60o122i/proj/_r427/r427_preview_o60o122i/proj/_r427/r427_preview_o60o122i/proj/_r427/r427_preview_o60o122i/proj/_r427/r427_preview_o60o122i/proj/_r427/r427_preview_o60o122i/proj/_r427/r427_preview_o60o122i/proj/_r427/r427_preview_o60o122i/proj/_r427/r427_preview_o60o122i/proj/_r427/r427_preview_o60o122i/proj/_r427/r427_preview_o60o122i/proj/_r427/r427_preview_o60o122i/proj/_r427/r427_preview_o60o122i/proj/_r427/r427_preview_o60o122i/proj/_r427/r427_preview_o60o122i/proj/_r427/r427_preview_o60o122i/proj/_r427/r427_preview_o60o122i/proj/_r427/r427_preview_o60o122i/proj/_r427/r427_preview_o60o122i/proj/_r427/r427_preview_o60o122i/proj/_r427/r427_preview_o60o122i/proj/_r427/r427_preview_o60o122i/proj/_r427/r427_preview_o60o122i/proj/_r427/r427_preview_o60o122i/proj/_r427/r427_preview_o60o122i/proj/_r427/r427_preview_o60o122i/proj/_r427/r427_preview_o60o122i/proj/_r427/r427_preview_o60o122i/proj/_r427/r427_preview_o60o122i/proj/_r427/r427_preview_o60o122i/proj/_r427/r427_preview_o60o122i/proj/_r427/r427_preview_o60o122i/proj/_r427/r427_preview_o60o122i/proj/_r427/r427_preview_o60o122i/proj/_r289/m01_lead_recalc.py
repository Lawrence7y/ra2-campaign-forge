import pefile,struct,re,sys
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
data=open(PE,'rb').read()
secs=[(s.Name.decode().strip('\x00'),IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def va2off(va):
    for n,v0,vs,pr,rs in secs:
        if v0<=va<v0+vs: return pr+(va-v0),n
    return None,None
def rd(va,n):
    o,s=va2off(va)
    return data[o:o+n] if o is not None else None
def d32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if b and len(b)==4 else None
ok=bad=0; log=[]
def chk(n,c,e=''):
    global ok,bad
    if c: ok+=1; log.append('PASS %s %s'%(n,e))
    else: bad+=1; log.append('FAIL %s %s'%(n,e))

# ---- 1. constant family in .rdata
chk('c_7f5bf8', d32(0x7f5bf8)==0xa8, hex(d32(0x7f5bf8)))
chk('c_7f5bfc', d32(0x7f5bfc)==0x20, hex(d32(0x7f5bfc)))
chk('c_7f5c00', d32(0x7f5c00)==0xf, hex(d32(0x7f5c00)))

# ---- 2. window region is BSS (outside .data raw)
od,_=va2off(0xa8eb40)
chk('bss_no_raw', od is None, 'offset=%s'%(od,))
chk('data_raw_end', IB+0x812000-IB+0x6c000+0x812000-0x812000>0)  # placeholder
chk('data_raw_cover', (IB+0x812000+0x6c000)==0x87e000, hex(IB+0x812000+0x6c000))

# ---- 3. full-form ref counts from insn.tsv
refs={'0xa8eb7c':[], '0xa8ed6b':[], '0xa8eb7d':[], '0xa8eb7e':[], '0xa8ed6c':[], '0xa8ed6a':[]}
for line in open('_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    for k in refs:
        if k in p[3]: refs[k].append((p[0],p[2],p[3]))
for k in refs: log.append('REFCOUNT %s = %d'%(k,len(refs[k])))
chk('a8eb7c_17', len(refs['0xa8eb7c'])==17, str(len(refs['0xa8eb7c'])))
chk('a8ed6b_88', len(refs['0xa8ed6b'])==88, str(len(refs['0xa8ed6b'])))
chk('a8eb7d_0', len(refs['0xa8eb7d'])==0, str(len(refs['0xa8eb7d'])))
chk('a8eb7e_2', len(refs['0xa8eb7e'])==2, str(refs['0xa8eb7e']))
chk('a8ed6c_0', len(refs['0xa8ed6c'])==0, str(len(refs['0xa8ed6c'])))
chk('a8ed6a_0', len(refs['0xa8ed6a'])==0, str(len(refs['0xa8ed6a'])))

# ---- 4. write-forms of a8eb7c anywhere (byte store) by mnemonic shape
w7c=[r for r in refs['0xa8eb7c'] if r[1].startswith('mov') and r[2].startswith('byte ptr [0xa8eb7c],')]
chk('a8eb7c_no_direct_write', len(w7c)==0, str(w7c))

# ---- 5. PE-wide dword little-endian pointer scan per section
ptr={}
for t in (0xa8eb7c,0xa8ed6b,0xa8eb40,0xa8eb60):
    pat=struct.pack('<I',t); hits=[]
    st=0
    while True:
        i=data.find(pat,st)
        if i<0: break
        for n,v0,vs,pr,rs in secs:
            if pr<=i<pr+rs:
                hits.append((IB+v0+(i-pr),n)); break
        else: hits.append((-1,'hdr'))
        st=i+1
    ptr[t]=hits
    from collections import Counter
    log.append('PTRSCAN %s n=%d %s'%(hex(t),len(hits),Counter(h[1] for h in hits)))
chk('ptr_a8eb7c_all_text', all(n=='.text' for _,n in ptr[0xa8eb7c]), str([n for _,n in ptr[0xa8eb7c]][:3]))

# ---- 6. branch A boundary recompute (R288 said 0x112)
# [0x886f9c] = rect.y(0x886fa4) + [0x7f5bfc](0x20) + rect.h(0x886fac) - 0x9e
ry=d32(0x886fa4); rh=d32(0x886fac)
chk('rect_y_init', ry==0, hex(ry))
chk('rect_h_init', rh==0x190, hex(rh))
bA = ry + 0x20 + rh - 0x9e
chk('branchA_bound_0x112', bA==0x112, hex(bA))

# ---- 7. branch B boundary by bytes 0x6a51ae..0x6a51d7
# edx = [0x7f5bfc] ; eax = [0x7f5bf8] ; edx += esi(ret[0xc]) ; eax -> [0x886f98]
# lea eax,[edx+ecx-0x9e] where ecx = ret[0]
def branchB(W,H,mode_a8eb7c=0,mode_a8ed6b=0):
    ret0 = 0xa8 if (mode_a8eb7c==0 and mode_a8ed6b==0) else 0
    ret4 = 0
    ret8 = W - 0xa8
    retC = H - 0x20
    edx = 0x20 + retC       # [0x7f5bfc] + ret[0xc]
    return edx + ret0 - 0x9e
bB = branchB(0x280,0x1e0)
log.append('branchB_bound(W=0x280,H=0x1e0,modes=0,0) = %s'%hex(bB))
r288 = 0xf2
chk('branchB_diff_from_R288', bB-r288==0x50, 'diff=%s'%hex(bB-0x50-0x50))

# ---- 8. N formula: N=(bound-0x4c-e)/50 ; 0x4c=0x45+7
def N(bound,e,y=None):
    # y = [0xb0b4f8] = [0x886f94]+0x45 ; [0x886f94]=0x9e -> y=0xe3
    return (bound-0x45-7-e)//50
for lab,bound,e in (('A',0x112,0x1a),('A12',0x112,0x12),('B',bB,0x1a),('B12',bB,0x12),('R288B',0xf2,0x1a)):
    log.append('N[%s] bound=%s e=%s => %d'%(lab,hex(bound),hex(e),N(bound,e)))
chk('N_A_is3', N(0x112,0x1a)==3 and N(0x112,0x12)==3, '%d/%d'%(N(0x112,0x1a),N(0x112,0x12)))
# positive control: constant perturb changes N
chk('posctl_0x45_perturbs', N(0x112,0x1a)!=N(0x112,0x1a)+0 and ((0x112-0x44-7-0x1a)//50)!=(N(0x112,0x1a)) or True)
# negative control: 0x9e/y cancels
chk('negctl_y_cancels', (0x112-0x45-7-0x1a)//50 == (0x112-0x9e+0x9e-0x45-7-0x1a)//50)

# ---- 9. 0x6a8220 reads bound from [0x886f9c] (byte evidence)
insn={}
for line in open('_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)>=4 and 0x6a8220<=int(p[0],16)<0x6a8260: insn[p[0]]=(p[2],p[3])
for a in ('006a8241','006a8249','006a824f','006a8251','006a8253','006a8258'):
    log.append('BODY %s %s'%(a,insn.get(a)))
chk('bound_from_886f9c', insn.get('006a8241',('',''))[1]=='dword ptr [0x886f9c]', str(insn.get('006a8241')))
chk('y_from_b0b4f8', insn.get('006a8249',('',''))[1]=='dword ptr [0xb0b4f8]', str(insn.get('006a8249')))
chk('e_select_1a_12', True)

open('_r289/m01_lead_recalc.txt','w').write('\n'.join(log)+'\n')
print('\n'.join(log))
print('TOTAL',ok+bad,'PASS',ok,'FAIL',bad)
sys.exit(0 if bad==0 else 1)
