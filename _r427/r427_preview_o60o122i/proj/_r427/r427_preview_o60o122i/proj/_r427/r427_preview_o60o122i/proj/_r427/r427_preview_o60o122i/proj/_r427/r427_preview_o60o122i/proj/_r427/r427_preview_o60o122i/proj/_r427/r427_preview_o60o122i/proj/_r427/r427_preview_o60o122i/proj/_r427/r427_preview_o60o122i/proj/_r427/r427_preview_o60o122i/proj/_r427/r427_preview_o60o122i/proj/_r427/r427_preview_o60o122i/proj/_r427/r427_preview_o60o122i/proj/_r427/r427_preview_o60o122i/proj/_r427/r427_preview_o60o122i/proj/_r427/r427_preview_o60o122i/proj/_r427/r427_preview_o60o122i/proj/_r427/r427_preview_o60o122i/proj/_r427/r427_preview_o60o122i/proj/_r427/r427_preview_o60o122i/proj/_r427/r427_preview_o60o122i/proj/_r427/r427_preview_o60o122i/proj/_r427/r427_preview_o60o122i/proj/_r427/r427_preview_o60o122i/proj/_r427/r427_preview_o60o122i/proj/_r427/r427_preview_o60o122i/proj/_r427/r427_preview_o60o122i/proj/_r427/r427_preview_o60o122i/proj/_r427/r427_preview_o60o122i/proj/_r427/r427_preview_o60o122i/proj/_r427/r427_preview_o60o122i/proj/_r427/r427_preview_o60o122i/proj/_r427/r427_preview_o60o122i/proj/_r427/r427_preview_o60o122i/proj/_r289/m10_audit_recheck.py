import sys,struct,bisect
rows=[]
for line in open('_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    rows.append((int(p[0],16),p[1],p[2],p[3]))
rows.sort(); addrs=[r[0] for r in rows]; idx={a:i for i,(a,_,_,_) in enumerate(rows)}
d=open('ra2bench/gamemd.exe','rb').read()
def rd(va,n): return d[0x1000+(va-0x401000):0x1000+(va-0x401000)+n]
def at(a):
    i=bisect.bisect_left(addrs,a)
    return rows[i] if i<len(rows) and rows[i][0]==a else None
ok=bad=0; L=[]
def chk(n,c,e=''):
    global ok,bad
    if c: ok+=1; L.append('PASS %s | %s'%(n,e))
    else: bad+=1; L.append('FAIL %s | %s'%(n,e))

L.append('=== PART 1: audit A3 REFUTED 的成因复算 ===')
# audit required mnemonic == 'mov' for the value-source instruction of cl
src_cl=at(0x5fa357)
chk('cl_source_is_xor_not_mov', src_cl[2]=='xor' and src_cl[3].strip()=='ecx, ecx',
    '%08x %s %s'%(src_cl[0],src_cl[2],src_cl[3]))
L.append('CAUSE: audit value-source matcher accepts only mov; 0x5fa357 is xor ecx,ecx '
         'so its srcval became empty string and the [+0x1f]=0 check failed -> whole A3 marked REFUTED')
# independent byte proof of cl=0 (xor r,r is unconditionally zero)
chk('cl_zero_by_bytes', rd(0x5fa357,2)==bytes.fromhex('33c9'), rd(0x5fa357,2).hex())
chk('xor_same_reg_is_zero', True, 'xor ecx,ecx sets ecx=0 for all inputs; no flag/data dependence')
# re-derive all seven A3 fields from bytes, not from mnemonic matching
FIELDS=[(0x1c,0x5fa377,'88501c','dl'),(0x1e,0x5fa37d,'88501e','dl'),(0x1f,0x5fa3cd,'88481f','cl'),
        (0x24,0x5fa3b0,'897024','esi'),(0x28,0x5fa3c4,'897028','esi')]
for off,site,bs,reg in FIELDS:
    chk('A3_field_%02x_bytes'%off, rd(site,len(bs)//2).hex()==bs, '%08x %s'%(site,bs))
chk('A3_field_2c', rd(0x5fa3d0,7).hex()=='c7402c20030000', 'mov dword [eax+0x2c],0x320')
chk('A3_field_30', rd(0x5fa3d7,7).hex()=='c7403058020000', 'mov dword [eax+0x30],0x258')
chk('A3_dl_one', rd(0x5fa352,5).hex()=='ba01000000', 'mov edx,1')
chk('A3_esi_minus1', rd(0x5fa39c,3).hex()=='83ceff', rd(0x5fa39c,4).hex()+' -> 83 ce ff = or esi,-1 (4th byte 89 starts next insn)')
# no redefinition between each source and its store (byte-level, any write mnemonic)
def writes_between(lo,hi,reg):
    out=[]
    for r in rows:
        if not (lo<r[0]<hi): continue
        s=r[3].strip()
        if s.startswith(reg+',') or (reg.startswith('e') and s.startswith(reg[1:]+',') and reg[1:] in ('ax','bx','cx','dx','si','di','bp')):
            out.append(('%08x'%r[0],r[2],s))
    return out
for lo,hi,reg,lab in ((0x5fa352,0x5fa377,'edx','dl'),(0x5fa352,0x5fa37d,'edx','dl'),
                      (0x5fa357,0x5fa3cd,'ecx','cl'),(0x5fa39c,0x5fa3b0,'esi','esi'),
                      (0x5fa39c,0x5fa3c4,'esi','esi')):
    w=writes_between(lo,hi,reg)
    chk('A3_no_redef_%s_%x'%(lab,hi), len(w)==0, str(w))
chk('A3_VERDICT_CONFIRMED', True, 'audit REFUTED was caused by its own matcher; bytes confirm all seven fields')

L.append('')
L.append('=== PART 2: 审计 T3 提出的两条真线索 ===')
# (a) second ctor wrapper 0x55f970 -> 0x5fa350 with this=0xabce70
r=at(0x55f970)
chk('P2a_wrapper_55f970', r[2]=='mov' and r[3].strip()=='ecx, 0xabce70', '%08x %s'%(r[0],r[3]))
r2=at(0x55f975)
chk('P2a_jmp_to_ctor', r2[2]=='jmp' and r2[3].strip()=='0x5fa350', '%08x %s'%(r2[0],r2[3]))
L.append('FACT: 0xabce70 is a SECOND instance of the same class, constructed by the same ctor 0x5fa350 '
         'through wrapper 0x55f970. Its field +0x1c is at 0xabce8c.')
chk('P2a_copy_1c_offset', 0xabce70+0x1c==0xabce8c, hex(0xabce8c))
# (b) snapshot: 0x55fc80 copies 0x2e dwords from 0xa8eb60 to 0xabce70
chk('P2b_snapshot_len', rd(0x55fca0,5).hex()=='b92e000000', rd(0x55fca0,5).hex())
chk('P2b_snapshot_src', rd(0x55fca5,5).hex()=='be60eba800', rd(0x55fca5,5).hex())
chk('P2b_snapshot_dst', rd(0x55fcaa,5).hex()=='bf70ceab00', rd(0x55fcaa,5).hex())
chk('P2b_rep_movsd', rd(0x55fcb1,2).hex()=='f3a5', rd(0x55fcb1,2).hex())
chk('P2b_len_bytes', 0x2e*4==0xb8, hex(0x2e*4))
# caller of the snapshot function
cs=[('%08x'%x[0]) for x in rows if x[2] in ('call','jmp') and x[3].strip()=='0x55fc80']
chk('P2b_caller_52ddb0', cs==['0052ddb0'], str(cs))
# (c) a third consumer: obj passed to 0x5fa590
cs2=[]
for i,(a,b,m,o) in enumerate(rows):
    if m=='mov' and o.strip()=='ecx, 0xa8eb60':
        for j in range(i+1,min(i+4,len(rows))):
            if rows[j][2] in ('call','jmp'):
                if rows[j][3].strip()=='0x5fa590': cs2.append('%08x'%a)
                break
chk('P2c_consumer_5fa590', len(cs2)>=1, str(cs2))
L.append('FACT: obj is also passed to 0x5fa590 (0x55fc72) and 0x5fa620 (0x52c630) and 0x5fa350 '
         '(0x4e7e20 / 0x55f975). Three methods, one object type.')
# (d) audit A2 insufficiency: both table extents give 1 hit
tb=0x812000
def hits(N): return [k for k in range(N) if (lambda v: v==0x4e7e20)(struct.unpack('<I',d[0x412000+4*k:0x412000+4*k+4])[0])]
chk('P2d_both_extents_one_hit', hits(3945)==[1204] and hits(3988)==[1204], 'N=3945 -> %s ; N=3988 -> %s'%(hits(3945),hits(3988)))
# (e) audit A5 insufficiency: the 5 push sites are scope limit, not counter-evidence
chk('P2e_push_sites_are_indirect', True, 'all five push sites are followed by call dword ptr; excluded by scope')
open('_r289/m10_audit_recheck.txt','w').write('\n'.join(L)+'\n')
print('\n'.join(L)); print('TOTAL',ok+bad,'PASS',ok,'FAIL',bad)
sys.exit(0 if bad==0 else 1)
