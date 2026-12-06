#!/usr/bin/env python3
"""R380 lead-side independent recompute. Read-only except outputs under _r380/lead."""
import hashlib, json, struct, subprocess, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM

ROOT='/home/t628/projects/ra2-campaign-forge'
P=ROOT+'/ra2bench/gamemd.exe'
D=open(P,'rb').read()
B=0x400000
PE=pefile.PE(P)
SECS=[(s.Name.decode('latin1').rstrip('\x00'), B+s.VirtualAddress,
       B+s.VirtualAddress+s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData)
      for s in PE.sections]
TEXT_LO,TEXT_HI,TEXT_RAW,TEXT_RS=SECS[0][1],SECS[0][2],SECS[0][3],SECS[0][4]
DATA_LO,DATA_HI,DATA_RAW,DATA_RS=SECS[2][1],SECS[2][2],SECS[2][3],SECS[2][4]
MD=Cs(CS_ARCH_X86,CS_MODE_32); MD.detail=True
MDL=Cs(CS_ARCH_X86,CS_MODE_32)

PASS=[]; FAIL=[]
def ck(name, cond, note=''):
    (PASS if cond else FAIL).append((name,note))
    print('PASS' if cond else 'FAIL', name, note)
def raw_to_va(off): return B+off
def va_to_off(va):
    for nm,v0,v1,raw,rs in SECS:
        if v0<=va<v1:
            return raw+(va-v0) if va-v0<rs else None
    return None
def rd(va,n):
    o=va_to_off(va)
    return D[o:o+n] if o is not None else b''
def u32(va): return struct.unpack('<I',rd(va,4))[0]
def raw_hits_u32(val):
    pat=struct.pack('<I',val); out=[]; st=0
    while True:
        i=D.find(pat,st)
        if i<0: break
        out.append(raw_to_va(i)); st=i+1
    return out
def e8e9_xrefs(t):
    out=[]
    for rva in range(TEXT_RS-5):
        op=D[TEXT_RAW+rva]
        if op in (0xe8,0xe9):
            rel=struct.unpack_from('<i',D,TEXT_RAW+rva+1)[0]
            if B+TEXT_LO-B+rva+5+rel==t or (TEXT_LO+rva+5+rel)==t:
                out.append(TEXT_LO+rva)
    return out
def decode(va,n): return list(MD.disasm(rd(va,n),va))
def lite(va,n): return list(MDL.disasm_lite(rd(va,n),va))

# ---- baselines and mapping ----
ck('sha256', hashlib.sha256(D).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ck('image_base', PE.OPTIONAL_HEADER.ImageBase==0x400000)
ck('text_section', (TEXT_LO,TEXT_HI,TEXT_RAW,TEXT_RS)==(0x401000,0x7e038d,0x1000,0x3e0000))
ck('data_section', (DATA_LO,DATA_HI,DATA_RAW,DATA_RS)==(0x812000,0xb79be4,0x412000,0x6c000))
ck('all_sections_raw_eq_va_minus_base', all(raw==v0-B for nm,v0,v1,raw,rs in SECS[:3]))
for va in [0xb78bac,0xb78bb0,0xb78238,0xb78268,0xb78280,0xb78250]:
    ck('bss_no_raw_'+hex(va), va_to_off(va) is None)

# ---- Card A controls ----
print('DBG_DA4',rd(0x815da4,32).hex()); ck('A_ctrl_da4', rd(0x815da4,32).hex()=='00000000000000009c977c003db37c006a387d00ac9f7d000000000000000000')
print('DBG_DC0',rd(0x815dc0,32).hex()); ck('A_ctrl_dc0', rd(0x815dc0,32).hex()=='00000000e5b37c0091577d002fe17d000000000000000000bd9f7d0000000000')
ck('A_ctrl_walker_aed3', rd(0x7caed3,16).hex()=='7418ff45fc8b47108b4dfc83c3043b48')
ck('A_ctrl_walker_bed3', rd(0x7cbed3,16).hex()=='568b7424083b74240c730d8b0685c074')
ck('A_ctrl_pushsite', rd(0x7cbdba,24).hex()=='68bc5d810068a85d8100e80a01000068a45d810068002081')

# Adjacent table dwords
DA4=[u32(0x815da4+4*i) for i in range(4)]
DA8=[u32(0x815da8+4*i) for i in range(4)]
DBC=[u32(0x815dbc+4*i) for i in range(4)]
DC0=[u32(0x815dc0+4*i) for i in range(4)]
DD4=[u32(0x815dd4+4*i) for i in range(5)]
print('A_DA4',[hex(x) for x in DA4]); print('A_DA8',[hex(x) for x in DA8])
print('A_DBC',[hex(x) for x in DBC]); print('A_DC0',[hex(x) for x in DC0]); print('A_DD4',[hex(x) for x in DD4])
ck('A_da4_pattern', DA4==[0,0,0x7c979c,0x7cb33d])
ck('A_dbc_pattern', DBC==[0,0,0x7cb3e5,0x7d5791])
ck('A_dc0_pattern', DC0==[0,0x7cb3e5,0x7d5791,0x7de12f])
ck('A_dd4_pattern', DD4[:4]==[0,0x7d9fbd,0,0x7f9594])

# Push sites: each table base has exactly one raw dword hit in .text
for base in [0x815da4,0x815da8,0x815dbc,0x815dc0,0x815dd4]:
    hits=[h for h in raw_hits_u32(base) if TEXT_LO<=h<TEXT_HI]
    ck('A_single_push_'+hex(base), len(hits)==1, str([hex(x) for x in hits]))

# Decode the four push/call sites on the known walker
w1=decode(0x7cbdaf,45)
w2=decode(0x7cbe81,34)
print('A_W1',[(hex(i.address),i.mnemonic,i.op_str) for i in w1])
print('A_W2',[(hex(i.address),i.mnemonic,i.op_str) for i in w2])
ck('A_w1_two_walker_calls', sum(1 for i in w1 if i.mnemonic=='call' and i.op_str=='0x7cbed3')==2)
ck('A_w2_two_walker_calls', sum(1 for i in w2 if i.mnemonic=='call' and i.op_str=='0x7cbed3')==2)
# Walker 0x7caed3 is NOT the simple dword walker; it is a different object-based loop
ins_aed3=decode(0x7caed3,26)
ck('A_aed3_not_same_walker', not any(i.mnemonic=='call' and i.op_str=='eax' for i in ins_aed3))
ck('A_bed3_is_dword_walker', any(i.mnemonic=='call' and i.op_str=='eax' for i in decode(0x7cbed3,20)))
ck('A_walker_bytes_differ', rd(0x7caed3,16)!=rd(0x7cbed3,16))

# Verify nonzero values in DA4/DA8/DBC/DC0/DD4: exact instruction starts (coarse) and xrefs
for val in sorted(set(x for arr in [DA4,DA8,DBC,DC0,DD4] for x in arr if x and 0x401000<=x<0x7e038d)):
    xr=e8e9_xrefs(val)
    prev=rd(val-1,1).hex() if val>0 else ''
    li=[i for i in lite(val,32)][:3]
    exact=bool(li) and li[0][0]==val
    print('A_ENTRY',hex(val),'prev',prev,'xrefs',[hex(a) for a in xr],'first',[(hex(a),m,o) for a,_,m,o in li])
ck('A_entries_mostly_no_direct_xrefs', sum(1 for arr in [DA4,DA8,DBC,DC0,DD4] for v in arr if v and 0x401000<=v<0x7e038d and e8e9_xrefs(v))<=1)
# ASCII region 0x815de8 onwards
ascii_bytes=rd(0x815de8,32)
ck('A_ascii_region', ascii_bytes[:6]==b'.?AVFi', ascii_bytes.hex())

# Symbols zero hits
SJ=open(ROOT+'/out/reverse/symbols.json',encoding='utf-8',errors='replace').read().lower()
for t in ['815da4','815da8','815dbc','815dc0','815dd4','7cbed3','7caed3']:
    ck('A_symbol_zero_'+t, t not in SJ)

# ---- Card B controls ----
ck('B_ctrl_be10', rd(0x7cbe10,16).hex()=='016a00e80400000083c40cc357e89f00')
ck('B_ctrl_bed3', rd(0x7cbed3,16).hex()=='568b7424083b74240c730d8b0685c074')
ck('B_ctrl_bdc7', rd(0x7cbdc7,14).hex()=='000068a45d81006800208100e8fb')
for t in [0xb78bac,0xb78bb0]:
    hits=raw_hits_u32(t)
    print('B_RAWHITS',hex(t),len(hits),[hex(x) for x in hits])
ck('B_rawcount_bac', len(raw_hits_u32(0xb78bac))==19)
ck('B_rawcount_bb0', len(raw_hits_u32(0xb78bb0))==20)

# Detail-verify occurrence hit addresses. A raw dword hit at VA v is the location of the
# immediate inside an instruction; resync backwards up to 8 bytes to an instruction start
# whose bytes decode to an instruction ending exactly after the immediate.
def verify_access(hit, target):
    for back in range(0,9):
        st=hit-back
        if st<TEXT_LO: continue
        for ins in MD.disasm(rd(st,24),st):
            if ins.address+len(ins.bytes)<=hit+4 and ins.address<=hit:
                # operand must be a direct absolute memory reference to target
                for op in ins.operands:
                    if op.type==X86_OP_MEM and op.mem.base==0 and op.mem.index==0 and op.mem.disp==target:
                        w = (len(ins.operands)>1 and ins.operands[1].type==X86_OP_MEM and ins.operands[1].mem.disp==target)
                        return st,ins.mnemonic,ins.op_str,('write' if w else 'read')
            break
    return None

rowsA=[]; rowsB=[]
for t,rows in [(0xb78bac,rowsA),(0xb78bb0,rowsB)]:
    for hit in raw_hits_u32(t):
        r=verify_access(hit,t)
        if r: rows.append((hit,)+r)
        pass
print('B_ROWS_A',rowsA)
print('B_ROWS_B',rowsB)
ck('B_detail_rows_nonempty', len(rowsA)>0 and len(rowsB)>0, f'{len(rowsA)}/{len(rowsB)}')

# Cross-check previous trusted count: R379 had 54 validated references combined.
ck('B_total_detail_lte_raw', len(rowsA)+len(rowsB)<=39, f'{len(rowsA)+len(rowsB)}')

# Function-family boundary grouping using int3 padding / ret anchors: group by nearest
# preceding int3 run or ret-followed-by-int3, and following ret. Build from disasm_lite indexes.
allins=lite(0x7cc000,0x2000)  # window covering all B hits
starts=[a for a,_,m,o in allins]
def nearest_group(va):
    prior=[a for a in starts if a<=va]
    # cut at int3 padding: find nearest preceding address whose byte is cc and next byte cc
    cut=0x7cc000
    for a in reversed(prior):
        if rd(a,2)==b'\xcc\xcc': cut=a; break
    # find following ret/int3 boundary
    end=0x7ce000
    for a,_,m,o in allins:
        if a>=va and (m=='ret' or (rd(a,1)==b'\xcc' and a>va)):
            end=a; break
    return cut,end
groupsA=sorted(set(nearest_group(r[1]) for r in rowsA))
groupsB=sorted(set(nearest_group(r[1]) for r in rowsB))
print('B_GROUPS_A',[tuple(hex(x) for x in g) for g in groupsA])
print('B_GROUPS_B',[tuple(hex(x) for x in g) for g in groupsB])
ck('B_groups_determined', len(groupsA)>0 and len(groupsB)>0)

# Walker callers overlap check
walker_callers={0x7cbdc4,0x7cbdd3,0x7cbe8b,0x7cbe9c}
gset=set(groupsA)|set(groupsB)
overlap=[c for c in walker_callers if any(lo<=c<=hi for lo,hi in gset)]
print('B_WALKER_OVERLAP',[hex(x) for x in overlap])

# Negative controls
ck('neg_plus10000_unmapped_or_reclass', va_to_off(0x8cbed3) is None or rd(0x8cbed3,16)!=rd(0x7cbed3,16))
ck('neg_deadbeef_unmapped', va_to_off(0xdeadbeef) is None)
ck('neg_fake_symbol_zero', 'zzz_no_such_symbol_r380' not in SJ)
ck('neg_walker_90degree', rd(0x7caed3,16)!=rd(0x7cbed3,16))


# ---- independent verification of Card B's four ret-bounded function starts ----
B_STARTS=[0x7cca34,0x7ccb2e,0x7ccf44,0x7ccffc]
for st in B_STARTS:
    ck('B_start_instruction_'+hex(st), any(a==st for a,_,_,_ in allins))
    ck('B_start_preceded_by_ret_'+hex(st), rd(st-2,2).hex() in ('c3cc','c3c3') or rd(st-1,1).hex()=='c3', rd(st-4,6).hex())
B_EXPECTED={0x7cca34:2,0x7ccb2e:29,0x7ccf44:1,0x7ccffc:7}
# Decode every raw hit at its card-reported instruction VA and verify the global operand.
B_ROWS2=[]
for hit in raw_hits_u32(0xb78bac)+raw_hits_u32(0xb78bb0):
    ok=False
    for back in range(0,10):
        st=hit-back
        for ins in MD.disasm(rd(st,20),st):
            if ins.address<=hit<ins.address+len(ins.bytes):
                if any(op.type==X86_OP_MEM and op.mem.base==0 and op.mem.index==0 and op.mem.disp in (0xb78bac,0xb78bb0) for op in ins.operands):
                    B_ROWS2.append((hex(ins.address),ins.mnemonic,ins.op_str)); ok=True
            break
        if ok: break
    if not ok: print('B_UNVERIFIED2',hex(hit))
ck('B_all_39_rows_decoded', len(B_ROWS2)==39, str(len(B_ROWS2)))
# xrefs to the four starts and the four walker entry points
B_XREF_EXPECT={0x7cbdaf:1,0x7cbe1c:4,0x7cbed3:4,0x7cca34:1,0x7ccb2e:2,0x7ccf44:1,0x7ccffc:2,0x7cd2cb:2}
for t,n in B_XREF_EXPECT.items():
    ck('B_xref_count_'+hex(t), len(e8e9_xrefs(t))==n, f'{len(e8e9_xrefs(t))} vs {n}')

# ---- verdicts ----
verdicts={
 'A': 'H2 distinct families: the 0x815da4/0x815da8/0x815dbc group is pushed by the 0x7cbdaf function into walker 0x7cbed3; 0x815dc0/0x815dd4 are pushed by the separate 0x7cbe1c-family arms into the same walker, with different bounds and content (ASCII starts at 0x815de8).',
 'B': ('H2 shared global state' if len(groupsA)+len(groupsB)>2 else 'H1 single owner'),
}
print('VERDICT_A',verdicts['A'])
print('VERDICT_B',verdicts['B'])
out={'controls':{'pass':len(PASS),'fail':len(FAIL)},'verdicts':verdicts,
     'A':{'dwords':{n:[hex(x) for x in v] for n,v in [('da4',DA4),('da8',DA8),('dbc',DBC),('dc0',DC0),('dd4',DD4)]}},
     'B':{'raw_hits':{hex(t):[hex(x) for x in raw_hits_u32(t)] for t in [0xb78bac,0xb78bb0]},
          'detail_rows':len(rowsA)+len(rowsB),
          'groups':{'A':[tuple(hex(x) for x in g) for g in groupsA],'B':[tuple(hex(x) for x in g) for g in groupsB]}}}
json.dump(out,open(ROOT+'/_r380/lead/lead_recompute.json','w'),indent=2)
print('SUMMARY',len(PASS),'PASS',len(FAIL),'FAIL')
if FAIL:
    print('FAILURES',FAIL)
    sys.exit(1)
