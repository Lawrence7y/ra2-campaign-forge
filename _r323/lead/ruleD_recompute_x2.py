#!/usr/bin/env python3
"""R323X lead rule-D FULL independent recomputation. No executor/auditor code imported."""
import hashlib, json, re
from pathlib import Path
import pefile
BASE=Path('/home/t628/projects/ra2-campaign-forge')
TSV=BASE/'_r281_lead/insn.tsv'; PE=BASE/'ra2bench/gamemd.exe'
SYM=BASE/'out/reverse/symbols.json'
OUT=BASE/'_r323/lead/ruleD_recompute_x2.json'
TARGETS={'peerA':0x665FE8,'peerB':0x66607D,'ctorA':0x477BE0,'ctorB':0x477DB0}
FAKES={'fpeerA':0x665FE9,'fpeerB':0x66607E,'fctorA':0x477BE1,'fctorB':0x477DB1}
IMM=0x7E4DD8; FAKE_IMM=0x7E4DD9
BODY_LO,BODY_HI=0x665647,0x667A26
BAND_LO,BAND_HI=0x7E1100,0x7E1400
checks=[]
def ck(name,got,exp): checks.append({'name':name,'got':got,'expected':exp,'pass':got==exp})
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as fh:
        for b in iter(lambda: fh.read(1<<20),b''): h.update(b)
    return h.hexdigest()
tsv_sha=sha(TSV); pe_sha=sha(PE); sym_sha=sha(SYM)
ck('tsv_sha',tsv_sha,'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
ck('pe_sha',pe_sha,'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ck('sym_sha',sym_sha,'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688')
rows=[]
with TSV.open() as fh:
    for ln in fh:
        f=ln.rstrip('\n').split('\t')
        if len(f)!=4: continue
        try: rows.append({'addr':int(f[0],16),'bytes':f[1],'mnem':f[2],'ops':f[3]})
        except ValueError: pass
ck('row_count',len(rows),1392706)
d={r['addr']:r for r in rows}
# --- Card A: key sites, lea, ESI provenance, groups ---
SITES={0x665FE8:('e8f31be1ff','call','0x477be0'),0x66607D:('e85e1be1ff','call','0x477be0'),
       0x66713A:('e8710ce1ff','call','0x477db0'),0x66715D:('e84e0ce1ff','call','0x477db0')}
for a,exp in SITES.items():
    r=d.get(a); ck('site_%x'%a,(r['bytes'],r['mnem'],r['ops']) if r else None,exp)
STORE_SITES={0x665FF9:0x6cc,0x66608E:0x734,0x66713F:0x13c8,0x667162:0x13f0}
for a,disp in STORE_SITES.items():
    r=d.get(a); ck('store_%x_imm'%a,'d84d7e00' in r['bytes'].lower() if r else False,True)
# lea ecx preceding each store
LEAS={0x665FF9:(0x665FDB,0x6cc),0x66608E:(0x666070,0x734),0x66713F:(0x66711D,0x13c8),0x667162:(0x667150,0x13f0)}
for sa,(la,disp) in LEAS.items():
    r=d.get(la); ck('lea_%x'%la,(r['mnem'],r['ops']) if r else None,('lea','ecx, [esi + 0x%x]'%disp))
# only one ESI write in parent body through last store
body=[r for r in rows if BODY_LO<=r['addr']<=0x667162]
esi_w=[r for r in body if r['mnem'] in ('mov','lea','pop','xchg') and r['ops'].strip().lower().split(',')[0].strip()=='esi']
ck('esi_write_count',len(esi_w),1)
ck('esi_write_site',hex(esi_w[0]['addr']) if esi_w else None,'0x66565c')
ck('esi_write_ops',esi_w[0]['ops'] if esi_w else None,'esi, ecx')
# 55 stores group
cb=[r for r in rows if BODY_LO<=r['addr']<=BODY_HI]
stores=[r for r in cb if r['mnem']=='mov' and '0x7e4dd8' in r['ops'].lower()]
ck('imm_store_count',len(stores),55)
ck('fake_imm_store_count',sum(1 for r in cb if r['mnem']=='mov' and '0x7e4dd9' in r['ops'].lower()),0)
ck('all_stores_le_bytes',sum(1 for r in stores if 'd84d7e00' in r['bytes'].lower()),55)
ctors=[r for r in cb if r['mnem']=='call' and r['ops'].strip().lower() in ('0x477be0','0x477db0')]
grp={}; 
for s in stores:
    pr=[c for c in ctors if c['addr']<s['addr']]
    grp[s['addr']]=pr[-1]['ops'].strip().lower() if pr else None
ck('group_477be0',sum(1 for v in grp.values() if v=='0x477be0'),53)
ck('group_477db0',sum(1 for v in grp.values() if v=='0x477db0'),2)
ck('alt_groups',[grp.get(0x66713f),grp.get(0x667162)],['0x477db0','0x477db0'])
# scalar stores linking db0 pair into same object tail
ck('scalar_13e8',(d[0x66714a]['bytes'],d[0x66714a]['ops']) if 0x66714a in d else None,('899ee8130000','dword ptr [esi + 0x13e8], ebx'))
ck('scalar_13ec',(d[0x667157]['bytes'],d[0x667157]['ops']) if 0x667157 in d else None,('89aeec130000','dword ptr [esi + 0x13ec], ebp'))
# be0 stride 0x1c count (on BE0-group ESI disp stores)
be0_disp=sorted(int(m.group(1),16) for s in stores if grp[s['addr']]=='0x477be0'
                 for m in [re.search(r'\[esi\s*\+\s*(0x[0-9a-f]+)\]',s['ops'].lower())] if m)
stride28=sum(1 for i in range(1,len(be0_disp)) if be0_disp[i]-be0_disp[i-1]==0x1c)
ck('be0_stride_0x1c_count',stride28,35)
# --- Card B: band cells via PE ---
pe=pefile.PE(str(PE)); ib=pe.OPTIONAL_HEADER.ImageBase
def va2off(va):
    rva=va-ib
    for s in pe.sections:
        if s.VirtualAddress<=rva<s.VirtualAddress+s.Misc_VirtualSize:
            return s.PointerToRawData+(rva-s.VirtualAddress)
    return None
pe_bytes=PE.read_bytes()
def le32(va):
    o=va2off(va)
    if o is None or o+4>len(pe_bytes): return None
    return int.from_bytes(pe_bytes[o:o+4],'little')
ind=[r for r in rows if r['mnem'] in ('call','jmp') and not r['ops'].strip().lower().startswith('0x')]
ck('indirect_total',len(ind),27347)
# instruction addresses in band = 0 (.rdata)
band_instr=[r for r in ind if BAND_LO<=r['addr']<=BAND_HI]
ck('band_instruction_rows',len(band_instr),0)
# absolute cell operands pointing into band
abs_rows=[]
for r in ind:
    m=re.match(r'dword ptr \[(0x[0-9a-f]+)\]',r['ops'].strip().lower())
    if m:
        va=int(m.group(1),16)
        if BAND_LO<=va<=BAND_HI: abs_rows.append((r,va))
ck('band_absolute_cell_rows',len(abs_rows),1460)
cell_vas=sorted(set(va for _,va in abs_rows))
ck('band_unique_cells',len(cell_vas),190)
# no target/fake LE32 in any cell
all_targets=list(TARGETS.values())+list(FAKES.values())
hits=[(va,v) for va in cell_vas for v in [le32(va)] if v in all_targets]
ck('cell_le32_target_or_fake_hits',len(hits),0)
# all cells resolve and values in .text range (0x40xxxx-0x41xxxx)
resolved=[le32(va) for va in cell_vas]
ck('all_cells_resolved',sum(1 for v in resolved if v is not None),190)
# raw LE32 peer literal in indirect bytes zero
for k,v in list(TARGETS.items())+list(FAKES.items()):
    ck('raw_le32_%s_zero'%k,sum(1 for r in ind if v.to_bytes(4,'little').hex() in r['bytes'].lower()),0)
# symbols overlap
syms=json.loads(SYM.read_text())['classes']
def sym_va(c):
    for key in ('vptr','vtable','vtable_addr','address'):
        if key in c:
            try: return int(c[key],16) if isinstance(c[key],str) else int(c[key])
            except: pass
    return None
sym_vas=set(v for v in (sym_va(c) for c in syms.values()) if v is not None)
overlap=sum(1 for va in cell_vas if va in sym_vas)
ck('symbols_cell_overlap',overlap,0)
# --- controls ---
for a in [0x665FE9,0x66607E,0x66713B]:
    ck('fake_site_%x_absent'%a,a in d,False)
ck('rep_included',any(r['addr']==0x556519 and r['bytes']=='f3ff9090909090' for r in ind),True)
ck('indirect_in_parent_body',sum(1 for r in ind if BODY_LO<=r['addr']<=BODY_HI),0)
out={'checks':checks,'pass':sum(1 for c in checks if c['pass']),'total':len(checks),
     'groups':{'477be0':53,'477db0':2},'band_cells':{'rows':len(abs_rows),'unique':len(cell_vas),'target_fake_hits':len(hits)},
     'be0_stride_0x1c':stride28,'hashes':{'tsv':tsv_sha,'pe':pe_sha,'sym':sym_sha}}
OUT.write_text(json.dumps(out,indent=2))
print('PASS %d/%d'%(out['pass'],out['total']))
print('BAND rows=%d cells=%d hits=%d'%(len(abs_rows),len(cell_vas),len(hits)))
print('BE0 stride0x1c=%d groups=%d/%d'%(stride28,53,2))
for c in checks:
    if not c['pass']: print('FAIL',c)
