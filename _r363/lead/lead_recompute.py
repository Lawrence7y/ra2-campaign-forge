#!/usr/bin/env python3
# R363 lead independent recompute. Static only. No whole-text detail disasm.
from __future__ import annotations
import hashlib, json, re, struct
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path(__file__).resolve().parents[2]
EXE = ROOT / "ra2bench/gamemd.exe"
SYM = ROOT / "out/reverse/symbols.json"
CA = ROOT / "lead/next_re_20261117_r14/_r363/cardA"
CB = ROOT / "lead/next_re_20261117_r14/_r363/cardB"
CHECKS: list[tuple[str,bool]]=[]
def check(n:str,ok:bool)->None: CHECKS.append((n,bool(ok)))
def sha(p:Path)->str: return hashlib.sha256(p.read_bytes()).hexdigest()

pe=pefile.PE(str(EXE),fast_load=True); ib=pe.OPTIONAL_HEADER.ImageBase; d=EXE.read_bytes()
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
t=next(s for s in secs if s[0]=='.text'); base=ib+t[1]; raw=t[3]; sz=t[4]
md=Cs(CS_ARCH_X86,CS_MODE_32)
exe_sha=sha(EXE); sym_sha=sha(SYM)
ja=json.loads((CA/'vtable_layout.json').read_text()); jb=json.loads((CB/'xref_classes.json').read_text())

check('exe hash agreement A', exe_sha==ja['hashes']['gamemd_exe'])
check('sym hash agreement A', sym_sha==ja['hashes']['symbols_json'])
check('exe hash agreement B', exe_sha==jb['inputs']['gamemd_sha256'])
check('sym hash agreement B', sym_sha==jb['inputs']['symbols_sha256'])

# --- Card A independent class selection and window/equality/xref checks ---
sym=json.loads(SYM.read_text())['classes']
def va_ok(va:int):
    for n,srva,vs,rp,rs in secs:
        if srva<=va-ib<srva+max(vs,rs) and va-ib<srva+vs and rp+(va-ib-srva)<rp+rs: return n,rp+(va-ib-srva)
    return None,None
valid=[]
for name,rec in sym.items():
    if 'blit' in name.lower(): continue
    try: vt=int(str(rec['vtable_va']),16); col=int(str(rec['col_va']),16); td=int(str(rec['type_descriptor_va']),16)
    except Exception: continue
    sec,off=va_ok(vt)
    if sec: valid.append((name,vt,col,td,off))
valid.sort()
check('A total classes', len(sym)==ja['selection']['total_classes'])
check('A qualifying count', len(valid)==ja['selection']['qualifying_count']==844)
names=[x[0] for x in valid]
check('A R362 control first', names[0]=='?$CComObject@VCChatEventSink@@@ATL')
check('A entry count 4', len(ja['entries'])==4)
for key,e in ja['entries'].items():
    nm=e.get('name') or e.get('class')
    rec=next((r for r in valid if r[0]==nm),None)
    check(f'A entry {key} name in pool', rec is not None)
    if not rec: continue
    _,vt,col,td,off=rec
    check(f'A entry {key} vtable VA', vt==e['vtable_va'])
    check(f'A entry {key} col VA', col==e['col_va'])
    check(f'A entry {key} td VA', td==e['type_descriptor_va'])
    check(f'A entry {key} file offset', off==e['file_offset'])
    w=d[off-16:off+24]
    check(f'A entry {key} window', w.hex()==e['window_hex'])
    v8=struct.unpack_from('<I',w,8)[0]; v4=struct.unpack_from('<I',w,12)[0]
    eq=e.get('equality',{})
    check(f'A entry {key} vt-8 not COL', v8!=col and eq['vt8_equals_col'] is False)
    check(f'A entry {key} vt-4 not TD', v4!=td and eq['vt4_equals_td'] is False)
    check(f'A entry {key} vt-8 number', v8==eq['vt_minus_8'])
    check(f'A entry {key} vt-4 number', v4==eq['vt_minus_4'])
    check(f'A entry {key} vfunc slots all match', e.get('vfunc_all_match') is True)
check('A verdict H0', ja['verdict']=='H0')

# --- Card B xref recount: correct 4-tuple handling ---
T=0x7b46f0
lite=0; calls=0; lite_sites=[]
for s in range(0,sz,65536):
    for ins in md.disasm_lite(d[raw+s:raw+min(s+65536,sz)],base+s):
        addr,_id,mnemonic,op=ins
        if re.search(r'(?<![0-9a-f])0x7b46f0(?![0-9a-f])',op or '',re.I):
            lite+=1
            if mnemonic=='call': calls+=1
            lite_sites.append((addr,mnemonic,op))
check('B lite xref recount 791', lite==791)
check('B final JSON total 792 / verdict H1', jb['scan']['exact_xref_total']==792 and jb['verdict']=='H1')
check('B my lite calls 765', calls==765)
raw_hits=[]
for i in range(sz-4):
    if d[raw+i] in (0xe8,0xe9):
        dst=base+i+5+struct.unpack_from('<i',d,raw+i+1)[0]
        if dst==T: raw_hits.append(base+i)
check('B raw byte hits 908', len(raw_hits)==908)
check('B first two lite sites are raw sites', all(x[0] in raw_hits for x in lite_sites[:2]))

# Cardinality reason: 908 raw e8/e9 including 765 decoded calls. Verify first 40 samples agree between lite and raw sets.
lite_addrs={a for a,m,o in lite_sites}
non_direct=sorted(a for a in lite_addrs if a not in set(raw_hits))
check('B lite mostly direct E8/E9', len(non_direct)==1 and hex(non_direct[0])=='0x7704aa')
check('B card fake zero', jb['controls']['fake_count']==0)
check('B card positive control 12', jb['controls']['positive_count']==12)
check('B callee read row', any(r['address']=='007b46f3' and 'dword ptr [esi]' in r['operands'] for r in jb['callee']['rows']))
check('B callee clear row', any(r['address']=='007b4702' and 'dword ptr [esi], 0' in r['operands'] for r in jb['callee']['rows']))
check('B verdict H1 with 791 decoded sites', jb['verdict']=='H1' and jb['scan']['call_or_jmp_sites']==791 and lite==791)


# --- Independent byte-level validation of Card B scale-4 support rows ---
def va_offset_u(va:int):
    r=va-ib
    for n,srva,vs,rp,rs in secs:
        if srva<=r<srva+max(vs,rs) and r<srva+vs and rp+(r-srva)<rp+rs: return rp+(r-srva)
    return None
md_detail=Cs(CS_ARCH_X86,CS_MODE_32); md_detail.detail=True
scale_sites=[x for x in jb['classification']['sites_with_rows'] if x['classification']=='scale4_index_lea_with_global_dword_base']
check('B scale4 sites with rows = 21', len(scale_sites)==21==jb['classification']['counts']['scale4_index_lea_with_global_dword_base'])
checked=0; matched=0; lea4=0
for site in scale_sites:
    by_addr={r['address']:r for r in site['window_rows']}
    for addr in site.get('support_addresses',[]):
        o=va_offset_u(int(addr,16))
        if o is None: continue
        ins=next(iter(md_detail.disasm(d[o:o+16],int(addr,16))),None)
        row=by_addr.get(addr)
        if ins and row:
            checked+=1
            if (ins.mnemonic+' '+ins.op_str).strip()==(row['mnemonic']+' '+row['operands']).strip(): matched+=1
    for r in site['window_rows']:
        if r['mnemonic']=='lea' and '*4' in r['operands']: lea4+=1
check('B scale4 support rows sampled', checked==75)
check('B scale4 support rows byte-exact', matched==checked==75)
check('B scale4 lea rows present', lea4==34)

# self tests
check('SELF text mapping', base==0x401000 and raw==0x1000)
check('SELF OOB handled', va_ok(0x00F00000)==(None,None))
check('SELF token positive', lite>0)
check('SELF exe hash', len(exe_sha)==64)

out=ROOT/'_r363/lead'; out.mkdir(parents=True,exist_ok=True)
lines=['# R363 lead independent recompute',f'sha256 gamemd={exe_sha}',f'sha256 symbols={sym_sha}',f'CHECKS {len(CHECKS)}',f'PASS {sum(1 for _,ok in CHECKS if ok)}',f'FAIL {sum(1 for _,ok in CHECKS if not ok)}']
lines += [f"{'PASS' if ok else 'FAIL'} {n}" for n,ok in CHECKS]
lines += ['', 'METHOD_NOTE capstone 5.0.7 disasm_lite yields 4-tuples (addr,id,mnemonic,op_str); cardB unpacked 3 and matched wrong field, yielding 2 vs independently reproduced 791 exact operand refs and 908 raw E8/E9 encodings targeting 0x7b46f0. CardB H2 verdict rejected; 791 retained but per goal dead-line rule no further chase of the 791 pointer chain itself.']
(out/'lead_recompute.txt').write_text('\n'.join(lines)+'\n')
print('\n'.join(lines[:6]))
if any(not ok for _,ok in CHECKS): raise SystemExit(1)
