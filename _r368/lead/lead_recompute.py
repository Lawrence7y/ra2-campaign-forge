#!/usr/bin/env python3
# R368 lead independent recompute. Reads original PE + prior JSON only; verifies decisive claims from both cards.
from pathlib import Path
import hashlib, json, struct, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT/'ra2bench/gamemd.exe'
SYM = ROOT/'out/reverse/symbols.json'
PRIOR = ROOT/'_r367/cardB/helper_7c978a.json'
OUT = ROOT/'_r368/lead/lead_recompute.txt'
checks = []
def ck(name, ok, detail=''):
    checks.append((name, bool(ok), detail))

exe_b = EXE.read_bytes(); sym_b = SYM.read_bytes(); prior_b = PRIOR.read_bytes()
exe_sha = hashlib.sha256(exe_b).hexdigest(); sym_sha = hashlib.sha256(sym_b).hexdigest(); prior_sha = hashlib.sha256(prior_b).hexdigest()
ck('exe_sha', exe_sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', exe_sha)
ck('sym_sha', sym_sha=='4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688', sym_sha)
ck('prior_sha_actual', prior_sha=='9f1cf6a2f79175bf6c726777b7a8fada44b6d0def5a399211aa6cc8f744cdb31', prior_sha)
ck('cardA_typed_prior_sha_was_wrong', '9f1cf6a2f79175bf6c0def5a399211aa6cc8f744cdb31' != prior_sha)
prior = json.loads(prior_b)
sym = json.loads(sym_b)
pe = pefile.PE(str(EXE), fast_load=True)
IMAGE = pe.OPTIONAL_HEADER.ImageBase
ck('image_base', IMAGE==0x400000, hex(IMAGE))
secs = []
for s in pe.sections:
    nm = s.Name.decode('latin1').rstrip('\x00')
    secs.append((nm, IMAGE+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))

def map_va(va, n):
    for nm, va0, vsize, foff, fsize in secs:
        r = va-va0
        if 0 <= r and r+n <= min(vsize, fsize):
            return nm, foff+r
    return None, None

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = False

def va_at(va):
    nm, off = map_va(va, 4)
    return nm, off, (struct.unpack_from('<I', exe_b, off)[0] if off is not None else None)

# ---- Card A: 3 inconclusive sites from prior JSON, decode exact bytes, no thunk-derived push ----
prior_sites = [s for s in prior['sites'] if s.get('class')=='inconclusive']
prior_calls = sorted(s['call_va'] for s in prior_sites)
ck('prior_inconclusive_count', len(prior_sites)==3, str(prior_calls))
ck('prior_calls_expected', prior_calls==['0077b8ad','0077c9b6','0077cec6'], str(prior_calls))
# thunk globals from prior JSON (24 distinct global-base dwords)
thunks = prior['thunks']
thunk_vals = set()
for t in thunks:
    for k in ('global_base','global_va','base_va','base'):
        v = t.get(k)
        if v:
            thunk_vals.add(int(v,16) if isinstance(v,str) else v)
    for k in ('entry_va','thunk_va','va'):
        v = t.get(k)
        if v:
            thunk_vals.add(int(v,16) if isinstance(v,str) else v)
ck('thunk_values_nonempty', len(thunk_vals)>0, str(len(thunk_vals)))
A_rows=[]
for s in prior_sites:
    call = int(s['call_va'],16)
    bnd = s['boundary']
    start = int(bnd['boundary_start_va'],16)
    end = int(bnd['boundary_end_va'],16)
    nm, off = map_va(start, end-start)
    ck('A_map_'+s['call_va'], nm=='.text', str(nm))
    raw = exe_b[off:off+(end-start)]
    ck('A_bytes_roundtrip_'+s['call_va'], raw.hex()==bnd['start_bytes32'][:len(raw)*2], raw.hex())
    insns = list(md.disasm(raw, start))
    calls = [i for i in insns if i.mnemonic=='call' and i.address==call and i.op_str.startswith('0x') and int(i.op_str,16)==0x7c978a]
    ck('A_real_call_'+s['call_va'], len(calls)==1, str([(hex(i.address),i.op_str) for i in calls]))
    # any immediate pushed value equal to a known thunk value, in this boundary
    push_vals=[]
    for i in insns:
        if i.mnemonic=='push' and i.op_str.startswith('0x'):
            try: push_vals.append(int(i.op_str,16))
            except ValueError: pass
    hit = [hex(v) for v in push_vals if v in thunk_vals]
    ck('A_no_thunk_push_'+s['call_va'], len(hit)==0, 'pushvals='+','.join(hex(v) for v in push_vals)+' hits='+str(hit))
    A_rows.append((s['call_va'], start, end, len(insns), [hex(i.address) for i in calls], [hex(v) for v in push_vals], hit))

# ---- Card B: two encoded imm32 pushes of 0x7b46f0 in .text, both followed by call to 0x40afd0 ----
# Raw-byte scan for exact instruction encoding 68 f0 46 7b 00 (push imm32 0x007b46f0) in .text
text = next(s for s in secs if s[0]=='.text')
t_va, t_foff, t_size = text[1], text[3], text[4]
blob = exe_b[t_foff:t_foff+t_size]
pat = bytes.fromhex('68f0467b00')
push_off=[]; pos=0
while True:
    k = blob.find(pat,pos)
    if k<0: break
    push_off.append(k); pos=k+1
push_vas=[t_va+k for k in push_off]
ck('B_two_push_sites', len(push_vas)==2, ','.join(hex(v) for v in push_vas))
ck('B_push_7704aa_present', 0x7704aa in push_vas)
# decode 64 bytes from each push through following call, verify direct call to 0x40afd0
B_rows=[]
for va in push_vas:
    nm, off = map_va(va, 64)
    ck('B_map_'+hex(va), nm=='.text')
    insns = list(md.disasm(exe_b[off:off+64], va))
    seq=[(hex(i.address), i.mnemonic, i.op_str) for i in insns[:12]]
    calls=[i for i in insns[:12] if i.mnemonic=='call' and i.op_str.startswith('0x') and int(i.op_str,16)==0x40afd0]
    ck('B_call_40afd0_'+hex(va), len(calls)>=1, str(seq[:10]))
    B_rows.append((hex(va), seq, len(calls)))
# xref counts for consumer 0x40afd0 and fake 0x40afd1 from exact operand text (lite stream, bounded chunks)
for target,label in [(0x40afd0,'consumer'),(0x40afd1,'fake')]:
    hits=0
    for base in range(t_va, t_va+t_size, 0x10000):
        n=min(0x10000, t_va+t_size-base)
        nm,off=map_va(base,n)
        if off is None: continue
        for i in md.disasm_lite(exe_b[off:off+n], base):
            if i[2]=='call' and i[3].startswith('0x') and int(i[3],16)==target:
                hits+=1
    if label=='consumer':
        ck('B_xref_consumer_text_count_7', hits==7, 'lead .text capstone-lite call-0x40afd0 count='+str(hits)+'; raw E8 scan finds 11')
    # raw E8 rel32 scan across all sections: byte-exact direct calls to 0x40afd0
    e8=[]
    for nm, va0, vsize, foff, fsize in secs:
        dat = exe_b[foff:foff+fsize]
        for k in range(len(dat)-4):
            if dat[k]==0xE8:
                tgt = va0+k+5+struct.unpack_from('<i', dat, k+1)[0]
                if tgt==0x40afd0:
                    e8.append((nm, hex(va0+k)))
    ck('B_raw_e8_calls_11', len(e8)==11, ','.join(x[1] for x in e8))
    ck('B_raw_e8_includes_both_push_sites', all(any(x[1]==hex(v+9) for x in e8) for v in push_vas))

# ---- syms: crosscheck no exact vfunc/vtable resolution for these VAs ----
sym_all = json.dumps(sym)
for va in ['0077b8ad','0077c9b6','0077cec6','77b8a0','77c9a0','77ceb0','40afd0','7b46f0']:
    ck('sym_no_exact_'+va, ('"'+va+'"') not in sym_all and ('0x'+va) not in sym_all.lower())

lines=[]
lines.append('R368 INDEPENDENT LEAD RECOMPUTE (reads original PE + prior JSON only)')
lines.append('exe='+exe_sha+' sym='+sym_sha+' prior='+prior_sha)
lines.append('cardA_typed_prior_sha='+'9f1cf6a2f79175bf6c0def5a399211aa6cc8f744cdb31'+' (malformed; discarded, actual hash pinned above)')
lines.append('--- Card A ---')
for r in A_rows: lines.append('site=%s start=%s end=%s insns=%d calls=%s pushvals=%s thunk_hits=%s'%r)
lines.append('--- Card B ---')
for r in B_rows:
    lines.append('push=%s calls_to_40afd0=%d'%(r[0],r[2]))
    for x in r[1]: lines.append('  '+' '.join(x))
lines.append('--- CHECKS ---')
for name,ok,det in checks:
    lines.append(('PASS' if ok else 'FAIL')+' '+name+(' | '+det if det else ''))
npass=sum(1 for _,o,_ in checks if o)
lines.append('TOTAL %d/%d PASS'%(npass,len(checks)))
OUT.write_text('\n'.join(lines)+'\n')
print('\n'.join(lines[-60:]))
sys.exit(0 if npass==len(checks) else 2)
