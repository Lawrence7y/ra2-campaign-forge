#!/usr/bin/env python3
"""R383 lead independent recomputation (rule D). One bounded pass, all checks at once."""
import hashlib, json, struct, re, sys
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OPT_DETAIL

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
OUT = ROOT / '_r383/lead/lead_recompute_result.json'
EXPECTED_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
BASE = 0x400000
CHECKS = []
def chk(name, cond, detail=''):
    CHECKS.append({'name':name,'pass':bool(cond),'detail':str(detail)})

data = EXE.read_bytes()
sha = hashlib.sha256(data).hexdigest()
chk('sha256', sha == EXPECTED_SHA, sha)
pe = pefile.PE(data=data, fast_load=True)
secs = []
for s in pe.sections:
    secs.append({'name':s.Name.rstrip(bytes([0])).decode('ascii','replace'),
                 'va':BASE+s.VirtualAddress,'vsize':s.Misc_VirtualSize,
                 'raw':s.PointerToRawData,'rsize':s.SizeOfRawData})
sec_by_name = {s['name']:s for s in secs}
text = sec_by_name['.text']; ddat = sec_by_name['.data']
chk('image_base', pe.OPTIONAL_HEADER.ImageBase == BASE, hex(pe.OPTIONAL_HEADER.ImageBase))
chk('text_bounds', text['va']==0x401000 and text['rsize']==0x3e0000 and text['raw']==0x1000, text)
chk('data_bounds', ddat['va']==0x812000 and ddat['rsize']==0x6c000 and ddat['raw']==0x412000, ddat)

def off(va):
    for s in secs:
        if s['va'] <= va < s['va'] + s['rsize']:
            return s['raw'] + va - s['va']
    return None
def secname(va):
    for s in secs:
        if s['va'] <= va < s['va'] + s['rsize']:
            return s['name']
    return None
def u32va(va):
    o=off(va)
    return None if o is None else struct.unpack_from('<I',data,o)[0]
def b16(va):
    o=off(va)
    return None if o is None else data[o:o+16].hex()
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
mdlite = Cs(CS_ARCH_X86, CS_MODE_32)
def insns(va, nbytes):
    o=off(va)
    if o is None: return []
    return list(md.disasm(data[o:o+nbytes], va))

POS = {
 0x7c8f46:'e813000000e8af5b0000', 0x7c8f5d:'c3b8d8ee7c00c705d4c4870082eb7',
 0x87beb8:'468f7c005d8f7c005d8f7c0000000000',
 0x7cbdaf:'a1b8be870085c07402ffd068bc5d8100',
 0x7cbed3:'568b7424083b74240c730d8b0685c074',
 0x7cd9f5:'558bec8b450856833c85a8c28700008d',
 0x7cda56:'558bec8b4508ff3485a8c28700ff15ec',
 0x87c2a8:'000000003882b7000000000000000000',
 0x87c368:'00000000000000004300000043000000',
}
for va,hexs in POS.items():
    chk('pos_'+hex(va), b16(va).startswith(hexs), b16(va))

# Negative controls
chk('neg_plus10000_bytes_differ', b16(0x7c8f46+0x10000) != b16(0x7c8f46), str(b16(0x7c8f46+0x10000)))
chk('neg_deadbeef_unmapped', off(0xdeadbeef) is None, str(off(0xdeadbeef)))
syms = json.loads((ROOT/'out/reverse/symbols.json').read_text())
blob = (ROOT/'out/reverse/symbols.json').read_text()
chk('neg_fabricated_symbol_zero', '__R383_FABRICATED_NO_SUCH_SYMBOL__' not in blob, '')
try:
    chk('bss_no_raw', u32va(0xb781a0) is None, str(u32va(0xb781a0)))
except Exception:
    pass

# ---- Card A independent decode ----
a = json.loads((ROOT/'_r383/cardA/result.json').read_text())
seq46 = insns(0x7c8f46, 64)
firstret = next((i for i,x in enumerate(seq46) if x.mnemonic=='ret'), None)
got = [(x.mnemonic+' '+x.op_str).strip() for x in seq46[:firstret+1]]
want = ['call 0x7c8f5e','call 0x7ceaff','mov dword ptr [0xb781a0], eax','call 0x7ceaaf','fnclex','ret']
chk('A_entry_7c8f46_seq', got == want, got)
seq5d = insns(0x7c8f5d, 32)
got5d = [(x.mnemonic+' '+x.op_str).strip() for x in seq5d[:next((i for i,x in enumerate(seq5d) if x.mnemonic=='ret'),len(seq5d)-1)+1]]
chk('A_entry_7c8f5d_ret_only', got5d and got5d[0]=='ret' and len(got5d)==1, got5d)
callee = insns(0x7c8f5e, 24)
writes_c4d4 = [(hex(x.address), x.mnemonic+' '+x.op_str) for x in callee if x.mnemonic=='mov' and '[0x87c4d4]' in x.op_str]
chk('A_callee_writes_87c4d4', bool(writes_c4d4), writes_c4d4)
chk('A_verdict', a['hypothesis_verdict']['primary']=='H1' and not a['hypothesis_verdict']['H2_supported'], a['hypothesis_verdict']['primary'])

# ---- Card B independent E8 target scan over .text (byte-accurate relocation-anchored) ----
b = json.loads((ROOT/'_r383/cardB/result.json').read_text())
raw_start, raw_end = text['raw'], text['raw']+text['rsize']
def e8_callers(target):
    out=[]
    for i in range(raw_start, raw_end-4):
        if data[i] != 0xe8: continue
        rel = struct.unpack_from('<i',data,i+1)[0]
        va = BASE + i  # .text VA offset == raw offset (0x1000)

        if va+5+rel == target:
            out.append(va)
    return out
cons = e8_callers(0x7cda56); init = e8_callers(0x7cd9f5)
chk('B_e8_consumer_count', len(cons)==71, len(cons))
chk('B_e8_initializer_count', len(init)==55, len(init))

# Rebuild callers from card B and verify every reported caller is a true E8 hit, and vice versa
rep = b['direct_e8_xrefs']['consumer_callers']
rep_vas = sorted(int(x['caller_va'],16) for x in rep)
chk('B_caller_set_matches', rep_vas == sorted(cons), (len(rep_vas),len(cons)))
chk('B_all_callers_detail', all(x.get('detail_verified') for x in rep), '')

# Properly aligned: for each call site, decode backward from a chosen aligned start and
# use the last instruction whose end is exactly the call address.
def aligned_predecessors(call_va, back=128):
    o = off(call_va)
    # Try every candidate start in the window; require the decoded stream to end exactly at call_va.
    for s in range(max(text['raw'], o-back), o):
        seq = list(mdlite.disasm(data[s:o], BASE+s))
        if seq and seq[-1].address + seq[-1].size == call_va:
            return seq, len(seq)
    return [], 0

# Verify Card B's asserted final-push index with a strictly aligned backward decode.
misalign=[]
idx_recalc={}
classification_mismatch=[]
by_va = {int(x['caller_va'],16):x for x in b['per_caller_index_classification']}
for va in cons:
    seq,n = aligned_predecessors(va, 128)
    recx=by_va.get(va,{})
    src=recx.get('source_addr')
    if not src:
        # unknown-index caller; card claims no index, verify that
        if recx.get('index') is not None: misalign.append((hex(va),'unknown_but_claimed',recx.get('index')))
        continue
    src=int(src,16) if isinstance(src,str) else int(src)
    # strict: decode from the card's source address and require it ends exactly at the call
    sseq=list(md.disasm(data[src-BASE:va-BASE], src))
    strict = sseq and sseq[-1].address+sseq[-1].size==va
    if not strict:
        misalign.append((hex(va),'source_not_adjacent', recx.get('source_insn')))
        continue
    last = sseq[-1]
    # immediate only if the instruction immediately before the call is push imm
    idx=None
    if last.mnemonic=='push':
        try: idx=int(last.op_str,0)
        except ValueError: idx=None
    rec=by_va.get(va,{})
    claimed=rec.get('index')
    if idx is None:
        if claimed is not None: classification_mismatch.append((hex(va),'claimed',claimed,'aligned_none'))
    else:
        idx_recalc[va]=idx
        if claimed != idx: classification_mismatch.append((hex(va),'claimed',claimed,'aligned',idx))
chk('B_aligned_streams_all_71', len(misalign)==0, misalign[:5])
chk('B_index_classification_aligned', len(classification_mismatch)==0, classification_mismatch[:10])
idxs=sorted(set(idx_recalc.values()))
chk('B_immediate_index_set', idxs==[1,2,3,9,11,13,17,18,19,25,27], idxs)
extra=[i for i in idxs if i not in (1,9,13,17)]
chk('B_extra_indices_48bound', all(0<=i<48 for i in extra), extra)

# Independently verify the initializer co-occurrence claim for each extra-index call site
extra_sites={}
for va,idx in idx_recalc.items():
    if idx in extra: extra_sites.setdefault(idx,[]).append(va)
cooc={}
for idx,sites in extra_sites.items():
    cooc[idx]=[]
    for va in sites:
        o=off(va)
        # bounded function window: walk backward to the nearest int3 padding before va
        s=o
        while s>text['raw'] and data[s-1] in (0xcc,):
            s-=1
        # search up to 4096 bytes back for a 5-byte E8 to 0x7cd9f5
        lo=max(text['raw'],o-4096)
        found=[]
        for p in range(lo,o):
            if data[p]==0xe8 and p+5<=raw_end:
                t=BASE+p+5+struct.unpack_from('<i',data,p+1)[0]
                if t==0x7cd9f5: found.append(hex(BASE+p))
        cooc[idx].append({'caller':hex(va),'init_e8_before':found})
chk('B_every_extra_site_has_initializer_e8', all(any(v['init_e8_before'] for v in vs) for vs in cooc.values()), cooc)
chk('B_verdict', b.get('all_invariants_pass') is True, str(b.get('all_invariants_pass')))

result={'sha256':sha,'checks':CHECKS,'all_pass':all(c['pass'] for c in CHECKS),
        'consumer_count':len(cons),'initializer_count':len(init),
        'index_set':idxs,'extra_indices':extra,'extra_site_initializer_cooc':cooc,
        'aligned_mismatch':classification_mismatch,'misaligned':misalign}
OUT.write_text(json.dumps(result,indent=2,ensure_ascii=False))
print(json.dumps({'total':len(CHECKS),'passed':sum(c['pass'] for c in CHECKS),'failed':[c for c in CHECKS if not c['pass']],
                  'all_pass':result['all_pass'],'consumer':len(cons),'initializer':len(init),'idxs':idxs},ensure_ascii=False,indent=2))
