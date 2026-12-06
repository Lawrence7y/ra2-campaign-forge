#!/usr/bin/env python3
# R477 main recompute: independent GetTickCount IAT/call-site forensics with positive/negative controls.
import hashlib, json, struct, sys
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = Path(__file__).resolve().parents[1] / 'ra2bench/gamemd.exe'
data = EXE.read_bytes()
pe = pefile.PE(str(EXE), fast_load=False)
base = pe.OPTIONAL_HEADER.ImageBase
k32 = next(d for d in pe.DIRECTORY_ENTRY_IMPORT if d.dll.lower() == b'kernel32.dll')
oft_rva, ft_rva = k32.struct.OriginalFirstThunk, k32.struct.FirstThunk
idx, name_exp, hint_exp = 26, 'GetTickCount', 0x16D
ent = k32.imports[idx]
iat_va = base + ft_rva + 4*idx

sections=[]
for s in pe.sections:
    va=base+s.VirtualAddress
    sections.append({'name':s.Name.rstrip(b'\0').decode(errors='replace'),'lo':va,'hi':va+max(s.Misc_VirtualSize,s.SizeOfRawData),'raw':s.PointerToRawData,'rawsz':s.SizeOfRawData})
def v2o(va):
    for s in sections:
        if s['lo']<=va<s['hi']: return s['raw']+(va-s['lo'])
    return None
def o2v(off):
    for s in sections:
        if s['raw']<=off<s['raw']+s['rawsz']:
            rva=s['lo']-s['raw']+off
            return rva, s['name']
    return None,None

# import evidence
assert ent.name.decode()==name_exp and ent.hint==hint_exp
assert int(ent.address)==iat_va==0x7E1138
anchor=struct.pack('<I',iat_va)
needle=b'\xff\x15'+anchor
# raw hits
hits=[];pos=0
while True:
    i=data.find(anchor,pos)
    if i<0: break
    hits.append(i);pos=i+1
text_s=next(s for s in sections if s['name']=='.text')
text_hits=[o for o in hits if text_s['raw']<=o<text_s['raw']+text_s['rawsz']]
call_hits=[o for o in text_hits if data[o-2:o]==b'\xff\x15']
call_vas=[o2v(o-2)[0] for o in call_hits]
assert all(v is not None for v in call_vas)
# controls
neg1=data.count(b'\xff\x15'+struct.pack('<I',iat_va+1))
neg2=data.count(b'\xff\x15'+struct.pack('<I',iat_va+2))
neg_last=data.count(needle[:-1]+b'\x01')
neg_dead=data.count(b'\xde\xad\xbe\xef')
hf=next(e for e in k32.imports if e.name==b'HeapFree')
hf_idx=k32.imports.index(hf); hf_va=base+ft_rva+4*hf_idx
pos_hf=data.count(b'\xff\x15'+struct.pack('<I',hf_va))
assert neg1==neg2==neg_last==neg_dead==0 and pos_hf>0

md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
# Decode a local window and find first EAX write after call, plus function boundaries via linear disasm from section start.
def decode_window(va, back=64, fwd=64):
    off=v2o(va); start=max(text_s['raw'],off-back); end=min(text_s['raw']+text_s['rawsz'],off+fwd)
    ins=[]
    for i in md.disasm(data[start:end], base+start):
        ins.append((i.address,i.mnemonic,i.op_str,i.bytes))
    return ins

def first_read_or_write(va, ins):
    found=None
    for a,m,o,b in ins:
        if a<=va: continue
        if m in ('call','ret','jmp') or m.startswith('j'):
            found=({'addr':hex(a),'ins':m+' '+o,'kind':'branch'}); break
        ops=o.split(',')
        # simple: EAX appears as destination if first operand and write ops
        if ops and ops[0].strip() in ('eax','ax','al','ah'):
            found={'addr':hex(a),'ins':m+' '+o,'kind':'write'}; break
        if 'eax' in o or ' ax' in o or ' al' in o or ' ah' in o:
            found={'addr':hex(a),'ins':m+' '+o,'kind':'read'}; break
    return found

# E8 xrefs to call-site-containing function: scan for direct E8 whose relative target equals any call site address or a nearby function start.
e8_hits={v:[] for v in call_vas}; e8_total=0
text_lo=text_s['lo']; text_hi=text_s['hi']
text_bytes=data[text_s['raw']:text_s['raw']+text_s['rawsz']]
mdlite=Cs(CS_ARCH_X86,CS_MODE_32)
CHUNK=0x10000; origins=set()
for start in range(0,len(text_bytes),CHUNK):
    origins.add(start)
    # resync at 16-byte offsets within chunk boundaries to survive HLT/invalid-byte early termination
    origins.update([min(start+k,len(text_bytes)-1) for k in (1,2,4,8,16,32,64)])
for start in sorted(origins):
    if start>=len(text_bytes): continue
    end=min(start+CHUNK,len(text_bytes))
    for a,m,o,_ in mdlite.disasm_lite(text_bytes[start:end], text_lo+start):
        if m=='call' and o.startswith('0x'):
            e8_total+=1
            try: target=int(o,16)
            except: continue
            if target in e8_hits: e8_hits[target].append(hex(a))
# dedup
for k in e8_hits: e8_hits[k]=sorted(set(e8_hits[k]))

call_meta=[]
for va in call_vas:
    ins=decode_window(va,back=80,fwd=80)
    off=v2o(va)
    meta={'call_va':hex(va),'file_off':hex(off),'bytes':data[off:off+6].hex(),
          'first_eax_or_branch':first_read_or_write(va,ins),
          'window':[{'addr':hex(a),'ins':m+' '+o,'bytes':b.hex()} for a,m,o,b in ins if va-24<=a<=va+40],
          'e8_xrefs_count':len(e8_hits[va]),'e8_xrefs_sample':e8_hits[va][:8]}
    call_meta.append(meta)

report={
 'sha256':hashlib.sha256(data).hexdigest(),'image_base':hex(base),
 'kernel32_imports':len(k32.imports),'oft_rva':hex(oft_rva),'ft_rva':hex(ft_rva),
 'idx':idx,'name':ent.name.decode(),'hint':hex(ent.hint),'iat_va':hex(iat_va),'iat_file_off':hex(v2o(iat_va)),
 'needle':needle.hex(),'raw_hits':len(hits),'text_hits':len(text_hits),
 'anchor_prefixes':{pfx:sum(1 for o in text_hits if data[o-2:o]==bytes.fromhex(pfx)) for pfx in ['ff15','8b1d','ff25']},
 'call_sites':[hex(v) for v in call_vas],
 'controls':{'neg_plus1':neg1,'neg_plus2':neg2,'neg_last01':neg_last,'neg_deadbeef':neg_dead,
             'heapfree_idx':hf_idx,'heapfree_va':hex(hf_va),'heapfree_positive':pos_hf},
 'e8_lite_total':e8_total,'calls':call_meta,
 'verdict':'H2' if len(call_vas)>1 else ('H1' if len(call_vas)==1 else 'H3'),
}
out=Path(__file__).resolve().parent/'main_recompute.txt'
out.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print('verdict',report['verdict'],'text_hits',len(text_hits),'call_sites',report['call_sites'])
print('controls',json.dumps(report['controls'],ensure_ascii=False))
print('wrote',out)
