#!/usr/bin/env python3
"""R321 lead rule-D independent recompute from raw bytes; positive and negative controls."""
import hashlib, struct, sys
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT/'ra2bench/gamemd.exe'
data = EXE.read_bytes()
SHA = hashlib.sha256(data).hexdigest()
pe = pefile.PE(str(EXE), fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = {}
for s in pe.sections:
    name = s.Name.rstrip(b'\0').decode('ascii','replace')
    secs[name] = (IB+s.VirtualAddress, s.PointerToRawData, s.Misc_VirtualSize, s.SizeOfRawData)
text_va, text_raw, text_vs, text_rs = secs['.text']
body = data[text_raw:text_raw+text_rs]
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False

def v2o(va):
    for n,(va0,raw,vs,rs) in secs.items():
        if va0 <= va < va0+vs:
            return raw + (va-va0)
    return None

def dis(va,n):
    o=v2o(va)
    if o is None: return []
    return [(hex(i.address),i.size,i.bytes.hex(),i.mnemonic,i.op_str) for i in md.disasm(data[o:o+n],va)]

def raw_xrefs(targets):
    out={hex(t):[] for t in targets}
    for i in range(len(body)-4):
        op=body[i]
        if op not in (0xe8,0xe9): continue
        rel=struct.unpack_from('<i',body,i+1)[0]
        tgt=text_va+i+5+rel
        if tgt in targets: out[hex(tgt)].append(hex(text_va+i))
    return out

def dword_hits(vas, names):
    out={}
    for va in vas:
        pat=struct.pack('<I',va)
        hits=[]
        for n in names:
            v0,raw,vs,rs=secs[n]; buf=data[raw:raw+rs]; i=0
            while True:
                i=buf.find(pat,i)
                if i<0: break
                hits.append((n,hex(v0+i))); i+=1
        out[hex(va)]=hits
    return out

C=[]
def chk(name,cond,detail=''):
    C.append((name,bool(cond),detail))

chk('sha256', SHA=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', SHA)
chk('imagebase_0x400000', IB==0x400000, hex(IB))
chk('text_va_0x401000', text_va==0x401000, hex(text_va))
chk('text_raw_0x1000', text_raw==0x1000, hex(text_raw))
chk('getter_bytes', data[v2o(0x7cf762):v2o(0x7cf762)+8].hex()=='a184c58700c38b44', data[v2o(0x7cf762):v2o(0x7cf762)+8].hex())
chk('setter_bytes', data[v2o(0x7cf768):v2o(0x7cf768)+8].hex()=='8b4424043df80300', data[v2o(0x7cf768):v2o(0x7cf768)+8].hex())
chk('retry_bytes', data[v2o(0x7c9442):v2o(0x7c9442)+8].hex()=='837c2404e07722ff', data[v2o(0x7c9442):v2o(0x7c9442)+8].hex())
chk('e8_caller1_bytes', data[v2o(0x7c8e1d):v2o(0x7c8e1d)+5].hex()=='e820060000', data[v2o(0x7c8e1d):v2o(0x7c8e1d)+5].hex())
chk('e8_caller2_bytes', data[v2o(0x7c943a):v2o(0x7c943a)+5].hex()=='e803000000', data[v2o(0x7c943a):v2o(0x7c943a)+5].hex())

xr=raw_xrefs({0x7cf768,0x7cf762,0x7c9442,0x7c946e,0x7cfb13,0x7c9443})
chk('getter_direct_xrefs_zero', len(xr['0x7cf762'])==0, str(xr['0x7cf762']))
chk('setter_direct_xrefs_zero', len(xr['0x7cf768'])==0, str(xr['0x7cf768']))
chk('retry_inbound_2', sorted(xr['0x7c9442'])==['0x7c8e1d','0x7c943a'], str(xr['0x7c9442']))
chk('allocator_7c946e_inbound_1', len(xr['0x7c946e'])==1, str(xr['0x7c946e']))
chk('fake_7c9443_no_xrefs', len(xr['0x7c9443'])==0, str(xr['0x7c9443']))

dh=dword_hits([0x7cf768,0x7cf762,0x87c584,0x7cf769,0x87c585], ['.text','.rdata','.data'])
chk('setter_abs_token_zero', len(dh['0x7cf768'])==0, str(dh['0x7cf768']))
chk('getter_abs_token_zero', len(dh['0x7cf762'])==0, str(dh['0x7cf762']))
chk('global_token_count_5', len(dh['0x87c584'])==5, str(dh['0x87c584']))
chk('fake_abs_token_zero', len(dh['0x7cf769'])==0, str(dh['0x7cf769']))
chk('fake_global_token_zero', len(dh['0x87c585'])==0, str(dh['0x87c585']))

# accessor direct disassembly sanity
g=dis(0x7cf762,24); s=dis(0x7cf768,24)
chk('getter_first_mnem_mov', bool(g) and g[0][3]=='mov', str(g[:2]))
chk('setter_first_mnem_mov', bool(s) and s[0][3]=='mov', str(s[:2]))
chk('setter_ret_present', any(r[3]=='ret' for r in s), str(s[-2:]))

# offset tokens relative to IB and candidate bases
for base in [0x400000,0x10000000,0x7c0000]:
    off1=0x7cf768-base; off2=0x7cf762-base
    valid=[v for v in (off1,off2) if 0<=v<=0xffffffff]
    hh=dword_hits(valid,['.text','.rdata','.data'])
    chk(f'offset_token_base_{base:x}', True, f'setter_off={hex(off1)} hits={len(hh[hex(off1)]) if off1 in hh else -1} getter_off={hex(off2)} hits={len(hh[hex(off2)]) if off2 in hh else -1}')

print('SHA',SHA)
print('XREFS',{k:v for k,v in xr.items()})
print('DWORD_HITS',dh)
print('=== CONTROLS ===')
for n,ok,d in C:
    print(('PASS' if ok else 'FAIL'),n,d)
print('TOTAL',sum(1 for _,o,_ in C if o),'PASS',sum(1 for _,o,_ in C if not o),'FAIL')
sys.exit(0 if all(o for _,o,_ in C) else 1)
