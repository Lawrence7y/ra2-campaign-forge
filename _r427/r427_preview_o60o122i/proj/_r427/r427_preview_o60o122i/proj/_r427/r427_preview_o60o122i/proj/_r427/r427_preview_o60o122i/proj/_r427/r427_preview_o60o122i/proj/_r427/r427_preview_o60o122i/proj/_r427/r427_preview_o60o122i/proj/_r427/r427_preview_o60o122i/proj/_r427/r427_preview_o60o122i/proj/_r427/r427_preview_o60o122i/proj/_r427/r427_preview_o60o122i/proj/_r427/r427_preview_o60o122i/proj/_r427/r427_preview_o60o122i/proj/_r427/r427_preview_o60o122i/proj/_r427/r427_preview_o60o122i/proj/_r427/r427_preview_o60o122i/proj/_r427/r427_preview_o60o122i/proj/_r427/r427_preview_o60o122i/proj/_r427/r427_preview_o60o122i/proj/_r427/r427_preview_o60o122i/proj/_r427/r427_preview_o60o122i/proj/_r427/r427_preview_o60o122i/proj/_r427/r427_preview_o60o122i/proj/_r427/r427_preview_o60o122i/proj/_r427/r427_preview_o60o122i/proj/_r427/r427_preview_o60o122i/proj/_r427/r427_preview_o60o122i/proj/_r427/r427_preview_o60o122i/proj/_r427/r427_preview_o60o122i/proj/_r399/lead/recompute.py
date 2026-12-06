import hashlib, json, re, struct
from collections import Counter
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

root = Path('/home/t628/projects/ra2-campaign-forge')
data = (root / 'ra2bench/gamemd.exe').read_bytes()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(data=data, fast_load=True)
img = int(pe.OPTIONAL_HEADER.ImageBase)
secs = {}
for s in pe.sections:
    nm = s.Name.decode('latin1').rstrip('\0')
    secs[nm] = (int(s.VirtualAddress) + img, int(s.Misc_VirtualSize),
                int(s.PointerToRawData), int(s.SizeOfRawData))

def va_to_off(va):
    va = int(va, 0) if isinstance(va, str) and va.lower().startswith('0x') else int(va)
    for nm, (vaddr, vsize, raw, rsize) in secs.items():
        if vaddr <= va < vaddr + max(vsize, rsize):
            d = va - vaddr
            return raw + d if d < rsize else None
    return None

def read(va, n):
    o = va_to_off(va)
    return data[o:o+n] if o is not None else b''

def insn_len(va):
    o = va_to_off(va)
    if o is None:
        return None
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.skipdata = True
    for ins in md.disasm(data[o:o+16], va, count=1):
        return ins.size
    return None

tests = []
def ck(name, cond, detail=''):
    tests.append({'name': name, 'pass': bool(cond), 'detail': str(detail)})

ck('sha256', sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha)
ck('imagebase', img == 0x400000, hex(img))
ck('sections', secs['.text'][0] == 0x401000 and secs['.text'][2] == 0x1000
   and secs['.text'][3] == 0x3e0000 and secs['.data'][0] == 0x812000
   and secs['.data'][2] == 0x412000 and secs['.data'][3] == 0x6c000,
   str({k: [hex(v[0]), hex(v[2]), v[3]] for k, v in secs.items()}))

W, T = 0x7c9430, 0x7d06e8
ck('wrapper_anchor', read(W, 14) == bytes.fromhex('ff35c482b700ff742408e8030000'), read(W,14).hex())
ck('thunk_anchor', read(T, 15) == bytes.fromhex('a1c882b70085c0740fff742404ffd0'), read(T,15).hex())
ck('wrapper_ne_thunk', W != T, '')

tva, tvs, traw, trsize = secs['.text']
text = data[traw:traw+trsize]
hits = []
for i in range(len(text)-4):
    if text[i] == 0xe8 and tva + i + 5 + struct.unpack_from('<i', text, i+1)[0] == W:
        hits.append(tva + i)
ck('raw_e8_count_54', len(hits) == 54, len(hits))

seeds = {}
start = tva
while start < tva + trsize:
    end = min(start + 0x10000, tva + trsize)
    off = traw + (start - tva)
    ml = Cs(CS_ARCH_X86, CS_MODE_32)
    ml.skipdata = True
    for ins in ml.disasm_lite(data[off:off+(end-start+32)], start):
        if isinstance(ins[0], int):
            seeds[ins[0]] = ins[0] - (ins[1] if isinstance(ins[1], int) else 1)
    start = end

verified = []
for a in hits:
    s = seeds.get(a)
    if s is None:
        continue
    o = va_to_off(a)
    if o is None:
        continue
    md2 = Cs(CS_ARCH_X86, CS_MODE_32)
    md2.skipdata = True
    md2.detail = True
    for ins in md2.disasm(data[o:o+8], a, count=2):
        if ins.address == a:
            if ins.mnemonic == 'call' and ins.op_str == hex(W):
                verified.append(a)
            break
ck('verified_54', len(verified) == 54 and verified == hits, len(verified))

a_res = json.loads((root / '_r399/carda/result.json').read_text())
cl = Counter(c['source_class'] for c in a_res['callers'])
ck('cardA_histogram', dict(cl) == {'register':34,'immediate':18,'caller_stack_slot':1,'global_load':1}, str(dict(cl)))
ck('cardA_sites_subset', set(int(c['site'],16) for c in a_res['callers']) == set(verified), '')
src_ok = 0
for c in a_res['callers']:
    si = c['source_instr']
    va = int(si['addr'], 16)
    b = bytes.fromhex(si['bytes'])
    if read(va, len(b)) == b and insn_len(va) == len(b):
        src_ok += 1
ck('cardA_source_bytes', src_ok == 54, src_ok)
ck('no_dword_pointer_to_wrapper', struct.pack('<I', W) not in text, '')

b_res = json.loads((root / '_r399/cardb/result.json').read_text())
bc = {}
for k, v in b_res['exact_bytes'].items():
    exp = v['expected']
    bc[k] = (v.get('expected') == v.get('actual')
             and read(int(k,16), len(bytes.fromhex(exp))) == bytes.fromhex(exp))
ck('cardB_exact_bytes', all(bc.values()), str(bc))

andhits = [tva + i for i in range(len(text)-2) if text[i:i+3] == b'\x83\xe6\xf0']
ck('and_hits_5', andhits == [0x7c94a7,0x7cffe5,0x7d0fee,0x7d1040,0x7d3391], [hex(x) for x in andhits])
for va, ex in [(0x7d103d,'83c60f'),(0x7d1040,'83e6f0'),(0x7d338e,'83c60f'),(0x7d3391,'83e6f0')]:
    ck('site_'+hex(va), read(va, len(ex)//2).hex() == ex, read(va, len(ex)//2).hex())

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.skipdata = True
md.detail = False
for va in [0x7d1040, 0x7d3391]:
    st = va - 0x20
    o = va_to_off(st)
    dec = []
    for ins in md.disasm(data[o:o+0x100], st):
        if va <= ins.address < va + 0x80:
            dec.append((ins.address, ins.mnemonic, ins.op_str))
    mem = [x for x in dec if '[' in x[2] and re.search(r'\besi\b', x[2])]
    pushes = [x for x in dec if x[1] == 'push' and x[2].strip() == 'esi']
    cmps = [x for x in dec if x[1] == 'cmp' and x[2].startswith('esi,')]
    before_and = [x for x in dec if x[0] < va]
    mem_after = [x for x in before_and if x[0] >= va - 0x20 and '[' in x[2] and re.search(r'\besi\b', x[2])]
    ck('B_no_mem_esi_after_'+hex(va), not mem_after, str(mem_after[:3]))
    ck('B_esi_use_'+hex(va), bool(pushes or cmps), 'push='+str(pushes[:3])+' cmp='+str(cmps[:3]))

sym = (root / 'out/reverse/symbols.json').read_text(errors='ignore')
for tok in ['7c9430','7c9442','7d06e8','b782c4','7d1040','7d3391','7d103d','7d338e','ZZZ_NO_SUCH_399_A','ZZZ_NO_SUCH_399_B']:
    ck('sym_'+tok, sym.count(tok) == 0, sym.count(tok))

ck('cardA_verdict_H2', a_res['verdict']['hypothesis'] == 'H2', '')
ck('cardB_verdict_H1', b_res['verdict'] == 'H1', '')
passed = sum(t['pass'] for t in tests)
out = {'date':'2026-12-06','round':399,'sha256':sha,'imagebase':hex(img),
       'sections':{k:[hex(v[0]),v[1],hex(v[2]),v[3]] for k,v in secs.items()},
       'raw_e8_to_wrapper':len(hits),'verified_e8_to_wrapper':len(verified),
       'cardA_class_histogram':dict(cl),'cardA_source_bytes_ok':src_ok,
       'and_hits':[hex(x) for x in andhits],'cardB_exact_bytes_ok':all(bc.values()),
       'cardA_verdict':'H2','cardB_verdict':'H1','tests':tests,
       'passed':passed,'total':len(tests),'all_pass':passed == len(tests)}
(root / '_r399/lead/lead_final_recompute.json').write_text(json.dumps(out, ensure_ascii=False, indent=2) + '\n')
print(json.dumps({k:v for k,v in out.items() if k != 'tests'}, ensure_ascii=False, indent=2))
print('FAILED:', [t for t in tests if not t['pass']])
