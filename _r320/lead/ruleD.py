#!/usr/bin/env python3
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
body = data[text_raw:text_raw+text_vs]
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False

def v2o(va):
    for n,(va0,raw,vs,rs) in secs.items():
        if va0 <= va < va0+vs:
            return raw + (va-va0)
    return None

def dword_hits(tok_vas, section_names):
    out = {}
    for va in tok_vas:
        pat = struct.pack('<I', va)
        hits = []
        for n in section_names:
            v0,raw,vs,rs = secs[n]
            buf = data[raw:raw+rs]
            i = 0
            while True:
                i = buf.find(pat, i)
                if i < 0: break
                hits.append((n, hex(v0+i)))
                i += 1
        out[hex(va)] = hits
    return out

def raw_xrefs(targets):
    out = {hex(t): [] for t in targets}
    for i in range(len(body)-4):
        op = body[i]
        if op not in (0xe8,0xe9): continue
        rel = struct.unpack_from('<i', body, i+1)[0]
        tgt = text_va + i + 5 + rel
        if tgt in targets:
            out[hex(tgt)].append(hex(text_va+i))
    return out

def dis(va, nbytes):
    o = v2o(va)
    return [(hex(i.address), i.size, i.bytes.hex(), i.mnemonic, i.op_str) for i in md.disasm(data[o:o+nbytes], va)]

checks = []
def ck(name, got, want):
    ok = got == want
    checks.append((name, ok, got, want))
    print(('PASS' if ok else 'FAIL'), name, 'got=', got, 'want=', want)

print('=== R320 LEAD RULE D ===')
print('sha256', SHA)
ck('sha256', SHA, '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ck('imagebase', hex(IB), hex(0x400000))
ck('.text VA', hex(text_va), hex(0x401000))
ck('.text raw', hex(text_raw), hex(0x1000))
ck('.text vs', hex(text_vs), hex(0x3df38d))
ck('.text rs', hex(text_rs), hex(0x3e0000))
print('sections', {k:tuple(hex(x) for x in v) for k,v in secs.items()})

# A1: correct little-endian and the erroneous card tokens, all zero
a1 = dword_hits([0x7cf768,0x7cf762,0x7cf769,0x7cf767], ['.text','.rdata','.data'])
for k,v in a1.items(): ck('dword materialization '+k, len(v), 0)
# A2: raw E8/E9 xrefs
xr = raw_xrefs([0x7cf768,0x7cf762,0x7cfe1c,0x7cfe1d])
for k in ('0x7cf768','0x7cf762','0x7cfe1d'): ck('xref '+k, len(xr[k]), 0)
ck('positive xref 0x7cfe1c', xr['0x7cfe1c'], ['0x7cfbdf'])
# A3: 0x87c584 token census and store classification
g = dword_hits([0x87c584,0x87c585], ['.text','.rdata','.data','.rsrc'])
ck('global token hits', [x[1] for x in g['0x87c584']], ['0x7c9475','0x7cf763','0x7cf779','0x7d0f9c','0x7d339d'])
ck('fake global hits', len(g['0x87c585']), 0)
getter = dis(0x7cf762, 8)
setter = dis(0x7cf768, 26)
ck('getter rows', getter, [('0x7cf762',5,'a184c58700','mov','eax, dword ptr [0x87c584]'),('0x7cf767',1,'c3','ret','')])
ck('setter store row', [r for r in setter if r[0]=='0x7cf778'], [('0x7cf778',5,'a384c58700','mov','dword ptr [0x87c584], eax')])
# B1: allocator body calls and ret
alloc = dis(0x7c946e, 78)
calls = [(r[0],r[2],r[4]) for r in alloc if r[3]=='call' and r[2].startswith('e8')]
ck('allocator E8 calls', calls, [('0x7c947e','e872450000','0x7cd9f5'),('0x7c9484','e88a660000','0x7cfb13'),('0x7c948d','e8c4450000','0x7cda56')])
ck('allocator ret', alloc[-1], ('0x7c94bb',1,'c3','ret',''))
ck('allocator calls to 0x7c9442', sum(1 for c in calls if c[2]=='0x7c9442'), 0)
# B2: reverse direction at 0x7c944d
retry = dis(0x7c9442, 40)
ck('retry first row', retry[0], ('0x7c9442',5,'837c2404e0','cmp','dword ptr [esp + 4], -0x20'))
ck('retry call 0x7c946e', [r for r in retry if r[0]=='0x7c944d'], [('0x7c944d',5,'e81c000000','call','0x7c946e')])
# B3: xrefs to 0x7c9442
x9442 = raw_xrefs([0x7c9442])['0x7c9442']
ck('xrefs to 0x7c9442', x9442, ['0x7c8e1d','0x7c943a'])
for site in x9442:
    va = int(site,16)
    rows = dis(va-24, 28)
    ck('push esp+8 at '+site, any(r[3]=='push' and r[4]=='dword ptr [esp + 8]' for r in rows), True)
print('=== SUMMARY ===', sum(1 for _,ok,_,_ in checks if ok), 'PASS', sum(1 for _,ok,_,_ in checks if not ok), 'FAIL')
sys.exit(0 if all(ok for _,ok,_,_ in checks) else 1)
