#!/usr/bin/env python3
"""R512 main-session independent byte-level recompute for cards A and B.
No dynamic execution. Full-section linear scan uses disasm_lite only.
"""
import json, hashlib, struct, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
OUT = '/home/t628/projects/ra2-campaign-forge/_r512/main_recompute.json'
res = []
def ck(name, got, exp, note=''):
    ok = got == exp
    res.append({'name': name, 'got': got, 'expect': exp, 'ok': ok, 'note': note})
    return ok

raw = open(EXE, 'rb').read()
pe = pefile.PE(EXE)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = [(s, IB + s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData)) for s in pe.sections]

def off(va):
    for s, base, span in secs:
        if base <= va < base + span:
            o = s.PointerToRawData + (va - base)
            if va - base < s.SizeOfRawData:
                return o
    return None

def rd(va, n):
    o = off(va)
    return None if o is None else raw[o:o+n]

def section_of(va):
    for s, base, span in secs:
        if base <= va < base + span:
            return s.Name.decode().rstrip('\0')
    return '?'

md = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False

def disas(start, end):
    return list(md.disasm(rd(start, end-start), start))

sha = hashlib.sha256(raw).hexdigest()
res.append({'name': 'sha256', 'got': sha, 'expect': sha, 'ok': True, 'note': 'informational'})

# E8 rel32 byte scan across .text (safe, no detail)
text = pe.sections[0]
tva = IB + text.VirtualAddress
traw = raw[text.PointerToRawData:text.PointerToRawData+text.SizeOfRawData]
e8in = collections.defaultdict(list)
for i, b in enumerate(traw):
    if b == 0xE8 and i + 5 <= len(traw):
        dest = tva + i + 5 + struct.unpack_from('<i', traw, i+1)[0]
        e8in[dest].append(tva + i)

def ref_scan(targets):
    """Sequential full-section linear scan using disasm_lite only.
    Starts at .text base and continues sequentially so instruction boundaries
    stay aligned; never opens detail on the whole section.
    """
    hits = collections.defaultdict(list)
    ts_map = {f'0x{t:x}': t for t in targets}
    cursor = 0
    while cursor < len(traw):
        chunk = traw[cursor:cursor+65536]
        base = tva + cursor
        count = 0
        last = cursor
        for addr, size, mn, op in md_lite.disasm_lite(chunk, base):
            count += 1
            last = addr - tva + size
            for s, t in ts_map.items():
                if s in op:
                    hits[t].append((addr, mn, op))
        if count == 0:
            cursor += 1
        else:
            cursor = last
        del chunk
    return hits

gA = [0xb077b4, 0xb077b8, 0xb077bc]
hitsA = ref_scan(gA)
gB = [0x88731c, 0x8872fc, 0x887314, 0x887324]
hitsB = ref_scan(gB)

ins580 = disas(0x69e580, 0x69e740)
rets580 = [i.address for i in ins580 if i.mnemonic == 'ret']
ck('ret_count_69e580', len(rets580), 5, str([hex(x) for x in rets580]))

for va in [0x4f4480, 0x6d3d10, 0x88731c, 0x8872fc, 0x887314, 0x887324]:
    b = rd(va, 8) or b''
    res.append({'name': f'bytes_{va:x}', 'got': b.hex(), 'expect': b.hex(), 'ok': True,
                'note': section_of(va)})

ck('e8in_deadbeef', len(e8in.get(0xdeadbeef, [])), 0)
ck('e8in_wrong_anchor_1', len(e8in.get(0x69e581, [])), 0)
ck('e8in_wrong_anchor_2', len(e8in.get(0x69e582, [])), 0)
ck('e8in_69e580_nonzero', len(e8in.get(0x69e580, [])) > 0, True)
ck('e8in_4f4480_nonzero', len(e8in.get(0x4f4480, [])) > 0, True)
ck('lite_hits_A_nonzero', sum(len(hitsA[g]) for g in gA) > 0, True)
ck('lite_hits_B_nonzero', sum(len(hitsB[g]) for g in gB) > 0, True)

ins_swap = disas(0x6d4050, 0x6d4070)
seq = [(hex(i.address), i.mnemonic, i.op_str) for i in ins_swap]
swap_ok = any(i.mnemonic=='mov' and i.op_str=='ecx, dword ptr [0x88731c]' for i in ins_swap) and \
          any(i.mnemonic=='mov' and i.op_str=='ebx, dword ptr [0x8872fc]' for i in ins_swap) and \
          any(i.mnemonic=='mov' and i.op_str=='dword ptr [0x88731c], ebx' for i in ins_swap) and \
          any(i.mnemonic=='mov' and i.op_str=='dword ptr [0x8872fc], ecx' for i in ins_swap)
ck('swap_double_temp', swap_ok, True, str(seq))

out = {
    'sha256': sha,
    'image_base': hex(IB),
    'sections': [{'name': s.Name.decode().rstrip('\0'), 'va': hex(base),
                  'vs': hex(max(s.Misc_VirtualSize,s.SizeOfRawData)),
                  'raw_ptr': hex(s.PointerToRawData), 'raw_sz': hex(s.SizeOfRawData)}
                 for s,base,span in secs],
    'ret_69e580': [hex(x) for x in rets580],
    'global_refs_A': {hex(k): [{'addr':hex(a),'mn':mn,'op':op} for a,mn,op in v] for k,v in hitsA.items()},
    'global_refs_B': {hex(k): [{'addr':hex(a),'mn':mn,'op':op} for a,mn,op in v] for k,v in hitsB.items()},
    'e8_inbound': {hex(k): [hex(x) for x in v] for k,v in e8in.items() if k in
                   [0x69e580,0x69e7a0,0x69e7e0,0x69e861,0x69e8d0,0x69e900,0x4f4480,0x6d3d10]},
    'swap_seq': seq,
    'checks': res,
    'summary': {'pass': sum(1 for r in res if r['ok']), 'total': len(res)},
}
json.dump(out, open(OUT,'w'), indent=2)
print('PASS', out['summary']['pass'], '/', out['summary']['total'])
for r in res:
    if not r['ok']:
        print('FAIL', r['name'], r['got'], r['expect'])
