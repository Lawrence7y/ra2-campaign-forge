#!/usr/bin/env python3
"""R462 rule-D independent recompute of both cards' key claims. One batched command."""
import hashlib, struct, sys, subprocess, time
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
data = (ROOT/'ra2bench/gamemd.exe').read_bytes()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(data=data, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
sec = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text')
va0 = ib + sec.VirtualAddress
raw0 = sec.PointerToRawData
size = sec.SizeOfRawData

def rd(va, n):
    return data[raw0 + va - va0 : raw0 + va - va0 + n]

def scan_e8(target):
    hits = []
    for off in range(size - 5):
        if data[raw0 + off] != 0xE8:
            continue
        rel = struct.unpack('<i', data[raw0+off+1 : raw0+off+5])[0]
        va = va0 + off
        if va + 5 + rel == target:
            hits.append(va)
    return hits

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def disasm_window(va_start, nbytes):
    out = []
    for ins in md.disasm(rd(va_start, nbytes), va_start):
        out.append((ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    return out

result = {
    'sha': sha, 'sha_ok': sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'len': len(data), 'imagebase': hex(ib),
    'text': {'va': hex(va0), 'end_va': hex(va0+size-1), 'raw': hex(raw0), 'size': hex(size)},
    'sites': {},
    'crossref': {},
    'controls': {},
    'verdict_checks': {},
}

# --- per-site verification ---
SITES = {'0x7CC8DA': 0x7CC8DA, '0x7CE014': 0x7CE014}
entry_bytes = bytes.fromhex('558bec57568b750c8b4d108b7d088bc1')
for label, va in SITES.items():
    bb = rd(va, 5)
    rel = struct.unpack('<i', bb[1:5])[0]
    tgt = va + 5 + rel
    pre_ins = disasm_window(va - 0x60, 0x60)
    post_ins = disasm_window(va, 0x40 + 5)
    # three pushes immediately before call: last 3 push instructions in pre-window
    pushes = [(hex(a), b, m, o) for (a, b, m, o) in pre_ins if m == 'push']
    pushes_tail = pushes[-3:] if len(pushes) >= 3 else pushes
    # post-call writes up to add esp,0xC inclusive
    post_writes = [(hex(a), b, m, o) for (a, b, m, o) in post_ins
                   if any(k in o for k in ('[')) and m in ('mov','sub','add','and','or','xor')]
    result['sites'][label] = {
        'call_bytes': bb.hex(), 'rel32': hex(rel), 'computed_target': hex(tgt),
        'target_ok': tgt == 0x7D0A20,
        'immediate_post': [(hex(a), b, m, o) for (a, b, m, o) in post_ins[:5]],
        'pre_pushes_all_count': len(pushes),
        'three_pushes_before_call': pushes_tail,
        'post_memory_writes': post_writes[:20],
        'sig_sub_esi4_edi': any(m == 'sub' and '[esi + 4]' in o and 'edi' in o for (a,b,m,o) in post_ins),
        'sig_add_esi_edi': any(m == 'add' and o.strip() == 'dword ptr [esi], edi' for (a,b,m,o) in post_ins),
        'writes_esi_bracket': any('[' in o and 'esi]' in o.replace(' + ','+').replace('+-','-') and m in ('mov','sub','add') for (a,b,m,o) in post_ins),
        'writes_ebp8': any('[ebp + 8]' in o and m in ('mov','sub','add') for (a,b,m,o) in post_ins),
        'entry_anchor_count_all': data.count(entry_bytes),
        'entry_bytes_at_target': rd(0x7D0A20, len(entry_bytes)).hex(),
    }

# --- cross-ref 11 ---
hits = scan_e8(0x7D0A20)
result['crossref']['bare_hits_count'] = len(hits)
result['crossref']['bare_hits'] = [hex(x) for x in hits]
result['crossref']['site_membership'] = {k: (int(k,16) in hits) for k in SITES}

# per-hit instruction boundary verification (decode from max(va-16) up to va+5, see if any insn lands exactly on va)
def boundary_ok(va):
    start = va - 16
    for ins in md.disasm(rd(start, 22), start):
        if ins.address == va and ins.mnemonic == 'call' and ins.size == 5:
            return True
    return False
result['crossref']['boundary_verified'] = {hex(v): boundary_ok(v) for v in hits}
result['crossref']['all_boundary_ok'] = all(result['crossref']['boundary_verified'].values())

# add esp,0xC in next 16 bytes after call
cleanup = {}
for va in hits:
    ws = disasm_window(va + 5, 16)
    cleanup[hex(va)] = any(m == 'add' and o == 'esp, 0xc' for (a,b,m,o) in ws)
result['crossref']['add_esp_c_post_16'] = cleanup
result['crossref']['add_esp_c_count'] = sum(cleanup.values())

# --- controls ---
for anchor, label in [(0x7D0A21, 'wrong'), (0x7D0A22, 'random')]:
    result['controls'][f'{label}_anchor_bare'] = scan_e8(anchor)
    result['controls'][f'{label}_anchor_aligned'] = sum(1 for v in scan_e8(anchor) if boundary_ok(v))
result['controls']['deadbeef'] = data.count(b'\xde\xad\xbe\xef')
for seq in ('e841410000', 'e8072a0000'):
    result['controls'][seq] = data.count(bytes.fromhex(seq))
result['controls']['entry_anchor'] = data.count(entry_bytes)

# --- verdict logic: H1 requires cursor signature at both sites ---
h1_ok = all(result['sites'][k]['sig_sub_esi4_edi'] and result['sites'][k]['sig_add_esi_edi'] for k in SITES)
result['verdict_checks']['h1_cursor_signature_both'] = h1_ok
result['verdict_checks']['verdict'] = 'H2' if not h1_ok else 'H1'

print(repr(result))
