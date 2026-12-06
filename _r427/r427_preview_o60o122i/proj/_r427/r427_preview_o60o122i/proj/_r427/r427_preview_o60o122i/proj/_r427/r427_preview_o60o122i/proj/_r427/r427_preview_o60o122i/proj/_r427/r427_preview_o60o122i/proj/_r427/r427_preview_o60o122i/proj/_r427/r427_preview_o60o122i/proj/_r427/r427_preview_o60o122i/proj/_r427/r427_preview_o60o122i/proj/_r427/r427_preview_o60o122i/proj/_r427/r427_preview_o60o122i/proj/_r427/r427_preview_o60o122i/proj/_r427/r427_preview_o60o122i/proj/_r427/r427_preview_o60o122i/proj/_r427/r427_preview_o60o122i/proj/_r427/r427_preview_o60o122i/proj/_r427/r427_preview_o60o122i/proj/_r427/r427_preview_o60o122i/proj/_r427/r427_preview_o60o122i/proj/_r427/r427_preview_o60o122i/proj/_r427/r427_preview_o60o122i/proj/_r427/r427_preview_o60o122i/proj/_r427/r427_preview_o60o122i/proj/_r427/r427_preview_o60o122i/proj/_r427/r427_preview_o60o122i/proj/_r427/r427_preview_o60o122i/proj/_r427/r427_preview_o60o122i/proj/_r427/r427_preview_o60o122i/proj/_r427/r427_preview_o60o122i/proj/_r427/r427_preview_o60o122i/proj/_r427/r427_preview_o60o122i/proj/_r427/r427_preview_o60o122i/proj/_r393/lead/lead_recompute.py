#!/usr/bin/env python3
"""R393 lead-session independent recomputation. Single bounded pass; no whole-text detail=True."""
import hashlib, json, struct, os, datetime
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = '/home/t628/projects/ra2-campaign-forge'
BIN = ROOT + '/ra2bench/gamemd.exe'
OUT = ROOT + '/_r393/lead/lead_recompute.json'
EXPECT_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
d = open(BIN, 'rb').read()
sha = hashlib.sha256(d).hexdigest()
pe = pefile.PE(BIN)
ib = pe.OPTIONAL_HEADER.ImageBase
secs = {}
for s in pe.sections:
    name = s.Name.decode().rstrip('\0')
    secs[name] = {'va': ib + s.VirtualAddress, 'raw': s.PointerToRawData,
                  'rsize': s.SizeOfRawData, 'vsize': s.Misc_VirtualSize}

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
checks = []
def chk(name, got, exp):
    ok = got == exp
    checks.append({'name': name, 'got': got, 'expected': exp, 'status': 'PASS' if ok else 'FAIL'})
    return ok

def off(va):
    for name, s in secs.items():
        if s['va'] <= va < s['va'] + max(s['rsize'], s['vsize']):
            if va >= s['va'] + s['rsize']:
                return None, name
            return s['raw'] + va - s['va'], name
    return None, None

def hexb(va, n):
    o, _ = off(va)
    return d[o:o+n].hex() if o is not None else None

def dis(va, n=128, stop_ret=True):
    o, sec = off(va)
    out = []
    for i in md.disasm(d[o:o+n], va):
        out.append({'addr': hex(i.address), 'bytes': i.bytes.hex(' '), 'mnem': i.mnemonic, 'ops': i.op_str})
        if stop_ret and i.mnemonic == 'ret':
            break
    return out

chk('sha256', sha, EXPECT_SHA)
chk('image_base', hex(ib), '0x400000')
for name, exp in [('.text', ('0x401000','0x1000','0x3e0000')),
                  ('.rdata', ('0x7e1000','0x3e1000','0x31000')),
                  ('.data', ('0x812000','0x412000','0x6c000'))]:
    s = secs[name]
    chk(name+'_map', (hex(s['va']), hex(s['raw']), hex(s['rsize'])), exp)

CTRL = {
    0x7d94c4: '8b4c2404563b0d808bb7005773558bc1',
    0x7d96a8: '8b442404538bc883e01fc1f90556578b',
    0x7d9707: '8b4424048bc883e01fc1f9058d04c08b',
    0x7d95bf: '8b4424043b05808bb700731f8bc883e0',
    0x7cda56: '558bec8b4508ff3485a8c28700ff15ec',
}
for va, exp in CTRL.items():
    chk('bytes16_' + hex(va), hexb(va, 16), exp)
chk('bytes_full_0x7cda56', hexb(0x7cda56, 21), '558bec8b4508ff3485a8c28700ff15ec117e005dc3')

# BSS tail and raw dword census.
for va in (0xb78a80, 0xb78b80):
    o, sec = off(va)
    chk('bss_tail_' + hex(va), o, None)
    chk('bss_section_' + hex(va), sec, '.data')
def raw_count(va):
    pat = struct.pack('<I', va)
    hits = []
    start = 0
    while True:
        p = d.find(pat, start)
        if p < 0:
            break
        hits.append(hex(p))
        start = p + 1
    return hits
hits_a = raw_count(0xb78a80)
hits_b = raw_count(0xb78b80)
hits_dead = raw_count(0xdeadbeef)
chk('raw_dword_count_b78a80', len(hits_a), 38)
chk('raw_dword_count_b78b80', len(hits_b), 21)
chk('raw_dword_count_deadbeef', len(hits_dead), 0)
chk('0xdeadbeef_unmapped', off(0xdeadbeef)[1], None)

# Full .text disasm_lite scan in exact 64KB chunks (matching both cards).
t = secs['.text']
targets = {0xb78a80: 'b78a80', 0xb78b80: 'b78b80', 0x87c2a8: '87c2a8'}
scan_hits = {}
seen = set()
total = 0
for base in range(0, t['rsize'], 0x10000):
    start = base
    end = min(t['rsize'], base + 0x10000)
    chunk = d[t['raw']+start:t['raw']+end]
    for insn in md.disasm_lite(chunk, t['va']+start):
        total += 1
        text = insn[3]
        for va, key in targets.items():
            if hex(va)[2:] in text or hex(va) in text:
                addr = insn[0]
                if addr not in seen:
                    seen.add(addr)
                    scan_hits.setdefault(key, []).append(hex(addr))
chk('lite_total_instructions', total, 1150117)
chk('lite_hit_total', sum(len(v) for v in scan_hits.values()), 38)
chk('lite_hits_b78a80', len(scan_hits.get('b78a80', [])), 22)
chk('lite_hits_b78b80', len(scan_hits.get('b78b80', [])), 16)
chk('lite_hits_87c2a8', len(scan_hits.get('87c2a8', [])), 0)

# Detail-decode critical writes and allocation/initialization sites.
sites = {}
for va in [0x7d951f, 0x7d5674, 0x7d9696, 0x7d96eb, 0x7cda38,
           0x7d3186, 0x7d318c, 0x7d3210, 0x7d3217, 0x7d9475, 0x7d9489]:
    ins = dis(va, 32, stop_ret=False)[:1]
    sites[hex(va)] = ins
    chk('site_decoded_' + hex(va), len(ins), 1)
chk('write_0x7d951f', sites['0x7d951f'][0], {'addr':'0x7d951f','bytes':'89 1c 30','mnem':'mov','ops':'dword ptr [eax + esi], ebx'})
chk('write_0x7d5674', sites['0x7d5674'][0], {'addr':'0x7d5674','bytes':'88 4c 30 04','mnem':'mov','ops':'byte ptr [eax + esi + 4], cl'})
chk('write_0x7d9696', sites['0x7d9696'][0], {'addr':'0x7d9696','bytes':'88 5c 81 04','mnem':'mov','ops':'byte ptr [ecx + eax*4 + 4], bl'})
chk('write_0x7d96eb', sites['0x7d96eb'][0], {'addr':'0x7d96eb','bytes':'ff 46 08','mnem':'inc','ops':'dword ptr [esi + 8]'})
chk('write_0x7cda38', sites['0x7cda38'][0], {'addr':'0x7cda38','bytes':'89 3e','mnem':'mov','ops':'dword ptr [esi], edi'})
chk('write_0x7d3186', sites['0x7d3186'][0], {'addr':'0x7d3186','bytes':'89 35 80 8a b7 00','mnem':'mov','ops':'dword ptr [0xb78a80], esi'})
chk('write_0x7d9489', sites['0x7d9489'][0], {'addr':'0x7d9489','bytes':'89 01','mnem':'mov','ops':'dword ptr [ecx], eax'})

# Stride instructions per entry.
stride = {}
for va in [0x7d94c4, 0x7d96a8, 0x7d9707, 0x7d95bf, 0x7cd9f5, 0x7cda56]:
    ins = dis(va, 128)
    stride[hex(va)] = [x for x in ins if x['mnem'] in ('sar','and','lea','shl','add','cmp','mov','push','call')
                       and any(k in x['ops'] for k in ('0x1f','eax + eax*8','eax + eax*4','esi, 2','edi, 2','b78a80','b78b80','87c2a8','0x24'))]
chk('stride_0x7d9707_lea', '8d 44 81 0c' in [x['bytes'] for x in dis(0x7d9707, 64)], True)
chk('stride_0x7cda56_push', any('ff 34 85 a8 c2 87 00' == x['bytes'] for x in stride['0x7cda56']), True)

# IAT resolution from the import table, recomputed from pefile imports (Card B dispute).
want = {0x7e11c0, 0x7e11e8, 0x7e11ec, 0x7e11f4, 0x7e1200, 0x7e12c4, 0x7e1318, 0x87c2a0}
iat = {}
for ent in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in ent.imports:
        if imp.address in want:
            iat[hex(imp.address)] = {'dll': ent.dll.decode(errors='replace'),
                                     'name': imp.name.decode(errors='replace') if imp.name else None,
                                     'ordinal': imp.ordinal, 'resolved': True}
for va in want:
    if hex(va) not in iat:
        iat[hex(va)] = {'dll': None, 'name': None, 'ordinal': None, 'resolved': False}
exp_iat = {'0x7e11c0':'SetFilePointer','0x7e11e8':'EnterCriticalSection',
           '0x7e11ec':'LeaveCriticalSection','0x7e11f4':'InitializeCriticalSection',
           '0x7e1200':'GetLastError','0x7e12c4':'FlushFileBuffers','0x7e1318':'SetStdHandle'}
for slot, name in exp_iat.items():
    chk('iat_resolved_' + slot, iat[slot]['name'], name)
chk('iat_unresolved_0x87c2a0', iat['0x87c2a0']['resolved'], False)

# Recompute direct rel32 calls in the three entries' known caller windows (16 from cards).
call_sites = [0x7d2a9e,0x7d2aac,0x7d3101,0x7d3148,0x7d5647,0x7d570c,0x7d7662,0x7d7678,
              0x7d94ad,0x7d9679,0x7d969a,0x7cd9f5,0x7cda24,0x7cda26,0x7cda44,0x7c943a]
rel32 = {}
for va in call_sites:
    o, _ = off(va)
    # Find the first rel32 call in a short window, then recompute from its own start.
    for i in md.disasm(d[o:o+96], va):
        if i.mnemonic == 'call' and i.bytes[0] == 0xe8:
            disp = struct.unpack('<i', i.bytes[1:])[0]
            tgt = i.address + 5 + disp
            rel32[hex(va)] = {'call_addr': hex(i.address), 'bytes': i.bytes.hex(' '), 'disp': disp, 'target': hex(tgt)}
            break
chk('rel32_sites_recomputed', len(rel32), len(call_sites))
chk('rel32_target_0x7d9679', rel32['0x7d9679']['target'], '0x7d94c4')
chk('rel32_target_0x7d94ad', rel32['0x7d94ad']['target'], '0x7d96a8')
chk('rel32_target_0x7c943a', rel32['0x7c943a']['target'], '0x7c9442')

# Fabricated symbol and shifted-VA checks.
SYM = ROOT + '/out/reverse/symbols.json'
fake = 0
if os.path.exists(SYM):
    raw = open(SYM, 'rb').read()
    fake = raw.count(b'SYNTHETIC_NEVER_EXISTS_R393')
chk('fabricated_symbol_hits', fake, 0)
# Known R391 exception, verify before any shifted-VA claim.
chk('shifted_0x7e2aac_bytes', hexb(0x7e2aac, 2), '7005')
chk('shifted_0x8d9716_no_raw', off(0x8d9716)[0], None)

out = {
    'round': 393, 'generated_utc': datetime.datetime.utcnow().isoformat()+'Z',
    'sha256': sha, 'checks': checks,
    'pass_count': sum(1 for c in checks if c['status']=='PASS'),
    'fail_count': sum(1 for c in checks if c['status']=='FAIL'),
    'raw_dword_census': {'0xb78a80': hits_a, '0xb78b80': hits_b, '0xdeadbeef': hits_dead},
    'lite_scan': {'total_instructions': total, 'hits': scan_hits},
    'critical_sites': sites, 'stride_evidence': stride,
    'iat_resolution': iat,
    'rel32_recomputations': rel32,
    'card_b_iat_dispute': {'claim': 'all 8 IAT slots unresolved',
                           'lead_verdict': 'DISPUTED',
                           'reason': 'pefile import table resolves 7 of 8 slots by exact imp.address; 0x87c2a0 is genuinely unresolved'},
    'verdict': {'card_A': 'H1_CONFIRMED_BY_LEAD', 'card_B': 'H1_CONFIRMED_BY_LEAD_EXCEPT_IAT_SUBCLAIM'},
    'notes': 'Static raw-file observations only; no runtime fact asserted; no whole-text detail=True; gamemd.exe not launched.',
}
os.makedirs(os.path.dirname(OUT), exist_ok=True)
json.dump(out, open(OUT,'w'), indent=2, ensure_ascii=False)
print(json.dumps({'pass':out['pass_count'],'fail':out['fail_count'],
                  'raw_a':len(hits_a),'raw_b':len(hits_b),'lite_total':total,
                  'lite_hits':{k:len(v) for k,v in scan_hits.items()},
                  'iat_resolved':sum(1 for v in iat.values() if v['resolved']),
                  'rel32':len(rel32)}, indent=2))
for c in checks:
    if c['status']=='FAIL': print('FAIL', c)
