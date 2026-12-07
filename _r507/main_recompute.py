import hashlib, json, struct, os
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
A = json.load(open(ROOT / '_r507/cardA/evidence.json'))
B = json.load(open(ROOT / '_r507/cardB/evidence.json'))

checks = []
def chk(name, ok, measured, claimed, detail=''):
    checks.append(dict(name=name, **{'pass': bool(ok)}, measured=measured, claimed=claimed, detail=detail))

data = EXE.read_bytes()
sha = hashlib.sha256(data).hexdigest()
chk('exe_sha256', sha == A['source_binary']['sha256'] == B['meta']['sha256'], sha, A['source_binary']['sha256'])
chk('exe_size', len(data) == A['source_binary']['size'] == B['meta']['size'], len(data), A['source_binary']['size'])

IB = 0x400000
secs = []
peoff = struct.unpack_from('<I', data, 0x3c)[0]
nsec = struct.unpack_from('<H', data, peoff + 6)[0]
optsz = struct.unpack_from('<H', data, peoff + 20)[0]
shoff = peoff + 24 + optsz
for i in range(nsec):
    o = shoff + 40 * i
    name = data[o:o+8].rstrip(b'\0').decode()
    vs, va, rs, rp = struct.unpack_from('<IIII', data, o+8)
    secs.append((name, va, rs, rp))
text = next(s for s in secs if s[0] == '.text')
TVA, TRS, TRP = text[1], text[2], text[3]

def va2off(va):
    rva = va - IB
    for name, sva, rs, rp in secs:
        if sva <= rva < sva + max(rs, 0x1000):
            return rp + (rva - sva)
    return None

def bytes_at(va, n):
    o = va2off(va)
    return data[o:o+n] if o is not None else b''

# Anchors (raw bytes, independent of capstone)
anchor_expect = {
    0x7c8e17: A['anchors']['0x7c8e17']['bytes_16'],
    0x7c9442: A['anchors']['0x7c9442']['bytes_16'],
    0x7c946e: A['anchors']['0x7c946e']['bytes_16'],
    0x7cd9f5: A['anchors']['0x7cd9f5']['bytes_16'],
    0x7cfb13: A['anchors']['0x7cfb13']['bytes_16'],
    0x7cda56: A['anchors']['0x7cda56']['bytes_16'],
    0x69e740: A['anchors']['0x69e740']['bytes_16'],
    0x69e7c8: A['anchors']['0x69e7c8']['bytes_16'],
    0x69e7e0: A['anchors']['0x69e7e0']['bytes_16'],
    0x4aef7c: A['anchors']['0x4aef7c']['bytes_16'],
}
for va, hexs in anchor_expect.items():
    got = bytes_at(va, 16).hex()
    chk(f'anchor_{va:x}', got == hexs, got, hexs)

# Negative controls: shifted anchors must not equal expected, deadbeef absent in .text
for va, hexs in list(anchor_expect.items())[:8]:
    exp = bytes.fromhex(hexs)
    b1 = bytes_at(va+1, len(exp)-1)
    b2 = bytes_at(va+2, len(exp)-2)
    chk(f'neg_anchor_{va:x}_plus1', b1 != exp[:-1], b1.hex(), exp[:-1].hex())
    chk(f'neg_anchor_{va:x}_plus2', b2 != exp[:-2], b2.hex(), exp[:-2].hex())
textbytes = data[TRP:TRP+TRS]
chk('neg_deadbeef_literal', b'\xde\xad\xbe\xef' not in textbytes, textbytes.count(b'\xde\xad\xbe\xef'), 0)

# Raw byte-pattern E8 rel32 inbound counts (independent of disassembly)
def raw_e8_inbound(target):
    hits = []
    for i in range(len(textbytes) - 4):
        if textbytes[i] == 0xe8:
            rel = struct.unpack_from('<i', textbytes, i+1)[0]
            nxt = (TVA + IB) + i + 5
            if nxt + rel == target:
                hits.append((TVA + IB) + i)
    return hits

for t in (0x7cd9f5, 0x7cda56, 0x7cfb13, 0x7c8e17, 0x7c8e18, 0x7c8e19):
    h = raw_e8_inbound(t)
    claimed = A['inbound_e8_raw_counts'][f'0x{t:x}']
    chk(f'raw_e8_inbound_{t:x}', len(h) == claimed, len(h), claimed)
    # lite must be <= raw (lite rejects misaligned instructions)
    lite = len(A['inbound_e8_lite_sites'][f'0x{t:x}'])
    chk(f'lite_le_raw_{t:x}', lite <= len(h), lite, f'<= {len(h)}')

# Mode slot byte pattern counts whole file (independent of section mapping)
pat_correct = bytes.fromhex('fc728800')
pat_wrong = bytes.fromhex('2c738800')
def count_pat(p):
    return sum(1 for i in range(len(data)-len(p)) if data[i:i+len(p)] == p)
cc, cw = count_pat(pat_correct), count_pat(pat_wrong)
chk('mode_8872fc_pattern', cc == B['anchors']['correct_slot']['whole_file_pattern_count'] == B['statistics']['correct_mode_count'], cc, B['statistics']['correct_mode_count'])
chk('mode_88732c_pattern', cw == B['anchors']['wrong_anchor_slot']['whole_file_pattern_count'] == B['statistics']['wrong_mode_count'], cw, B['statistics']['wrong_mode_count'])
chk('mode_pattern_separate', cc != cw, (cc, cw), 'different')

# Mode slots live in .data virtual-only tail (rva 0x4872fc > raw end 0x47e000),
# so VA->file mapping is invalid; card correctly used file-wide byte-pattern counts.
for va, pat, label in [(0x8872fc, pat_correct, '8872fc'), (0x88732c, pat_wrong, '88732c')]:
    rva = va - IB
    in_virtual_tail = 0x487000 <= rva < 0x487000 + 0x367be4
    chk(f'{label}_virtual_only_tail', in_virtual_tail, hex(rva), 'in .data virtual tail')

# Four ecx sites and five ebx sites: anchor bytes presence in card B evidence
nsites = B['statistics']['ecx_site_count'] + B['statistics']['ebx_site_count']
chk('nine_sites_count', nsites == 9 and len(B['nine_sites']) == 9, nsites, 9)
chk('ecx_all_global', B['statistics']['ecx_global_88730c_hits'] == 4, B['statistics']['ecx_global_88730c_hits'], 4)
chk('ebx_no_global', B['statistics']['ebx_global_88730c_hits'] == 0, B['statistics']['ebx_global_88730c_hits'], 0)
chk('vtable_7e2104_5', B['statistics']['vtable_0x7e2104_hits'] == 5, B['statistics']['vtable_0x7e2104_hits'], 5)
chk('vtable_7e2070_5', B['statistics']['vtable_0x7e2070_hits'] == 5, B['statistics']['vtable_0x7e2070_hits'], 5)

# Scheduler 0x6d3d10 raw E8 inbound
sch = raw_e8_inbound(0x6d3d10)
chk('scheduler_e8_inbound', len(sch) == B['statistics']['scheduler_direct_e8_inbound'] == 3, len(sch), 3)

# Hypothesis conclusions (structural, from evidence)
chk('A_h4_mixed', 'H4' in A['hypothesis_final'] and 'H2' in A['hypothesis_final'], A['hypothesis_final'], 'H4 mixed with H2 ruled out')
chk('B_h2_h3', B['statistics']['same_object_family'] is False and 'H2' in B['statistics']['hypothesis'], B['statistics']['hypothesis'][:60], 'H2 primary')

result = dict(
    round=507, recompute_by='lead', exe_sha256=sha,
    checks=checks,
    total=len(checks),
    passed=sum(1 for c in checks if c['pass']),
    failed=[c for c in checks if not c['pass']],
)
out = ROOT / '_r507/main_recompute.json'
out.write_text(json.dumps(result, indent=2, ensure_ascii=False))
print(json.dumps(dict(total=result['total'], passed=result['passed'], failed=result['failed']), indent=2))
