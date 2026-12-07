#!/usr/bin/env python3
# R503 main-session independent recomputation. No backticks in output.
# Cross-checks card A (0x887314 upstream slots) and card B (0x4af277 vtable / ret imm16).
import os, sys, json, hashlib, struct, collections
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
b = open(EXE, 'rb').read()
sha = hashlib.sha256(b).hexdigest()
EXPECT_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
print('PE sha', sha, 'sha_match', sha == EXPECT_SHA, 'size', len(b))
assert sha == EXPECT_SHA
lfanew = struct.unpack_from('<I', b, 0x3c)[0]
imagebase = struct.unpack_from('<I', b, lfanew + 24 + 28)[0]
nsec = struct.unpack_from('<H', b, lfanew + 6)[0]
opt = lfanew + 24
secs = []
for i in range(nsec):
    s = opt + 224 + i * 40
    name = b[s:s+8].rstrip(b'\0').decode()
    vs, va, rs, ptr = struct.unpack_from('<IIII', b, s + 8)
    secs.append((name, va + imagebase, vs, rs, ptr))
print('imagebase', hex(imagebase), 'sections', [(s[0], hex(s[1]), hex(s[2])) for s in secs])
text = next(s for s in secs if s[0] == '.text')
tva, tvs, trs, tptr = text[1], text[2], text[3], text[4]
rdata = next(s for s in secs if s[0] == '.rdata')
rva, rvs = rdata[1], rdata[2]

def va2off(va):
    for name, sva, vs, rs, ptr in secs:
        if sva <= va < sva + vs:
            return ptr + (va - sva)
    return None

def offval(va, n=4):
    o = va2off(va)
    return None if o is None else b[o:o+n]

# ---- anchor checks (card A slots) ----
SLOTS = [0x8872fc, 0x887300, 0x88730c, 0x887310, 0x88731c, 0x887314]
print('=== anchors card A ===')
for s in SLOTS:
    print('slot', hex(s), 'off', hex(va2off(s)), 'bytes', offval(s, 4).hex())
# wrong anchors +1/+2 and deadbeef byte-pattern counts
def count_bytes(pat):
    return sum(1 for i in range(len(b) - len(pat) + 1) if b[i:i+len(pat)] == pat)

def _safe_int(s):
    try:
        return int(s, 16)
    except ValueError:
        return -1

print('=== byte-pattern lens (whole file, different from capstone token match) ===')
slot_pat = {
    0x8872fc: '2c738800', 0x887300: '00738800', 0x88730c: '0c738800',
    0x887310: '10738800', 0x88731c: '1c738800', 0x887314: '14738800',
}
bp = {}
for s, pat in slot_pat.items():
    bp[s] = count_bytes(bytes.fromhex(pat))
    print('BYTE_PATTERN', hex(s), pat, 'count', bp[s])
for pat in ['2d738800', '01738800', '0d738800', '11738800', '1d738800', '15738800', 'deadbeef', 'c23800', 'ff10', '8b01']:
    print('BYTE_PATTERN', pat, 'count', count_bytes(bytes.fromhex(pat)))

# ---- full .text lite scan, 64KB chunks ----
md = Cs(CS_ARCH_X86, CS_MODE_32)
# R501/R502 precedent: default skipdata=False for lite streaming.
# skipdata=True resynchronizes through data bytes and inflates E8 call counts (166 vs 104).
SLOT_SET = set(SLOTS)
slot_tokens = collections.Counter()
e8_to_aed70 = []
insn_count = 0
start, end = tptr, tptr + tvs
CHUNK = 65536
for off in range(start, end, CHUNK):
    chunk = b[off:min(off+CHUNK, end)]
    base_va = tva + (off - tptr)
    for insn in md.disasm_lite(chunk, base_va):
        insn_count += 1
        iaddr, isize, imnem, iops = insn
        for opstr in iops.split(','):
            opstr = opstr.strip()
            for t in SLOT_SET:
                if hex(t).lower() in opstr.lower() or str(t) in opstr:
                    slot_tokens[t] += 1
        # E8 direct call to 0x4aed70: token is 'call 0x4aed70'
        if imnem == 'call' and iops.strip().startswith('0x'):
            try:
                if int(iops.strip(), 16) == 0x4aed70:
                    e8_to_aed70.append(iaddr)
            except ValueError:
                pass
print('=== lite scan ===')
print('insn_count', insn_count, 'chunks', (end - start + CHUNK - 1) // CHUNK)
for s in SLOTS:
    print('lite token hits', hex(s), slot_tokens[s], 'byte_pattern', bp[s], 'match', slot_tokens[s] == bp[s])
print('E8 call to 0x4aed70 lite count', len(e8_to_aed70), 'first10', [hex(x) for x in e8_to_aed70[:10]])

# ---- detail decode at hit addresses: read/write classification for slots ----
md2 = Cs(CS_ARCH_X86, CS_MODE_32)
slot_rw = {s: {'read': 0, 'write': 0, 'other': 0, 'forms': collections.Counter()} for s in SLOTS}
# collect candidate addresses by lite (any slot token)
cand = []
for off in range(start, end, CHUNK):
    chunk = b[off:min(off+CHUNK, end)]
    base_va = tva + (off - tptr)
    for insn in md.disasm_lite(chunk, base_va):
        iaddr, isize, imnem, iops = insn
        toks = []
        for t in SLOT_SET:
            if hex(t).lower() in iops.lower() or str(t) in iops:
                toks.append(t)
        if toks:
            cand.append((iaddr, toks))
seen_addr = set()
slot_writers = {s: [] for s in SLOTS}
slot_readers_after_call = {s: 0 for s in SLOTS}
for addr, toks in cand:
    if addr in seen_addr:
        continue
    seen_addr.add(addr)
    o = va2off(addr)
    if o is None:
        continue
    d = next(md2.disasm(b[o:o+16], addr), None)
    if d is None:
        continue
    mnem = d.mnemonic
    # Byte-anchored lens: classify only unambiguous opcode+disp32 byte patterns.
    # A3/A1/A2 moffs, 89/8b modrm forms are counted separately from the cards' capstone token match.
    for s in set(toks):
        pat = hex(s)
        disp = struct.pack('<I', s)  # e.g. 14 73 88 00
        db = d.bytes
        # write patterns: A3 moffs (a3 DISP), 89/88/8d-modrm-with-reg-dest is complex;
        # use capstone operand text only for clear "dword ptr [0x...], reg" writes.
        ops = d.op_str
        is_write = False
        if mnem == 'mov' and '],' in ops and (pat + '],') in ops:
            is_write = True  # mov dword ptr [0x...], reg  (modrm write) or moffs
        if is_write:
            slot_rw[s]['write'] += 1
            slot_writers[s].append((addr, d.bytes.hex(), mnem, ops))
        else:
            slot_rw[s]['read'] += 1  # remaining referencing instructions read the slot
        slot_rw[s]['forms'][d.bytes.hex()] += 1

print('=== slot read/write (detail) ===')
for s in SLOTS:
    rw = slot_rw[s]
    print(hex(s), 'read', rw['read'], 'write', rw['write'], 'other', rw['other'],
          'total', rw['read']+rw['write']+rw['other'], 'top_forms', rw['forms'].most_common(5))

# host-function inference for writers: nearest preceding ret+prologue (R502 convention)
def host_entry(addr):
    o = va2off(addr)
    if o is None:
        return None
    lo = max(tptr, o - 0x800)
    win = b[lo:o]
    ret_pos = None
    # scan backwards for c3 / c2 imm16 as function boundary
    for i in range(len(win)-1, -1, -1):
        if win[i] == 0xc3 or (win[i] == 0xc2 and i+2 < len(win)):
            ret_pos = lo + i + 1
            break
    if ret_pos is None:
        return None
    # prologue after ret_pos: push ebp; mov ebp,esp (55 8b ec) or 55 8b...
    w2 = b[ret_pos:o+1]
    for j in range(len(w2)-2):
        if w2[j] == 0x55 and w2[j+1] == 0x8b and w2[j+2] == 0xec:
            return tva + (ret_pos + j - tptr)
    # fallback: first 53/55/6a after ret
    for j in range(len(w2)):
        if w2[j] in (0x53, 0x55, 0x57, 0x56):
            return tva + (ret_pos + j - tptr)
    return None

print('=== slot writers host functions ===')
all_hosts = collections.defaultdict(set)
for s in SLOTS:
    hosts = set()
    for addr, byt, mnem, ops in slot_writers[s]:
        h = host_entry(addr)
        if h:
            hosts.add(h)
            all_hosts[h].add(s)
    print(hex(s), 'writers', len(slot_writers[s]), 'hosts', len(hosts), sorted(hex(x) for x in hosts)[:20])
multi = {h: sorted(hex(s) for s in ss) for h, ss in all_hosts.items() if len(ss) >= 2}
print('hosts writing >=2 upstream slots:', len(multi), {hex(h): v for h, v in sorted(multi.items())})

# ---- card B anchors & ret imm16 ----
print('=== anchors card B ===')
for va, exp, n in [(0x4af277, '8b01', 2), (0x4af27b, 'ff10', 2), (0x4af292, 'c23800', 3)]:
    print('VA', hex(va), 'off', hex(va2off(va)), 'bytes', offval(va, n).hex(), 'expect', exp, 'match', offval(va, n).hex() == exp)

# .data layout around 0x8872f0..0x887324
print('=== .data layout 0x8872f0..0x887324 ===')
base = 0x8872f0
o = va2off(base)
for va in range(base, 0x887324, 4):
    print(hex(va), offval(va, 4).hex())

# small-region detail: 0x4aed70..0x4af2a0, find mov [reg],imm32 into .rdata
print('=== small-region vtable candidates ===')
cands = []
md3 = Cs(CS_ARCH_X86, CS_MODE_32)
md3.skipdata = True
region_start, region_end = 0x4aed70, 0x4af2a0
o = va2off(region_start)
nbytes = va2off(region_end) - o
for d in md3.disasm(b[o:o+nbytes], region_start):
    if d.mnemonic == 'mov' and '],' in d.op_str:
        lhs, rhs = d.op_str.split('],', 1)
        rhs = rhs.strip()
        if rhs.startswith('0x'):
            try:
                imm = int(rhs, 16)
            except ValueError:
                continue
            if rva <= imm < rva + rvs:
                vo = va2off(imm)
                first = b[vo:vo+4].hex() if vo is not None else None
                first_in_text = False
                if first:
                    fv = struct.unpack('<I', bytes.fromhex(first))[0]
                    first_in_text = tva <= fv < tva + tvs
                cands.append((d.address, d.bytes.hex(), imm, first, first_in_text))
for c in cands:
    print('vtable_cand', hex(c[0]), c[1], 'rdata', hex(c[2]), 'first', c[3], 'first_in_text', c[4])

# stdcall stack balance: full detail around each E8 caller (16 insns back)
print('=== stdcall stack-balance sampling ===')
md4 = Cs(CS_ARCH_X86, CS_MODE_32)
md4.skipdata = True
hist = collections.Counter()
eax_used = 0
samples = []
for addr in e8_to_aed70:
    # locate in lite stream by VA: decode backwards from addr-64 to addr
    vo = va2off(max(tva, addr - 96))
    if vo is None:
        continue
    win = b[vo:va2off(addr+8)]
    insns = list(md4.disasm(win, max(tva, addr-96)))
    push_bytes = 0
    sub_esp = 0
    for d in insns:
        if d.address >= addr:
            break
        if d.mnemonic.startswith('push'):
            push_bytes += 4
        if d.mnemonic == 'sub' and d.op_str.startswith('esp,'):
            rhs = d.op_str.split(',', 1)[1].strip()
            if rhs.startswith('0x'):
                try:
                    sub_esp += int(rhs, 16)
                except ValueError:
                    pass
    # net pushed by callers (excluding prologue sub esp) = push_bytes; prologue sub esp counted separately
    bucket = push_bytes
    hist[bucket] += 1
    if len(samples) < 10:
        samples.append((hex(addr), push_bytes, sub_esp))
    # eax used in next 8 instructions
    vafter = va2off(addr + 5)
    if vafter is not None:
        nxt = list(md4.disasm(b[vafter:vafter+48], addr+5))[:8]
        for d in nxt:
            if 'eax' in d.op_str:
                eax_used += 1
                break
for k in sorted(hist):
    print('push_bytes', k, 'callers', hist[k])
print('samples', samples)
print('eax_used_after_call (rough)', eax_used, 'of', len(e8_to_aed70))

# ---- self-tests ----
print('=== self-tests ===')
pos_nonzero = [bp[0x887314], len(slot_writers[0x887314]), len(cands), len(e8_to_aed70)]
print('positive_nonzero', pos_nonzero, 'count', sum(1 for x in pos_nonzero if x > 0))
neg = {
    'wp_0x4af278': count_bytes(bytes.fromhex('0101')),  # not a precise wrong-anchor; informational
    'deadbeef': count_bytes(bytes.fromhex('deadbeef')),
    'e8_wrong_target_0x4aed71': sum(1 for off2 in range(start, end, CHUNK)
        for insn in md.disasm_lite(b[off2:min(off2+CHUNK,end)], tva+(off2-tptr))
        if insn[2] == 'call' and insn[3].strip().startswith('0x')
        and _safe_int(insn[3].strip()) == 0x4aed71),
}
print('negative', neg)

out = {
    'sha': sha, 'size': len(b), 'imagebase': hex(imagebase),
    'slot_byte_patterns': {hex(k): v for k, v in bp.items()},
    'slot_lite_tokens': {hex(k): slot_tokens[k] for k in SLOTS},
    'slot_rw': {hex(s): {'read': slot_rw[s]['read'], 'write': slot_rw[s]['write'], 'other': slot_rw[s]['other']} for s in SLOTS},
    'slot_writers_hosts': {hex(s): sorted(hex(x) for x in {host_entry(a) for a, _, _, _ in slot_writers[s]} if x) for s in SLOTS},
    'hosts_multi_slot': {hex(h): v for h, v in sorted(multi.items())},
    'e8_aed70_count': len(e8_to_aed70),
    'vtable_candidates': [{'addr': hex(c[0]), 'bytes': c[1], 'rdata': hex(c[2]), 'first': c[3], 'first_in_text': c[4]} for c in cands],
    'push_bytes_hist': {str(k): v for k, v in sorted(hist.items())},
    'eax_used_after_call': eax_used,
    'insn_count': insn_count,
    'deadbeef_count': neg['deadbeef'],
}
with open('/home/t628/projects/ra2-campaign-forge/_r503/main_recompute.json', 'w') as f:
    json.dump(out, f, indent=2)
print('WROTE _r503/main_recompute.json')
