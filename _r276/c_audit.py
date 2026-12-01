#!/usr/bin/env python3
# R276-C read-only cross-family audit. All numbers computed here.
import pefile, zlib, struct, hashlib, sys

P = 'ra2bench/gamemd.exe'
data = open(P, 'rb').read()
pe = pefile.PE(P)
IB = pe.OPTIONAL_HEADER.ImageBase
print('== basics ==')
print('file size', len(data), hex(len(data)), 'sha256', hashlib.sha256(data).hexdigest())
print('ImageBase', hex(IB), 'SizeOfImage', hex(pe.OPTIONAL_HEADER.SizeOfImage))

secs = []
for s in pe.sections:
    nm = s.Name.rstrip(b'\0').decode()
    secs.append(dict(name=nm, rva=s.VirtualAddress, va=IB + s.VirtualAddress,
                     vsize=s.Misc_VirtualSize, raw=s.PointerToRawData, rsz=s.SizeOfRawData,
                     end_va=IB + s.VirtualAddress + s.Misc_VirtualSize,
                     end_off=s.PointerToRawData + s.SizeOfRawData))
print('\n== section headers (computed) ==')
for s in secs:
    print('%-8s RVA %08x VA %08x vsize %08x raw %08x rsz %08x  va_end %08x raw_end %08x' %
          (s['name'], s['rva'], s['va'], s['vsize'], s['raw'], s['rsz'], s['end_va'], s['end_off']))


def rva2off(rva):
    for s in secs:
        if s['rva'] <= rva < s['rva'] + s['vsize']:
            d = rva - s['rva']
            if d < s['rsz']:
                return s['raw'] + d, s['name'], True
            return s['raw'] + d, s['name'], False
    return None, None, False


def off2rva(off):
    for s in secs:
        if s['raw'] <= off < s['raw'] + s['rsz']:
            return off - s['raw'] + s['rva'], s['name']
    return None, None


def dword(off):
    return struct.unpack_from('<I', data, off)[0]


def cstr(off, n=64):
    e = data.find(b'\0', off, off + n)
    return data[off:e].decode('latin-1')


# ---------- descriptor at file offset 0x497000 ----------
DESC_OFF = 0x497000
print('\n== C0: descriptor at FILE OFFSET 0x%x (raw) ==' % DESC_OFF)
raw = data[DESC_OFF:DESC_OFF + 0x40]
print('first 0x40 bytes:', raw.hex())
for i in range(0, 0x30, 4):
    print('  [%02x] = 0x%08x' % (i, dword(DESC_OFF + i)))

# ---------- C1 ----------
print('\n== C1: desc[0x10]/[0x14] -> array @ VA 0x80f0e0, 16 x 20 ==')
v10 = dword(DESC_OFF + 0x10)
v14 = dword(DESC_OFF + 0x14)
print('desc[0x10]=0x%08x desc[0x14]=0x%08x' % (v10, v14))
va_target = IB + v10
print('RVA+IB = 0x%08x  (hex dump check)' % va_target)
off, secnm, readable = rva2off(v10)
print('rva 0x%x -> file off 0x%x sect %s readable_within_raw=%s' % (v10, off, secnm, readable))
print('0x140/20 =', v14 / 20.0, '16*20 =', 16 * 20)
ent = []
for i in range(16):
    o = off + i * 20
    oft, tds, fwd, nm, ft = struct.unpack_from('<IIIII', data, o)
    name = ''
    if nm:
        no, ns, nr = rva2off(nm)
        if no is not None and nr:
            name = cstr(no)
        else:
            name = '<unreadable rva 0x%x>' % nm
    ent.append((oft, tds, fwd, nm, ft, name))
    print('  [%2d] @0x%08x OFT=%08x TDS=%08x FWD=%08x Name=%08x FT=%08x  "%s"' %
          (i, IB + v10 + i * 20, oft, tds, fwd, nm, ft, name))
print('  nonzero OFT count:', sum(1 for e in ent if e[0]))
print('  named entries (Name!=0):', sum(1 for e in ent if e[3]))
print('  all-zero entries idx:', [i for i, e in enumerate(ent) if e[:5] == (0, 0, 0, 0, 0)])
print('  bytes after 320:', data[off + 320:off + 320 + 20].hex())

# ---------- C2 ----------
print('\n== C2: activity import table vs array above ==')
dd1 = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1]
print('DD[1] VA=0x%08x RVA=0x%08x Size=0x%x (%d)' % (IB + dd1.VirtualAddress, dd1.VirtualAddress, dd1.Size, dd1.Size))
act = []
for e in pe.DIRECTORY_ENTRY_IMPORT:
    act.append((e.dll.decode('latin-1'), e.struct.OriginalFirstThunk, e.struct.FirstThunk,
                e.struct.Name, e.struct.TimeDateStamp, e.struct.ForwarderChain))
print('pefile named import descriptors:', len(act))
for i, a in enumerate(act):
    print('  act[%2d] %-14s OFT=%08x FT=%08x Name=%08x' % (i, a[0], a[1], a[2], a[3]))
arr_named = [e for e in ent if e[3]]
print('array named:', len(arr_named))
la = [a[0].lower() for a in act]
lb = [e[5].lower() for e in arr_named]
print('act names:', la)
print('arr names:', lb)
print('only in act :', [x for x in la if x not in lb])
print('only in arr :', [x for x in lb if x not in la])
print('set equal:', set(la) == set(lb))
la_s, lb_s = set(la), set(lb)
# order-aware FirstThunk compare
m = 0
print('per-index compare (same order):')
ok_all = True
for i in range(max(len(act), len(arr_named))):
    a = act[i] if i < len(act) else None
    b = arr_named[i] if i < len(arr_named) else None
    same = (a is not None and b is not None and a[2] == b[4] and a[0].lower() == b[5].lower())
    ok_all &= same
    print('  %2d act=%-14s FT=%s  arr=%-14s FT=%s  match=%s' %
          (i, a[0] if a else '-', '%08x' % a[2] if a else '-',
           b[5] if b else '-', '%08x' % b[4] if b else '-', same))
print('all positional (name,FirstThunk) equal:', ok_all)
# name-keyed FirstThunk equivalence
ft_act = {a[0].lower(): a[2] for a in act}
ft_arr = {e[5].lower(): e[4] for e in arr_named}
common = la_s & lb_s
bad = [n for n in common if ft_act[n] != ft_arr[n]]
print('common names:', len(common), 'FirstThunk mismatches:', bad)
# termination record after DD[1]
o1, s1, r1 = rva2off(dd1.VirtualAddress)
print('DD[1] table at file off 0x%x sect %s readable=%s' % (o1, s1, r1))
n_terms = 0
for i in range(0, 40):
    o = o1 + i * 20
    if o + 20 > len(data):
        break
    if data[o:o + 20] == b'\0' * 20:
        n_terms = i
        print('  zero record at index', i)
        break
print('DD size/20 =', dd1.Size / 20.0)

# ---------- C3 ----------
print('\n== C3: desc[0x20]/[0x24] vs DD[12] ==')
v20 = dword(DESC_OFF + 0x20)
v24 = dword(DESC_OFF + 0x24)
dd12 = pe.OPTIONAL_HEADER.DATA_DIRECTORY[12]
print('desc[0x20]=0x%08x desc[0x24]=0x%08x' % (v20, v24))
print('DD[12] name=%s RVA=0x%08x Size=0x%x' % (dd12.name, dd12.VirtualAddress, dd12.Size))
print('RVA match:', v20 == dd12.VirtualAddress, ' Size match:', v24 == dd12.Size)
print('all data dirs:')
for i, d in enumerate(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
    print('  DD[%2d] %-18s VA=0x%08x RVA=0x%08x Size=0x%x' % (i, d.name, IB + d.VirtualAddress, d.VirtualAddress, d.Size))
hits = []
for i, d in enumerate(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
    if d.VirtualAddress == v20:
        hits.append(('RVA', i))
    if d.VirtualAddress + IB == v20:
        hits.append(('VA', i))
    if d.Size == v24:
        hits.append(('Size', i))
print('descriptor value occurrences in DD:', hits)

# ---------- C4 ----------
print('\n== C4: desc[0x08]/[0x0c]/[0x28]/[0x2c] ==')
vals = {k: dword(DESC_OFF + k) for k in (0x04, 0x08, 0x0c, 0x10, 0x14, 0x20, 0x24, 0x28, 0x2c)}
print({hex(k): hex(v) for k, v in vals.items()})
tbl_rva = dd1.VirtualAddress
tbl_size = dd1.Size
detour = [s for s in secs if s['name'] == '.detour'][0]
print('DD[1] RVA=0x%x Size=0x%x ; .detour RVA=0x%x VA=0x%x vsize=0x%x raw=0x%x' %
      (tbl_rva, tbl_size, detour['rva'], detour['va'], detour['vsize'], detour['raw']))
print('DD[1].RVA - .detour.RVA = 0x%x  (desc[0x08]=0x%x match=%s)' %
      (tbl_rva - detour['rva'], vals[0x08], (tbl_rva - detour['rva']) == vals[0x08]))
print('DD[1].Size = 0x%x = %d ; /20 = %s ; ==17*20 ? %s' % (tbl_size, tbl_size, tbl_size / 20.0, tbl_size == 17 * 20))
print('tbl VA 0x%x inside .detour [0x%x,0x%x): %s' %
      (IB + tbl_rva, detour['va'], detour['end_va'], detour['va'] <= IB + tbl_rva < detour['end_va']))
print('tbl end VA 0x%x <= detour end 0x%x: %s' % (IB + tbl_rva + tbl_size, detour['end_va'],
      IB + tbl_rva + tbl_size <= detour['end_va']))
off_t, s_t, r_t = rva2off(tbl_rva)
print('tbl file off 0x%x sect %s readable=%s' % (off_t, s_t, r_t))
for i in range(2):
    o = off_t + i * 20
    oft, tds, fwd, nm, ft = struct.unpack_from('<IIIII', data, o)
    no, ns, nr = rva2off(nm)
    print('  rec[%d] OFT=%08x TDS=%08x FWD=%08x Name=%08x FT=%08x -> "%s" (sect %s)' %
          (i, oft, tds, fwd, nm, ft, cstr(no) if no is not None and nr else '?', ns))
# .detour DOS header
dos = data[detour['raw']:detour['raw'] + 0x40]
print('.detour first 0x40:', dos.hex())
print('.detour MZ sig:', data[detour['raw']:detour['raw'] + 2], ' e_lfanew=0x%x' % dword(detour['raw'] + 0x3c))
print('desc[0x28]=0x%x vs .detour RVA 0x%x match=%s ; desc[0x2c]=0x%x vs e_lfanew 0x%x match=%s' %
      (vals[0x28], detour['rva'], vals[0x28] == detour['rva'], vals[0x2c], dword(detour['raw'] + 0x3c),
       vals[0x2c] == dword(detour['raw'] + 0x3c)))
print('desc[0x0c]=0x%x  desc[0x04]=0x%x' % (vals[0x0c], vals[0x04]))

# ---------- C5 ----------
print('\n== C5: desc[0x04] = 0x%x ==' % vals[0x04])
V = vals[0x04]
le = struct.pack('<I', V)
print('LE bytes:', le.hex())
# occurrence scan
occ = []
i = data.find(le)
while i != -1:
    occ.append(i)
    i = data.find(le, i + 1)
print('occurrences of LE bytes in whole file:', len(occ), [hex(x) for x in occ])
print('occurrences of BE bytes 00 72 74 44:', data.count(b'\x00\x72\x74\x44'), [hex(j) for j in [data.find(b'\x00\x72\x74\x44')] if j != -1])
print('V > file size 0x%x ? %s' % (len(data), V > len(data)))
for s in secs:
    print('  V as RVA -> VA 0x%08x ; in %s? %s' % (IB + V, s['name'],
          s['va'] <= IB + V < s['end_va']))
# RVA-based containment with raw readability
o, sn, r = rva2off(V)
print('V as RVA 0x%x -> file off 0x%x sect %s within_raw=%s' % (V, o, sn, r))
for s in secs:
    print('  V as VA 0x%08x ; in %s? %s' % (V, s['name'], s['va'] <= V < s['end_va']))

def stats(buf, tag):
    crc = zlib.crc32(buf) & 0xffffffff
    adl = zlib.adler32(buf) & 0xffffffff
    su = sum(buf) & 0xffffffff
    xb = 0
    for b in buf:
        xb ^= b
    xd = 0
    for j in range(0, len(buf) - 3, 4):
        xd ^= struct.unpack_from('<I', buf, j)[0]
    print('  %-22s len=%9d crc32=%08x adler32=%08x sum8=%08x xor8=%08x xor32=%08x' % (tag, len(buf), crc, adl, su, xb, xd))
    return (crc, adl, su, xb, xd)

print('checksums:')
regions = [('whole_file', data),
           ('prefix_0x497000', data[:0x497000]),
           ('text_raw', data[secs[0]['raw']:secs[0]['raw'] + secs[0]['rsz']]),
           ('rdata_raw', data[secs[1]['raw']:secs[1]['raw'] + secs[1]['rsz']]),
           ('data_raw', data[secs[2]['raw']:secs[2]['raw'] + secs[2]['rsz']])]
res = {}
for tag, buf in regions:
    res[tag] = stats(buf, tag)
print('  any equal to 0x%x:' % V)
for tag, r_ in res.items():
    names = ['crc32', 'adler32', 'sum8', 'xor8', 'xor32']
    for n, x in zip(names, r_):
        if x == V:
            print('    HIT', tag, n)

# (a) .data search: dword == V with >=8 following dwords all in .text/.rdata
print('\n== C5(a): V as VA of .data structure/array ==')
ds = secs[2]
t = secs[0]
rd = secs[1]
lo_d = ds['raw']
hi_d = ds['raw'] + ds['rsz']
txt = (t['va'], t['end_va'])
rdt = (rd['va'], rd['end_va'])
def ptr_ok(v):
    return (txt[0] <= v < txt[1]) or (rdt[0] <= v < rdt[1])
hits_a = []
for off_ in range(lo_d, hi_d - 36, 4):
    if struct.unpack_from('<I', data, off_)[0] == V:
        run = [struct.unpack_from('<I', data, off_ + 4 * k)[0] for k in range(1, 10)]
        good = sum(1 for x in run if ptr_ok(x))
        hits_a.append((off_, off_ - lo_d + ds['rva'], good, [hex(x) for x in run]))
print('.data (raw %d bytes) aligned dword hits of V: %d' % (hi_d - lo_d, len(hits_a)))
for h in hits_a[:20]:
    print('  off 0x%x rva 0x%x  next9 ptr-ok=%d  %s' % h)
# also count V inside .data raw unaligned
c = 0
j = data.find(le, lo_d, hi_d)
while j != -1:
    c += 1
    j = data.find(le, j + 1, hi_d)
print('.data raw unaligned byte-pattern hits of V:', c)

# (b) compare against section combos
print('\n== C5(b): V vs section VA/vsize/raw/rsz combos ==')
print('V = 0x%x = %d' % (V, V))
combos = []
for s in secs:
    for k in ('rva', 'va', 'vsize', 'raw', 'rsz'):
        combos.append(('%s.%s' % (s['name'], k), s[k]))
combos.append(('ImageBase', IB))
combos.append(('SizeOfImage', pe.OPTIONAL_HEADER.SizeOfImage))
combos.append(('file_size', len(data)))
for s in secs:
    combos.append(('%s.va+vsize' % s['name'], s['va'] + s['vsize']))
    combos.append(('%s.rva+rsz' % s['name'], s['rva'] + s['rsz']))
    combos.append(('%s.raw+rsz' % s['name'], s['raw'] + s['rsz']))
exact = [c for c in combos if c[1] == V]
print('exact matches:', exact if exact else 'NONE')
near = sorted(combos, key=lambda c: abs(c[1] - V))[:6]
for n, v in near:
    print('  nearest %-14s 0x%08x  diff %+d (0x%x)' % (n, v, v - V, abs(v - V)))
# differences of pairs
print('pairwise abs diffs equal to 0? (skip)')
print('V in hex/bcd-ish: hi16=0x%04x lo16=0x%04x  hi=0x%02x lo=0x%02x' % (V >> 16, V & 0xffff, V >> 24, V & 0xff))
print('ascii of LE bytes:', le, ' ascii of BE:', struct.pack('>I', V))
