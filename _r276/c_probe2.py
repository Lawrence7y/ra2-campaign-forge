#!/usr/bin/env python3
# R276-C probe 2: resolve C4 e_lfanew claim, C2 ordering, C5 remaining hypotheses.
import pefile, struct, hashlib, json, os

P = 'ra2bench/gamemd.exe'
data = open(P, 'rb').read()
pe = pefile.PE(P)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    secs.append(dict(name=s.Name.rstrip(b'\0').decode(), rva=s.VirtualAddress, va=IB + s.VirtualAddress,
                     vsize=s.Misc_VirtualSize, raw=s.PointerToRawData, rsz=s.SizeOfRawData))
D = [s for s in secs if s['name'] == '.detour'][0]
T = secs[0]; R = secs[1]; DA = secs[2]; RS = secs[3]

print('== A: nested MZ / PE scan inside .detour raw [0x%x,0x%x) ==' % (D['raw'], D['raw'] + D['rsz']))
lo, hi = D['raw'], D['raw'] + D['rsz']
mz = []
i = data.find(b'MZ', lo, hi)
while i != -1:
    ef = struct.unpack_from('<I', data, i + 0x3c)[0] if i + 0x40 <= len(data) else -1
    mz.append((i, i - lo, ef))
    i = data.find(b'MZ', i + 1, hi)
print('MZ occurrences in .detour raw:', len(mz), [(hex(a), hex(b), hex(c)) for a, b, c in mz])
pe_sig = []
i = data.find(b'PE\0\0', lo, hi)
while i != -1:
    pe_sig.append((i, i - lo))
    i = data.find(b'PE\0\0', i + 1, hi)
print('PE\\0\\0 occurrences in .detour raw:', [(hex(a), hex(b)) for a, b in pe_sig])
print('.detour base bytes 0..0x20:', data[lo:lo + 0x20].hex())
print('is .detour base an MZ/DOS header?', data[lo:lo + 2] == b'MZ')
print('e_lfanew field at .detour base+0x3c = 0x%x' % struct.unpack_from('<I', data, lo + 0x3c)[0])
for cand in (0x108,):
    o = lo + cand
    print('bytes at .detour+0x%x: %s' % (cand, data[o:o + 0x10].hex()))
    print('  dword@+0x108 = 0x%08x' % struct.unpack_from('<I', data, o)[0])
print('search whole file for a DOS header whose e_lfanew == 0x108:')
cnt = 0
i = data.find(b'MZ')
while i != -1:
    if i + 0x40 <= len(data):
        ef = struct.unpack_from('<I', data, i + 0x3c)[0]
        if ef == 0x108:
            cnt += 1
            print('  MZ at 0x%x e_lfanew=0x108' % i)
    i = data.find(b'MZ', i + 1)
print('  total e_lfanew==0x108 candidates:', cnt)

print('\n== B: what is at .detour offset 0x25c0 (import table) and 0x108 ==')
o = lo + 0x25c0
print('import table starts at .detour+0x25c0, 17*20=0x154 bytes, end offset 0x%x' % (0x25c0 + 0x154))
print('.detour vsize 0x%x ; vsize - (0x25c0+0x154) = 0x%x' % (D['vsize'], D['vsize'] - (0x25c0 + 0x154)))
print('bytes immediately after import table (.detour+0x2714):', data[lo + 0x2714:lo + 0x2714 + 0x10].hex())
print('first dwords of .detour payload region (after desc 0x40):')
for k in range(0x40, 0x80, 4):
    print('  .detour+0x%03x = 0x%08x' % (k, struct.unpack_from('<I', data, lo + k)[0]))

print('\n== C2 recheck: shift alignment arr[i] vs act[i+1] ==')
dd1 = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1]
arr = []
aoff = 0x40f0e0  # rva==off for .rdata region here (rva 0x3e1000 = raw 0x3e1000)
for i in range(16):
    arr.append(struct.unpack_from('<IIIII', data, aoff + i * 20))
act = []
for e in pe.DIRECTORY_ENTRY_IMPORT:
    act.append((e.dll.decode('latin-1'), e.struct.OriginalFirstThunk, e.struct.TimeDateStamp,
                e.struct.ForwarderChain, e.struct.Name, e.struct.FirstThunk))
ok = True
for i in range(15):
    a = arr[i]  # oft,tds,fwd,name,ft
    b = act[i + 1]  # name,oft,tds,fwd,name,ft
    same = (a[0] == b[1] and a[1] == b[2] and a[2] == b[3] and a[3] == b[4] and a[4] == b[5])
    ok &= same
    print('  arr[%2d] vs act[%2d] %-13s OFT %s TDS %s FWD %s Name:%s FT %s -> all5=%s' %
          (i, i + 1, b[0], a[0] == b[1], a[1] == b[2], a[2] == b[3], a[3] == b[4], a[4] == b[5], same))
print('  arr[i]==act[i+1] on all 5 fields for i=0..14:', ok)
print('  act[0] (xyr.dll) OFT=0x%08x FT=0x%08x Name=0x%08x' % (act[0][1], act[0][5], act[0][4]))
print('  xyr.dll FirstThunk 0x793758 inside .detour: %s' % (D['rva'] <= 0x793758 < D['rva'] + D['vsize']))
print('  count of act FT values inside .detour:', [hex(a[5]) for a in act if D['rva'] <= a[5] < D['rva'] + D['vsize']])
print('  count of act FT in .rdata(IAT 0x3e1000..0x%x): %d' % (0x3e1000 + 0x608,
      sum(1 for a in act if 0x3e1000 <= a[5] < 0x3e1000 + 0x608)))

print('\n== C5 extra hypotheses for 0x727444 ==')
V = 0x727444
print('PE OptionalHeader.CheckSum = 0x%x ; equals V? %s' % (pe.OPTIONAL_HEADER.CheckSum, pe.OPTIONAL_HEADER.CheckSum == V))
print("LE bytes: %s -> ascii %r" % (struct.pack('<I', V).hex(), struct.pack('<I', V)))
print("b'Dtr' occurrences in file:", data.count(b'Dtr'), [hex(j) for j in [data.find(b'Dtr')] if j != -1])
print("b'Dtr\\0' occurrences:", data.count(b'Dtr\x00'))
print("upper 3 bytes ascii 'Dtr' means: value = 0x00 <<24 | 'r'<<16 | 't'<<8 | 'D'")
print('section combos:')
for s in secs:
    for k in ('rva', 'va', 'vsize', 'raw', 'rsz'):
        d = s[k] - V
        if abs(d) < 0x200000:
            print('  %-8s %-6s 0x%08x diff %+d' % (s['name'], k, s[k], d))
sums = {}
for s in secs:
    sums['%s.va+vsize' % s['name']] = s['va'] + s['vsize']
    sums['%s.rva+vsize' % s['name']] = s['rva'] + s['vsize']
    sums['%s.rva+rsz' % s['name']] = s['rva'] + s['rsz']
sums['sum_vsize_all'] = sum(s['vsize'] for s in secs)
sums['sum_rsz_all'] = sum(s['rsz'] for s in secs)
sums['SizeOfImage'] = pe.OPTIONAL_HEADER.SizeOfImage
sums['SizeOfHeaders'] = pe.OPTIONAL_HEADER.SizeOfHeaders
sums['file_size'] = len(data)
sums['DD1.rva+size'] = dd1.VirtualAddress + dd1.Size
print('derived sums vs V:')
for k, v in sums.items():
    print('  %-18s 0x%08x diff %+d %s' % (k, v, v - V, '<== MATCH' if v == V else ''))
# is V a pointer to .text region reachable from .data? min/max text pointers in .data
lo_d, hi_d = DA['raw'], DA['raw'] + DA['rsz']
tmin, tmax, n_t, n_r = 0xffffffff, 0, 0, 0
for off in range(lo_d, hi_d - 3, 4):
    v = struct.unpack_from('<I', data, off)[0]
    if T['va'] <= v < T['va'] + T['vsize']:
        n_t += 1
        tmin = min(tmin, v); tmax = max(tmax, v)
    elif R['va'] <= v < R['va'] + R['vsize']:
        n_r += 1
print('.data dwords pointing into .text: %d (min 0x%08x max 0x%08x) ; into .rdata: %d' % (n_t, tmin, tmax, n_r))
print('V=0x%x within [tmin,tmax]? %s' % (V, tmin <= V <= tmax))
# symbols.json lookup
sp = 'out/reverse/symbols.json'
print('\nsymbols.json exists:', os.path.exists(sp))
if os.path.exists(sp):
    raw = open(sp, 'rb').read()
    print('symbols.json size', len(raw), 'contains bytes 44747200:', raw.count(b'\x44\x74\x72\x00'))
    s = raw.decode('utf-8', 'replace').lower()
    for tok in ('727444', '0x727444', '7500868'):
        print('  token %-10s count %d' % (tok, s.count(tok)))
    try:
        js = json.loads(raw)
        hits = []
        def walk(o, path=''):
            if isinstance(o, dict):
                for k, v in o.items():
                    if isinstance(v, (int,)) and v == V:
                        hits.append((path + '/' + str(k), v))
                    elif isinstance(v, str) and '727444' in v.lower():
                        hits.append((path + '/' + str(k), v))
                    else:
                        walk(v, path + '/' + str(k))
            elif isinstance(o, list):
                for i, v in enumerate(o):
                    if isinstance(v, (int,)) and v == V:
                        hits.append((path + '[%d]' % i, v))
                    else:
                        walk(v, path + '[%d]' % i)
        walk(js)
        print('  symbols.json numeric/str hits for V or 727444:', hits[:20], 'total', len(hits))
    except Exception as ex:
        print('  json parse failed:', ex)
