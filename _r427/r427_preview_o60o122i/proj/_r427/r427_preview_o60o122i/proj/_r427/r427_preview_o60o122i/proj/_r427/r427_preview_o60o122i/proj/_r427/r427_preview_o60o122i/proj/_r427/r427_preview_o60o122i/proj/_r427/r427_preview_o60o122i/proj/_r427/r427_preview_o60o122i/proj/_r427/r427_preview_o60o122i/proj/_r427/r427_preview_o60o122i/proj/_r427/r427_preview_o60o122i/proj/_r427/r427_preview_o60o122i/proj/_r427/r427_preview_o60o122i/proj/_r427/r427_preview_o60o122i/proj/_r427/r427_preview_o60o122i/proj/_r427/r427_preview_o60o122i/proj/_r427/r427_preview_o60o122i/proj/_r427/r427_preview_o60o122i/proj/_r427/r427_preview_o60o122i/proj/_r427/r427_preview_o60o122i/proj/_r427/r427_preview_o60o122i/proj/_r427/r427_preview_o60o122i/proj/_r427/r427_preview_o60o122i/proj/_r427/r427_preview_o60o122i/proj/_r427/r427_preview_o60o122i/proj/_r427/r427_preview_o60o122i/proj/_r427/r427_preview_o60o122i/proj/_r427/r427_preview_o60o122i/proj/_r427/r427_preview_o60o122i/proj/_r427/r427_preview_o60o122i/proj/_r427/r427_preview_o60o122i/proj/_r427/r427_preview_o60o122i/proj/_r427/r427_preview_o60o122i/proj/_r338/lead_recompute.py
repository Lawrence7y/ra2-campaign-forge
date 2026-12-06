import hashlib, os, struct, sys
from collections import defaultdict
ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = ROOT + '/_r281_lead/insn.tsv'
PE = ROOT + '/ra2bench/gamemd.exe'

def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()

rows = []
bad = 0
phys = 0
with open(TSV, errors='replace') as f:
    for line in f:
        phys += 1
        t = line.rstrip('\n').split('\t')
        if len(t) < 4:
            bad += 1
            continue
        try:
            a = int(t[0], 16)
        except ValueError:
            bad += 1
            continue
        rows.append((a, t[1], t[2], t[3]))
print('TSV_SHA', sha(TSV))
print('TSV_PHYS', phys, 'PARSED', len(rows), 'BAD', bad)
peb = open(PE, 'rb').read()
print('PE_SHA', hashlib.sha256(peb).hexdigest(), 'SIZE', len(peb))
try:
    import pefile
    pe = pefile.PE(data=peb, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
    iat = {}
    for e in pe.DIRECTORY_ENTRY_IMPORT:
        dll = e.dll.decode(errors='replace')
        for imp in e.imports:
            if imp.address:
                iat[imp.address] = (dll, imp.name.decode(errors='replace') if imp.name else str(imp.ordinal))
    for a in (0x7e1278, 0x7e1294, 0x7e1298, 0x7e127c, 0x7e1290, 0x7e1288):
        print('IAT', hex(a), iat.get(a))
    sec = [(s.Name.rstrip(b'\0').decode(), hex(s.VirtualAddress + pe.OPTIONAL_HEADER.ImageBase), hex(s.PointerToRawData), hex(s.SizeOfRawData)) for s in pe.sections]
    print('TEXT_SEC', [s for s in sec if s[0] == '.text'])
except Exception as exc:
    print('PEFILE_ERR', repr(exc))

def fmt(r):
    return '%x\t%s\t%s\t%s' % r

def around(lo, hi):
    return [r for r in rows if lo <= r[0] <= hi]

print('\nQ1_WRITE_WINDOW')
for r in around(0x7cf7bd, 0x7cf848):
    print(fmt(r))

grefs = defaultdict(list)
for r in rows:
    for g in (0xb78b98, 0xb78b94, 0xb78b84, 0xb78b90):
        if ('%x' % g) in r[3].lower().replace('0x', ''):
            grefs[g].append(r)
print('\nGLOBAL_REFS')
for g, rs in grefs.items():
    print(hex(g), len(rs), [hex(r[0]) for r in rs])

print('\nDIRECT_CALL_TO_KNOWN_BODIES')
targets = [0x7cf7bd, 0x7cf7e8, 0x7cf7e7, 0x7cfe1b, 0x7cfe1c, 0x7cfecc, 0x7d02bd, 0x7d0381]
for r in rows:
    m = r[3]
    if m.startswith('call') and any(('%x' % t) in m.lower().replace('0x', '') for t in targets):
        print(fmt(r))

print('\nVIRTUALALLOC_IAT_CALLS')
for r in rows:
    if r[1] == 'ff1594127e00' or ('call' in r[2] and '0x7e1294' in r[3]):
        print(fmt(r))

def raw_count(b):
    return peb.count(b)

print('\nRAW_COUNTS')
for b in (bytes.fromhex(x) for x in ('2b500c', '8b4110', 'ff1594127e00', 'a3988bb700', 'ff05948bb700', 'ff0d948bb700', 'e8cffcffff')):
    print(b.hex(), raw_count(b))

print('\nNEG_0x401000', peb[0x1000:0x1010].hex())

print('\nCALLER_WINDOWS')
for a in (0x7c93f9, 0x7c9406, 0x7cfbdf, 0x7d0f88, 0x7d0fd8, 0x7d101c, 0x7d108a):
    print('WINDOW', hex(a))
    for r in around(a - 24, a + 24):
        print(fmt(r))

print('\nQ2_BODY_ENDS')
for r in rows:
    if r[0] in (0x7cf79b, 0x7cf7bc, 0x7cf7e7, 0x7cfb12, 0x7cfe1b, 0x7cfecc, 0x7d02bd, 0x7d038e):
        print(fmt(r))
