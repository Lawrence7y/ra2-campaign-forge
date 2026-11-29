# -*- coding: utf-8 -*-
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
from pe185 import RAW, r2o, sec_of, B, SECS
import pefile

print('== X1: pefile independent re-derivation of C1 ==')
pe = pefile.PE('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe', fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1]
print('  pefile: imp rva=%08x size=%d(0x%x)' % (d.VirtualAddress, d.Size, d.Size))
tot = 0; ordn = 0; per = []
for e in pe.DIRECTORY_ENTRY_IMPORT:
    dll = e.dll.decode('latin1'); n = len(e.imports)
    nord = sum(1 for x in e.imports if x.name is None)
    per.append((dll, n, nord)); tot += n; ordn += nord
print('  pefile: ndesc=%d slots=%d ordinals=%d' % (len(per), tot, ordn))
for dll, n, nord in per: print('     %-14s %4d ord=%d' % (dll, n, nord))
slot = {}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    for x in e.imports:
        slot[x.address] = (e.dll.decode('latin1'), x.name.decode('latin1') if x.name else ('#%d' % x.ordinal))
print('  C2 slots via pefile:')
for va, exp in [(0x7e1144,'SetUnhandledExceptionFilter'),(0x7e11c8,'InterlockedIncrement'),
                (0x7e11cc,'InterlockedDecrement'),(0x7e15d8,'CoRegisterClassObject'),
                (0x7e15d0,'OleUninitialize'),(0x7e15dc,'CoDisconnectObject'),
                (0x7e11e0,'CloseHandle'),(0x7e11dc,'WaitForSingleObject'),(0x7e11f0,'Sleep'),
                (0x7e1224,'FreeLibrary'),(0x7e1214,'ExitProcess'),(0x7e1240,'GetModuleHandleA')]:
    got = slot.get(va)
    print('     %08x %-42s %s' % (va, str(got), 'OK' if got and got[1] == exp else 'MISMATCH'))

print('\n== X2: full-image pointer/rel references to 0x6be1c0 and 0x7b86b0 ==')
targets = {0x6be1c0: 'func7', 0x7b86b0: 'func6'}
filebuf = RAW
for tgt, tag in targets.items():
    pat = struct.pack('<I', tgt)
    p = 0; ptr = []
    while True:
        q = filebuf.find(pat, p)
        if q < 0: break
        va = None
        for s in SECS:
            if s['rawptr'] <= q < s['rawptr']+s['rawsize']: va = s['va']+(q-s['rawptr'])
        ptr.append((q, va)); p = q+1
    print('  %s 0x%08x pointer-dword refs: %d -> %s' % (tag, tgt, len(ptr),
          [(hex(q), ('%08x'%v) if v else 'hdr/slack', sec_of(v) if v else '-') for q, v in ptr]))
    for op in (0xe8, 0xe9):
        hits = []
        for s in SECS:
            buf = RAW[s['rawptr']:s['rawptr']+s['rawsize']]; base = s['va']
            for i in range(len(buf)-4):
                if buf[i] == op:
                    t = base+i+5+struct.unpack_from('<i', buf, i+1)[0]
                    if t == tgt: hits.append((base+i, s['name']))
        print('     %s(rel32) -> %s : %s' % ('E8' if op == 0xe8 else 'E9',
              '0x%08x' % tgt, [(hex(a), n) for a, n in hits]))

print('\n== X3: rel8 (EB) to 0x7b86b0 / 0x6be1c0 in .text ==')
t = B['.text']; buf = RAW[t['rawptr']:t['rawptr']+t['rawsize']]; base = t['va']
hits = []
for i in range(len(buf)-1):
    if buf[i] == 0xeb:
        tgt = base+i+2+struct.unpack('<b', buf[i+1:i+2])[0]
        if tgt in (0x7b86b0, 0x6be1c0): hits.append((hex(base+i), hex(tgt)))
print('  ', hits if hits else 'none')

print('\n== X4: is 0x6be1c0 a thread/entry pointer? nearby data refs ==')
print('   [0x840a74] sec=%s file=%s' % (sec_of(0x840a74), r2o(0x840a74) is not None))
print('   .data raw span %08x..%08x ; .data virt hi %08x' %
      (B['.data']['va'], B['.data']['hi_file'], B['.data']['hi_virt']))
print('   globals 0xb78138/b78140/b78154/b78168/b7816c/0xb7856c in .data virt tail: %s' %
      all(B['.data']['hi_file'] <= g < B['.data']['hi_virt'] for g in
          (0xb78138,0xb78140,0xb78154,0xb78168,0xb7816c,0xb7856c)))
