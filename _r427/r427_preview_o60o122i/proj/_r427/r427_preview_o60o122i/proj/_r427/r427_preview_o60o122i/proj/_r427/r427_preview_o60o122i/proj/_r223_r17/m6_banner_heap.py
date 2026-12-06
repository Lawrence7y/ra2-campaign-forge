#!/usr/bin/env python3
"""R223 m6: 0x7dae9f (_FF_MSGBANNER-like) full body + strings + IAT; heap trio signature extraction."""
import sys, pefile
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

PE = pefile.PE(L.PATH, fast_load=True)
PE.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
IAT = {i.address: (i.name.decode() if i.name else 'ord%d' % i.ordinal)
       for e in PE.DIRECTORY_ENTRY_IMPORT for i in e.imports}

def body(lo, n, tag, iat=True):
    print("\n--- %s @ %s ---" % (tag, hex(lo)))
    a = lo
    for _ in range(n):
        i = L._insn(a)
        if i is None:
            print("  %08x <bad>" % a); return
        note = ""
        if iat and 'dword ptr [0x7e' in i.op_str:
            slot = int(i.op_str.split('[')[1].rstrip(']'), 16)
            note = "   ; " + str(IAT.get(slot))
        elif iat and i.op_str.startswith('0x7f'):
            try:
                note = "   ; " + repr(L.cstr(int(i.op_str, 16), 60))
            except Exception:
                pass
        print("  %08x %-22s %s %s%s" % (a, L.bytes_at(a, i.size).hex(), i.mnemonic, i.op_str, note))
        a += i.size

print("sha256", L.SHA)
for s in (0x7fa368, 0x7fa35c, 0x7fa34c, 0x7fa338, 0x7e1220, 0x7e1250, 0x7e11a8, 0x7e11a0, 0x7e1318):
    v = IAT.get(s)
    print("  slot %08x -> %s %s" % (s, v, (repr(L.cstr(s, 40)) if v is None else "")))

s = L.stats(0x7dae9f); print("\n0x7dae9f stats:", {k: s.get(k) for k in ('insns', 'bytes', 'ret', 'rets', 'first', 'last')})
body(0x7dae9f, 50, "0x7dae9f")

print("\n== heap trio: entry prologues + call census + key compare constants ==")
for t in (0x7cfb13, 0x7cffc8, 0x7cf7e8):
    ins = L.cfg(t)
    print("\n### %s insns=%d" % (hex(t), len(ins)))
    print("  calls:", [(hex(i.address), i.op_str) for i in ins if i.mnemonic == 'call'])
    print("  imms/compares of interest:", [(hex(i.address), i.mnemonic, i.op_str) for i in ins
                                           if i.mnemonic == 'cmp' and ('0x' in i.op_str)][:24])
    print("  first 12:", [(hex(i.address), i.mnemonic, i.op_str) for i in ins[:12]])
    print("  last 8:", [(hex(i.address), i.mnemonic, i.op_str) for i in ins[-8:]])
