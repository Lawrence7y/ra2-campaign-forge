#!/usr/bin/env python3
# R293X audit part 4: 0x578290/0x578350 provenance, B3 anchors, global [0xabed10] refs, A1 raw region, symbols.
import pathlib, re, struct, json, pefile
ROOT=pathlib.Path('/home/t628/projects/ra2-campaign-forge')
raw=(ROOT/'ra2bench/gamemd.exe').read_bytes()
pe=pefile.PE(str(ROOT/'ra2bench/gamemd.exe')); sec=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text')
BASE=0x400000+sec.VirtualAddress; OFF=sec.PointerToRawData
rows=[]
for line in open(ROOT/'_r281_lead/insn.tsv'):
    a,b,m,o=line.rstrip('\n').split('\t'); rows.append((int(a,16),bytes.fromhex(b),m,o))
idx={a:i for i,(a,_,_,_) in enumerate(rows)}
def at(va,n): return raw[OFF+va-BASE:OFF+va-BASE+n]
print('== A1 raw region 0x58bd98..0x58bdc8 ==')
print(raw[OFF+0x58bd98-BASE:OFF+0x58bdc8-BASE].hex())
for va in (0x58bd9c,0x58bda0,0x58bda3,0x58bda4,0x58bdb1,0x58bdbd,0x58bdc0):
    if va in idx:
        a,b,m,o=rows[idx[va]]; print('  %08x %-18s %s %s'%(a,b.hex(),m,o))
print('prev_c3_scan:', [(hex(a),b.hex()) for a,b,m,o in rows if 0x58bd00<=a<=0x58bdc0 and m=='ret'])

print('\n== 0x578290 body (first 40) ==')
s=idx[0x578290]
for a,b,m,o in rows[s:s+40]:
    print('  %08x %-18s %-6s %s'%(a,b.hex(),m,o))
print('rets_0x578290_40', [(hex(a),b.hex()) for a,b,m,o in rows[s:s+120] if m=='ret'])
print('0x578290 indirect/queue hints:', [(hex(a),o) for a,b,m,o in rows[s:s+120] if m in ('call','mov','lea') and ('[' in o)])

print('\n== 0x578350 body (first 20) ==')
s2=idx[0x578350]
for a,b,m,o in rows[s2:s2+20]:
    print('  %08x %-18s %-6s %s'%(a,b.hex(),m,o))

print('\n== B3 anchors ==')
for va in (0x59e2ea,0x59e2f2,0x59e2f5,0x59e2f9,0x59e301,0x59e307,0x59e30f,0x5f1966,0x59e2b7,0x59e2c2,0x59e2e5):
    a,b,m,o=rows[idx[va]]
    print('  %08x pe=%s tsv=%s  %s %s  pe_tsv_match=%s'%(a,at(a,len(b)).hex(),b.hex(),m,o,at(a,len(b))==b))
print('neg_0x5f1966_context:', [(hex(a),b.hex(),m,o) for a,b,m,o in rows[idx[0x5f1966]-4:idx[0x5f1966]+4]])
print('0x59e2e9_is_boundary:', '0x59e2ea' in idx, hex(rows[idx[0x59e2ea]-1][0]))
# capstone on the three anchors (streaming, detail off)
import capstone
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False
for va,n in ((0x59e2ea,4),(0x59e2f2,3),(0x5f1966,3),(0x59e57c,3),(0x59e588,3)):
    bs=at(va,n)
    for i in md.disasm(bs,va):
        print('  CAP %08x %-8s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))

print('\n== global refs to [0xabed10] ==')
refs=[(hex(a),b.hex(),m,o) for a,b,m,o in rows if '0xabed10' in o or 'abed10' in o]
print('count', len(refs))
for r in refs: print('  ',r)

print('\n== symbols.json refs to 58bdc0 / 585cf9 / 59e2ea / 578290 ==')
txt=(ROOT/'out/reverse/symbols.json').read_text(errors='replace')
for k in ('58bdc0','58bdc','585cf9','585d4e','59e2ea','59e2f2','578290','abed10'):
    hits=[m.start() for m in re.finditer(k,txt,re.I)]
    print('  %-8s hits=%d'%(k,len(hits)), [txt[max(0,h-60):h+60].replace('\n',' ') for h in hits[:2]])
