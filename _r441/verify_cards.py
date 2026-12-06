#!/usr/bin/env python3
"""R441 rule-D independent recomputation; all expected values are fixed from raw bytes measured before writing."""
from pathlib import Path
import hashlib, struct, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT/'ra2bench/gamemd.exe'
CARDS = ROOT/'lead/next_re_20261117_r14/_cards/_r441'
p = EXE.read_bytes()
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True

def sha(b): return hashlib.sha256(b).hexdigest()
def off(va): return va - 0x400000
def raw(va, n): return p[off(va):off(va)+n]
def le4(va): return struct.unpack('<I', raw(va,4))[0]

results=[]
def chk(name, ok):
    results.append((name, bool(ok)))
    print(('PASS' if ok else 'FAIL'), name)

# identity and card artifacts
chk('EXE_SIZE', len(p)==4825360)
chk('EXE_SHA', sha(p)=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
for tag in ('A','B'):
    d=CARDS/f'S441-R441-{tag}'
    for f in ('evidence.py','result.txt',f'SUMMARY_{tag}.md'):
        b=(d/f).read_bytes()
        chk(f'{tag}_{f}_LF', b.count(b'\r')==0)
        chk(f'{tag}_{f}_NO_BT', b.count(b'`')==0)

# Card A: caller window and E8 arithmetic
chk('A_E8_CALL_BYTES_0x7C9406', raw(0x7C9406,5).hex()=='e8dd630000')
rel=struct.unpack('<i',raw(0x7C9407,4))[0]
chk('A_E8_TARGET_0x7CF7E8', 0x7C9406+5+rel==0x7CF7E8 and rel==25565)
chk('A_PUSH_ESI_EAX', raw(0x7C9404,2).hex()=='5650')
chk('A_MOV_ESI_ARG', raw(0x7C93E9,4).hex()=='8b742408')
chk('A_CALL_0x7CF7BD', raw(0x7C93F9,5).hex()=='e8bf630000')
chk('A_ENTRY16', raw(0x7CF7E8,16).hex()=='558bec83ec148b550c8b4d0853568b41')

# Card A: first ret, bounded 0x400 from entry (no whole-section detail)
first=None; cnt=0
for i in md.disasm(raw(0x7CF7E8,0x400),0x7CF7E8):
    cnt+=1
    if i.mnemonic=='ret':
        first=(i.address,i.bytes.hex()); break
chk('A_FIRST_RET_0x7CFB12', first==(0x7CFB12,'c3'))
chk('A_INSN_BEFORE_RET_264', cnt==264)
# literal 0x7CB12 below ImageBase
chk('A_LITERAL_TAIL_UNMAPPED', 0x7CB12 < 0x400000)

# Card A: [ebp+8] re-reads at listed addresses (raw byte check, not stale window decode)
slot_reads=[0x7CF7F1,0x7CF867,0x7CF88C,0x7CF925,0x7CF94A,0x7CF9C1,0x7CF9E7,0x7CFADB,0x7CFB00]
chk('A_SLOT8_9_READS', all(raw(a,3).hex()=='8b4d08' or raw(a,3).hex()=='8b4508' for a in slot_reads) and len(slot_reads)==9)
# tail stores (raw bytes; the card tail window was mid-instruction but these addresses are boundaries)
chk('A_TAIL_READ_SLOT8_0x7CFB00', raw(0x7CFB00,3).hex()=='8b4508')
chk('A_TAIL_STORE_0xB78B90_0x7CFB03', raw(0x7CFB03,5).hex()=='a3908bb700')
chk('A_TAIL_STORE_0xB78B88_0x7CFB08', raw(0x7CFB08,6).hex()=='8935888bb700')
chk('A_TAIL_RESTORE_RET', raw(0x7CFB0E,5).hex()=='5f5e5bc9c3')

# Card A: E8 census with VA arithmetic, no whole-section detail
def e8_sites(target):
    hits=[]
    for o in range(len(p)-5):
        if p[o]==0xE8:
            r=struct.unpack_from('<i',p,o+1)[0]
            if 0x400000+o+5+r==target: hits.append(0x400000+o)
    return hits
a_sites=e8_sites(0x7CF7E8); a_fake=e8_sites(0x7CF7E9)
chk('A_E8_SITES_3', a_sites==[0x7C9406,0x7D0FD8,0x7D101C])
chk('A_FAKE_E8_SITES_0', a_fake==[])

# Card B: allocator window and helper body
chk('B_PUSH_GLOBAL_0xB782C4', raw(0x7C9430,6).hex()=='ff35c482b700')
chk('B_E8_CALL_0x7C9442', raw(0x7C943A,5).hex()=='e803000000' and 0x7C943A+5+3==0x7C9442)
chk('B_ENTRY16_0x7C9442', raw(0x7C9442,16).hex()=='837c2404e07722ff742404e81c000000')
body_b=raw(0x7C9442,0x2C)
chk('B_BODY_BYTES_44', len(body_b)==44 and body_b[-1]==0xC3)
ins=list(md.disasm(body_b,0x7C9442))
chk('B_BODY_INSN_COUNT_16', len(ins)==16)
chk('B_FIRST_RET_0x7C946D', ins[-1].address==0x7C946D and ins[-1].bytes.hex()=='c3')
chk('B_READ_ESP4_0x7C9442', raw(0x7C9442,5).hex()=='837c2404e0')
chk('B_READ_ESP8_0x7C9457', raw(0x7C9457,4).hex()=='39442408')
chk('B_POP_ECX_CLEANUP', raw(0x7C9454,1).hex()=='59' and raw(0x7C9468,1).hex()=='59')
chk('B_BYTE_AFTER_RET_0x56', raw(0x7C946E,1).hex()=='56')
b_sites=e8_sites(0x7C9442); b_fake=e8_sites(0x7C9443)
chk('B_E8_SITES_2', b_sites==[0x7C8E1D,0x7C943A])
chk('B_FAKE_E8_SITES_0', b_fake==[])

# Card B: global literal census (raw scan; 3 refs all reads by prior bytes)
needle=struct.pack('<I',0xB782C4); offs=[]; pos=0
while True:
    k=p.find(needle,pos)
    if k<0: break
    offs.append(k); pos=k+1
chk('B_GLOBAL_LITERAL_REFS_3', offs==[0x3C9432,0x3D105B,0x3D33D7])
chk('B_GLOBAL_CONTEXT_FF35', p[0x3C9430:0x3C9432]==b'\xff\x35')
chk('B_GLOBAL_CONTEXT_833D', p[0x3D1059:0x3D105B]==b'\x83\x3d' and p[0x3D33D5:0x3D33D7]==b'\x83\x3d')

# guard: no forbidden mutations and no CR drift in invariants
B=ROOT/'lead/next_re_20261117_r14'
for name,path,cr in [('R14',B/'R14_COMMON.md',1081),('LOCK',ROOT/'lead/LEAD_LOCK',137),
                     ('LEDGER',ROOT/'lead/GOAL_THREE_TARGETS_20261018.md',337),
                     ('BOARD',B/'STATUS_BOARD.md',0),('ARCHIVE',B/'BOARD_ARCHIVE.md',2952)]:
    chk(f'CR_{name}',path.read_bytes().count(b'\r')==cr)

print('CHECKS_TOTAL',len(results),'PASS',sum(1 for _,v in results if v),'FAIL',sum(1 for _,v in results if not v))
sys.exit(0 if all(v for _,v in results) else 1)
