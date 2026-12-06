#!/usr/bin/env python3
# R471 read-only post-write verification. Replaces the checker-log with corrected
# note-prefix / UTF-8 / C16-cap predicates; no files are modified except this log.
import os, re, ast, struct, hashlib, subprocess
from pathlib import Path

BASE = Path('/home/t628/projects/ra2-campaign-forge')
R = BASE / '_r471'; GATE = BASE / 'lead/next_re_20261117_r14'; BAK = BASE / 'R17_LEAD_BASELINE'
EXE = BASE / 'ra2bench/gamemd.exe'; COMMON = GATE / 'R14_COMMON.md'
LEDGER = BASE / 'lead/GOAL_THREE_TARGETS_20261018.md'; LOCK = BASE / 'lead/LEAD_LOCK'
BOARD = GATE / 'STATUS_BOARD.md'; ARCHIVE = GATE / 'BOARD_ARCHIVE.md'; CHECK = GATE / 'check_disc.py'
TWELVE = [3, 4, 11, 12, 13, 14, 15, 17, 22, 26, 27, 28]
res_lines = []
def rec(name, cond, detail=''):
    res_lines.append('%s %s%s' % ('PASS' if cond else 'FAIL', name, (' ' + str(detail)) if detail else ''))
def rd(p): return Path(p).read_bytes()
def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b'\r')

# Identity and backups (old sha asserted against the wx backup made before the write).
b = rd(EXE)
rec('EXE sha', sha(b) == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha(b))
rec('EXE length', len(b) == 4825360, str(len(b)))
old_sha = {
 'R14_COMMON.md.R471_20261207.common.wx.bak': '5ad0f88227710ecf',
 'GOAL_THREE_TARGETS_20261018.md.R471_20261207.ledger.wx.bak': '53de5a02068200fa',
 'LEAD_LOCK.R471_20261207.lock.wx.bak': '462ee1b385f3584f',
 'STATUS_BOARD.md.R471_20261207.pre471_archive.wx.bak': '9cf33aa501811989',
 'BOARD_ARCHIVE.md.R471_20261207.pre471.wx.bak': '3502f62ee2acbd27',
 'STATUS_BOARD.md.R471_20261207.board.wx.bak': 'd5423851870d1663',
}
for name, want in old_sha.items():
    p = BAK / name
    rec('wx backup ' + name[:34], p.exists() and sha(rd(p)).startswith(want), sha(rd(p))[:16] if p.exists() else 'missing')

# Card artifact hashes.
for fn, want in [('cardA_forensic.py','70d9869c39a34ced'),('cardA_evidence.txt','1817f4f27e9563e5'),
                 ('cardA_summary.md','26db8bf58c55f527')]:
    rec('card artifact ' + fn, sha(rd(R/fn)).startswith(want), sha(rd(R/fn))[:16])
bev = (R/'cardB_evidence.txt').read_text(errors='replace')
rec('cardB evidence present', len(bev.splitlines()) > 300, str(len(bev.splitlines())))
rec('cardB summary present', (R/'cardB_summary.md').stat().st_size > 3000)

# Re-derive import identity manually.
import pefile
pe = pefile.PE(data=b, fast_load=False); IB = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def rva2off(rva):
    for va, vsize, rp, rs in secs:
        if va <= rva < va + max(vsize, rs): return rp + rva - va
    return rva if rva < pe.OPTIONAL_HEADER.SizeOfHeaders else None
def cstr(off):
    e = b.find(b'\0', off); return b[off:e].decode('latin1')
off = rva2off(pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].VirtualAddress); found = None
while True:
    oft, tds, fwd, name_rva, ft = struct.unpack_from('<IIIII', b, off)
    if (oft,tds,fwd,name_rva,ft) == (0,0,0,0,0): break
    dll = cstr(rva2off(name_rva)); scan = oft or ft; soff = rva2off(scan); ti = 0
    while True:
        val = struct.unpack_from('<I', b, soff + 4*ti)[0]
        if val == 0: break
        if IB + ft + 4*ti == 0x7E12A4:
            nbo = rva2off(val)
            found = (dll, ti, struct.unpack_from('<H', b, nbo)[0], cstr(nbo+2),
                     b[nbo:nbo+2+len(cstr(nbo+2))+1].hex())
        ti += 1
    off += 20
rec('HeapReAlloc manual identity', found == ('KERNEL32.dll', 117, 0x1A2, 'HeapReAlloc',
    'a201486561705265416c6c6f6300'), str(found))
def scan(pat):
    out=[]; st=0
    while True:
        k=b.find(pat,st)
        if k<0: return out
        out.append(k); st=k+1
vas=[IB+o for o in scan(bytes.fromhex('ff15a4127e00'))]
rec('HeapReAlloc anchors', vas == [0x7CFE44,0x7D104D], ','.join(hex(x) for x in vas))
for hx in ('ff15a5127e00','ff15a6127e00','ff15a4127e01','deadbeef'):
    rec('negative '+hx, len(scan(bytes.fromhex(hx))) == 0, str(len(scan(bytes.fromhex(hx)))))
rec('HeapFree positive', [IB+o for o in scan(bytes.fromhex('ff157c127e00'))] ==
    [0x7C9428,0x7CFAAC,0x7CFEA9,0x7D034F])

# Detail disasm at two small windows.
import capstone, capstone.x86_const as xc
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
for va, entry, store in [(0x7CFE44, None, 0x7CFE55), (0x7D104D, 0x7D0F45, 0x7D1053)]:
    o=va-IB; ins=list(md.disasm(b[o-0x80:o+0x80], IB+o-0x80)); ci=next(i for i,x in enumerate(ins) if x.address==va)
    rec('call @%X'%va, ins[ci].mnemonic=='call' and '0x7e12a4' in ins[ci].op_str)
    pro=[IB+k for k in range(max(0,o-0x300),o) if b[k:k+3]==bytes.fromhex('558bec')]
    rec('prologue @%X'%va, (pro[-1] if pro else None)==entry, hex(pro[-1]) if pro else 'NOT FOUND')
    st=None
    for x in ins[ci+1:]:
        ops=x.operands
        if any(op.type==xc.X86_OP_REG and op.reg==xc.X86_REG_EAX and op.access & capstone.CS_AC_READ for op in ops):
            if any(op.access & capstone.CS_AC_WRITE for op in ops): st=x.address; break
    rec('EAX store @%X'%va, st==store, hex(st) if st else 'none')
ev = (R/'cardA_evidence.txt').read_text(errors='replace')
rec('disjoint store domains', 'dword ptr [0xb78b98], eax' in ev and 'mov      edi, eax' in ev)
rec('E8 xref zero claim', '0x7CFE44 (call-site #1                      ) : 0' in ev and '0x7D104D (call-site #2                      ) : 0' in ev and '0x7D0F45 (prologue entry for call-site #2   ) : 0' in ev)
mdl = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
targets={0x7CFE44:0,0x7D104D:0,0x7D0F45:0}
for base in range(IB+0x1000, IB+0x1000+0x3E0000, 0x10000):
    end=min(base+0x10000, IB+0x1000+0x3E0000)
    for x in mdl.disasm_lite(b[base-IB:end-IB], base):
        if x[1]=='call' and x[2].startswith('0x'):
            try: d=int(x[2],16)
            except ValueError: continue
            if d in targets: targets[d]+=1
rec('independent E8 xrefs zero', all(v==0 for v in targets.values()), str(targets))

# Gate state after four-piece append. Notes are indented by two spaces.
p = subprocess.run(['python3','check_disc.py'], cwd=str(GATE), stdout=subprocess.PIPE,
                   stderr=subprocess.STDOUT, timeout=120)
out = p.stdout.decode('utf-8', errors='replace')
notes = [x.strip() for x in out.splitlines() if x.strip().startswith('NOTE ')]
rec('gate rc', p.returncode==0, str(p.returncode))
rec('gate FAIL lines', not re.search(r'^FAIL\s', out, re.M))
for key, label in [('gap(claims-none, can never FAIL)=12','C11b registry'),
                   ('ok=0 fail=0 frozen-unverifiable=12 claims-none=19','C11 col7 census'),
                   ('zero is STRUCTURAL','C18 structural'),
                   ('13b63059811ca193 (OK)','C16 floor pin')]:
    rec('gate '+label, any(key in x for x in notes))
unp = [x for x in notes if 'C16 per-section floors' in x and 'unpinned 2' in x]
rec('gate C16 unpinned=2 at MAX', bool(unp), unp[0][:120] if unp else 'none')
for n in TWELVE:
    rec('id %d no FAIL'%n, not re.search(r'^FAIL\s+C11 id %d\b'%n, out, re.M))
src = CHECK.read_text(); tree=ast.parse(src); consts={}
for node in tree.body:
    if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
        try: consts[node.targets[0].id]=ast.literal_eval(node.value)
        except Exception: pass
rec('C11_LANDABLE AST', sorted(consts['C11_LANDABLE'])==TWELVE)
rec('C11B_PIN_GAP AST', consts['C11B_PIN_GAP']==TWELVE)
rows=[]
for line in (GATE/'DISC_RECHECK.tsv').read_text(encoding='utf-8').splitlines():
    q=line.split('\t')
    if len(q)==7 and q[0].strip().isdigit(): rows.append(q)
you=sorted(int(r[0]) for r in rows if r[6].strip().startswith('有'))
none=sorted(int(r[0]) for r in rows if r[6].strip().startswith('无'))
rec('claims-有 frozen set', you==[1,2,5,6,7,8,9,10,18,20,24,25])
rec('claims-无 count', len(none)==19, str(len(none)))
rec('twelve all claims-none', all(n in none for n in TWELVE))
cb=[x for x in bev.splitlines() if re.match(r'\s+id\s+\d+\s+\|',x)]
rec('POS-A 12/12', sum('POS-A(selfdesc) FAIL=True' in x for x in cb)==12)
rec('POS-B 12/12', sum('POS-B(cleared)  FAIL=True' in x for x in cb)==12)
rec('NEG 12/12', sum('NEG(current)    no-id-FAIL=True' in x for x in cb)==12)
r129=[x for x in bev.splitlines() if re.match(r'\s+id\s+\d+: FAIL\s+C11 id \d+.*\(R129\)',x)]
rec('R129 focus 12/12', len(r129)==12, str(len(r129)))

# Four-piece state and exact header (UTF-8, not Latin-1).
for nm,p2,want in [('COMMON',COMMON,1081),('LEDGER',LEDGER,337),('LOCK',LOCK,137),('BOARD',BOARD,0),('ARCHIVE',ARCHIVE,2952)]:
    rec('CR '+nm, cr(rd(p2))==want, '%d/%d'%(cr(rd(p2)),want))
rec('board lines <=300', len(rd(BOARD).splitlines())<=300, str(len(rd(BOARD).splitlines())))
rec('common 2.759', b'## 2.759 ' in rd(COMMON))
rec('ledger 1805', '## §1805 ' in LEDGER.read_text(encoding='utf-8'))
rec('ledger C16 unpinned=2', 'unpinned=2（新增 759 节未钉）仍在 MAX=2 内' in LEDGER.read_text(encoding='utf-8'))
locktxt = LOCK.read_text(encoding='utf-8')
rec('lock ADH R471 header', '## ADH · R17 第 471 轮（2026-12-07）· ' in locktxt)
rec('board R471', '## R17 第 471 轮（2026-12-07）' in BOARD.read_text(encoding='utf-8'))
ps = subprocess.run(['ps','-eo','args'],stdout=subprocess.PIPE,text=True).stdout
orphans = [x for x in ps.splitlines() if re.search(r'cardA_forensic\.py|cardB_collect|main_recompute_final\.py',x) and 'ps -eo' not in x]
rec('no orphan forensic processes', not orphans, str(orphans[:2]))

summary='\n'.join(res_lines)+'\n'
(R/'main_recompute_final.txt').write_text(summary,encoding='utf-8')
print(summary,end='')
print('PASS total',sum(1 for x in res_lines if x.startswith('PASS')),'/',len(res_lines))
