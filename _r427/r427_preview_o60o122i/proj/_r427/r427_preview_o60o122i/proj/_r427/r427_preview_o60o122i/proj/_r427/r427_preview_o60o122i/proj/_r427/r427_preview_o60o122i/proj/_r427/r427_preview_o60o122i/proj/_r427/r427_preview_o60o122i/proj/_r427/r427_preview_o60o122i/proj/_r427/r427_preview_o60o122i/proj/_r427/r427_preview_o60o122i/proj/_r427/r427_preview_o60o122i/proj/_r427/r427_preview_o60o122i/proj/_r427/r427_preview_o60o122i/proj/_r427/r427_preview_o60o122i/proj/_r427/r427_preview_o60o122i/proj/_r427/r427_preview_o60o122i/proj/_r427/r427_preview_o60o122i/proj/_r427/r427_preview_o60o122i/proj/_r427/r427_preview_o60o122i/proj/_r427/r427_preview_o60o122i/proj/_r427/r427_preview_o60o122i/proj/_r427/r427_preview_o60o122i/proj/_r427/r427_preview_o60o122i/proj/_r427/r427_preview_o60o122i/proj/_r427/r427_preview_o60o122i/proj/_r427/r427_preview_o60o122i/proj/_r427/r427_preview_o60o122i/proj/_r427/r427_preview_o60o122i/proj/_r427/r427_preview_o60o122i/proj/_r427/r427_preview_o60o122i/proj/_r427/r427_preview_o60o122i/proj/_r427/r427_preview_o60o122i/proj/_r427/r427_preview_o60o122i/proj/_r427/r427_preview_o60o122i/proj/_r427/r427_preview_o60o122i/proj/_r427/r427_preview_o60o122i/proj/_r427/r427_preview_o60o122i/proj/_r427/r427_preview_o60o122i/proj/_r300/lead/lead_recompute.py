import hashlib, struct, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BIN = ROOT / 'ra2bench/gamemd.exe'
TSV = ROOT / '_r281_lead/insn.tsv'
EXP_BIN = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXP_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
data = BIN.read_bytes()
tsv_bytes = TSV.read_bytes()
checks = []
def chk(name, got, exp):
    ok = got == exp
    checks.append((name, ok, got, exp))
    print(('PASS' if ok else 'FAIL'), name, 'got=', got, 'exp=', exp)

chk('bin_sha256', hashlib.sha256(data).hexdigest(), EXP_BIN)
chk('tsv_sha256', hashlib.sha256(tsv_bytes).hexdigest(), EXP_TSV)
chk('tsv_rows', tsv_bytes.count(b'\n'), 1392706)

# PE section table
pe_off = struct.unpack_from('<I', data, 0x3c)[0]
assert data[pe_off:pe_off+4] == b'PE\0\0'
coff = pe_off + 4
nsec = struct.unpack_from('<H', data, coff+2)[0]
opt_size = struct.unpack_from('<H', data, coff+16)[0]
opt = coff + 20
imagebase = struct.unpack_from('<I', data, opt+28)[0]
secs = []
for i in range(nsec):
    o = opt + opt_size + i*40
    name = data[o:o+8].rstrip(b'\0').decode('ascii','replace')
    vsize, va, rawsize, rawptr = struct.unpack_from('<IIII', data, o+8)
    secs.append((name, va, vsize, rawptr, rawsize))
chk('imagebase', hex(imagebase), '0x400000')
chk('section_names', [s[0] for s in secs], ['.text','.rdata','.data','.rsrc','.detour'])

def va2raw(va):
    rva = va - imagebase
    for name, sva, vsize, rawptr, rawsize in secs:
        if sva <= rva < sva + max(vsize, rawsize):
            off = rawptr + (rva - sva)
            if off < len(data):
                return off
    return None

def hexbytes(va, n):
    off = va2raw(va)
    return None if off is None else data[off:off+n].hex()

# Card A byte anchors
chk('A_0x87bf50_16', hexbytes(0x87bf50,16), 'e08bb70000000000e08bb70001010000')
chk('A_0x87bf60_16', hexbytes(0x87bf60,16), '00000000000000000010000000000000')
chk('A_0x87bf70_dwords', struct.unpack('<2I', bytes.fromhex(hexbytes(0x87bf70+0x10,8))), (1,0))
chk('A_0x87bf90_dwords', struct.unpack('<2I', bytes.fromhex(hexbytes(0x87bf90+0x10,8))), (2,0))
chk('A_0x87c1b0_16', hexbytes(0x87c1b0,16), '00'*16)
chk('A_0x87c1d0_16', hexbytes(0x87c1d0,16), '20059319000000000000000000000000')

# Capstone instruction bytes for loops A/B and dispatcher
md = Cs(CS_ARCH_X86, CS_MODE_32)
def dis(va, n):
    out=[]
    for i in md.disasm(data[va2raw(va):va2raw(va)+n], va):
        out.append((hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str))
    return out
loopA = dis(0x7cb390, 0x30)
expA = [
 ('0x7cb390','33c9','xor','ecx, ecx'),
 ('0x7cb392','b850bf8700','mov','eax, 0x87bf50'),
 ('0x7cb397','8b15c48bb700','mov','edx, dword ptr [0xb78bc4]'),
 ('0x7cb39d','890411','mov','dword ptr [ecx + edx], eax'),
 ('0x7cb3a0','83c020','add','eax, 0x20'),
 ('0x7cb3a3','83c104','add','ecx, 4'),
 ('0x7cb3a6','3dd0c18700','cmp','eax, 0x87c1d0'),
 ('0x7cb3ab','7cea','jl','0x7cb397'),
]
chk('A_loopA_insns', loopA[:8], expA)
loopB = dis(0x7cb3ad, 0x40)
chk('A_loopB_len_at_least', len(loopB) >= 15, True)
chk('A_loopB_first', loopB[0], ('0x7cb3ad','33c9','xor','ecx, ecx'))
chk('A_loopB_base', loopB[1], ('0x7cb3af','ba60bf8700','mov','edx, 0x87bf60'))
chk('A_loopB_bound', next(i for i in loopB if i[0]=='0x7cb3db'), ('0x7cb3db','81fac0bf8700','cmp','edx, 0x87bfc0'))
chk('A_loop_slots', ((0x87c1d0-0x87bf50)//0x20, (0x87bfc0-0x87bf60)//0x20), (20,3))

# TSV exact references
lines = tsv_bytes.decode('utf-8', 'replace').splitlines()
fields = [ln.split('\t') for ln in lines]
def refs(token):
    return [(f[0], f[1], f[2], f[3]) for f in fields if len(f)>=4 and token.lower() in f[3].lower()]
chk('A_ref_87bf50', refs('0x87bf50'), [
 ('7cb392','b850bf8700','mov','eax, 0x87bf50'),
 ('7cb3fd','b950bf8700','mov','ecx, 0x87bf50'),
 ('7cb44f','b950bf8700','mov','ecx, 0x87bf50')])
chk('A_ref_87bf60', refs('0x87bf60'), [('7cb3af','ba60bf8700','mov','edx, 0x87bf60')])
chk('A_ref_87c1b0_count', len(refs('0x87c1b0')), 2)
chk('A_ref_87c1d0_count', len(refs('0x87c1d0')), 3)

# E8 rel32 byte scan helper in .text
text = next(s for s in secs if s[0]=='.text')
def e8_callers(target_addr):
    _, srva, _vsize, rawptr, rawsize = text
    blob = data[rawptr:rawptr+rawsize]
    out=[]
    for i in range(len(blob)-5):
        if blob[i] == 0xe8:
            dest = (imagebase + srva + i + 5 + struct.unpack_from('<i', blob, i+1)[0]) & 0xffffffff
            if dest == target_addr:
                out.append(imagebase + srva + i)
    return out
callers_9442 = e8_callers(0x7c9442)
chk('B_callers_0x7c9442', callers_9442, [0x7c8e1d,0x7c943a])
chk('B_callers_count_0x7c8e17', len(e8_callers(0x7c8e17)), 2832)
chk('B_callers_count_0x7c9430', len(e8_callers(0x7c9430)), 54)

# B forwarding-body bytes and stack depth accounting
chk('B_body_0x7c8e17', [(a,m,o) for a,b,m,o in dis(0x7c8e17,14)], [
 ('0x7c8e17','push','1'),
 ('0x7c8e19','push','dword ptr [esp + 8]'),
 ('0x7c8e1d','call','0x7c9442'),
 ('0x7c8e22','pop','ecx'),
 ('0x7c8e23','pop','ecx'),
 ('0x7c8e24','ret','')])
chk('B_body_0x7c9430', [(a,m,o) for a,b,m,o in dis(0x7c9430,18)], [
 ('0x7c9430','push','dword ptr [0xb782c4]'),
 ('0x7c9436','push','dword ptr [esp + 8]'),
 ('0x7c943a','call','0x7c9442'),
 ('0x7c943f','pop','ecx'),
 ('0x7c9440','pop','ecx'),
 ('0x7c9441','ret','')])
chk('B_callee_0x7c9442', [(a,b,m,o) for a,b,m,o in dis(0x7c9442,0x20)][:3], [
 ('0x7c9442','837c2404e0','cmp','dword ptr [esp + 4], -0x20'),
 ('0x7c9447','7722','ja','0x7c946b'),
 ('0x7c9449','ff742404','push','dword ptr [esp + 4]')])
chk('B_threshold_cmp', [(a,b,m,o) for a,b,m,o in dis(0x7c9473,7)][0],
    ('0x7c9473','3b3584c58700','cmp','esi, dword ptr [0x87c584]'))
chk('B_threshold_bytes', hexbytes(0x87c584,4), 'f8030000')

# Numeric consistency of key counts
chk('A_dispatcher_index_span', (0x2f-0x1c+1), 20)
chk('B_positive_control_lea', any(f[0]=='5d85ae' and f[1]=='8d04ad00000000' for f in fields), True)
chk('B_negative_fake_0x7c8e18', any(f[0]=='7c8e18' for f in fields), False)
chk('B_negative_fake_0x7c9431', any(f[0]=='7c9431' for f in fields), False)

print('\nTOTAL', len(checks), 'PASS', sum(1 for c in checks if c[1]), 'FAIL', sum(1 for c in checks if not c[1]))
sys.exit(0 if all(c[1] for c in checks) else 1)
