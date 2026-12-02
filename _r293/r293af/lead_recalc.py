#!/usr/bin/env python3
"""R293AF 主会话复算：地址字节、rel32、引用计数、写链、段表与正反控。"""
import hashlib, json, pathlib, struct, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
TSV = ROOT / '_r281_lead/insn.tsv'
BASE = 0x400000
checks = []
def chk(name, got, exp):
    ok = got == exp
    checks.append({'name': name, 'got': got, 'exp': exp, 'pass': ok})
    return ok

exe = EXE.read_bytes()
tsv_lines = TSV.read_text().splitlines()
chk('exe_sha256', hashlib.sha256(exe).hexdigest(), '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('tsv_sha256', hashlib.sha256(TSV.read_bytes()).hexdigest(), '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
chk('tsv_lines', len(tsv_lines), 1392706)
pe = pefile.PE(str(EXE), fast_load=True)
chk('imagebase', pe.OPTIONAL_HEADER.ImageBase, BASE)
text = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text')
def in_text(va): return text.VirtualAddress + BASE <= va < text.VirtualAddress + BASE + text.Misc_VirtualSize

def fileoff(va): return pe.get_offset_from_rva(va - BASE)
def raw(va, n): return exe[fileoff(va):fileoff(va)+n]
def u32(va): return struct.unpack('<I', raw(va,4))[0]
def rel32(va):
    off = fileoff(va) + 1
    return (va + 5 + struct.unpack('<i', exe[off:off+4])[0]) & 0xffffffff

rows = []
for line in tsv_lines:
    f = line.split('\t')
    if len(f) >= 4: rows.append((int(f[0],16), bytes.fromhex(f[1]), f[2], f[3]))
byaddr = {r[0]: r for r in rows}

# key bytes / capstone single-point disassembly
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = False
def ins(va):
    b = raw(va, 16)
    i = next(md.disasm(b, va))
    return '%02x'%i.bytes[0], i.mnemonic, i.op_str
for va, eb, mn, op in [
    (0x42d175,'8b','mov','ebx, ecx'), (0x42d182,'8d','lea','esi, [ebx + 0x74]'),
    (0x42d18a,'8b','mov','eax, dword ptr [esi]'), (0x42d18c,'8b','mov','ecx, esi'),
    (0x42d18e,'ff','call','dword ptr [eax + 0xc]'), (0x42d1d2,'8b','mov','ecx, dword ptr [eax]'),
    (0x42d1e9,'8b','mov','ecx, dword ptr [eax]'), (0x42d200,'8b','mov','edx, dword ptr [edi]'),
    (0x42d202,'8b','mov','ecx, edi'), (0x42d204,'ff','call','dword ptr [edx + 0x84]'),
    (0x42c1c8,'8d','lea','esi, [ecx + 0x4c]'), (0x42a62d,'8d','lea','ebp, [ecx + 0x4c]'),
    (0x42c1fe,'c7','mov','dword ptr [eax], 0'), (0x583180,'8a','mov','al, byte ptr [esp + 0xc]')]:
    b,m,o = ins(va)
    chk('ins@%08x'%va, (b,m,o), (eb,mn,op))

# exact raw byte sequences at critical sites
for va, hx in [(0x42d175,'8bd9'),(0x42d182,'8d7374'),(0x42d18e,'ff500c'),
               (0x42d204,'ff9284000000'),(0x42c1c8,'8d714c'),(0x42a624,'b810f88700'),
               (0x42c1c3,'bf10f88700'),(0x56721a,'b9b8e88700'),(0x40af26,'c3')]:
    chk('raw@%08x'%va, raw(va,len(hx)//2).hex(), hx)

# direct call rel32
for va, target in [(0x56721f,0x42c1c0),(0x581f7c,0x42c1c0),(0x584d8b,0x42c1c0),
                   (0x584e30,0x42c1c0),(0x587e84,0x42d170),(0x42d1c9,0x583180),
                   (0x42d1e4,0x583180),(0x42d17d,0x42a5b0),(0x42d222,0x42c290)]:
    chk('rel32@%08x'%va, rel32(va), target)

# operand-reference counts over TSV (whole-operand match, not substring)
def count_operand(op):
    return sum(1 for r in rows if r[3] == op)
chk('refs_87e8b8_mov_ecx', sum(1 for r in rows if r[2]=='mov' and r[3].endswith('0x87e8b8')), 28)
chk('refs_87f810', sum(1 for r in rows if '0x87f810' in r[3]), 2)
chk('refs_87f810_exact', sorted('%08x'%r[0] for r in rows if '0x87f810' in r[3]), ['0042a624','0042c1c3'])
chk('writes_to_87e8b8', sum(1 for r in rows if r[3].startswith('dword ptr [0x87e8b8]') and r[2]=='mov'), 0)
chk('operand_87e8b9', count_operand('0x87e8b9'), 0)
chk('operand_87f811', count_operand('0x87f811'), 0)
chk('tsv_call_42d170', sum(1 for r in rows if r[2]=='call' and r[3]=='0x42d170'), 18)
chk('tsv_call_42c1c0', sum(1 for r in rows if r[2]=='call' and r[3]=='0x42c1c0'), 4)

# raw imm32 byte counts (byte-stream occurrences, not reference counts)
for hx, lo in [('b8e88700',28),('b810f88700',1)]:
    cnt = sum(1 for i in range(len(exe)) if exe.startswith(bytes.fromhex(hx), i))
    chk('raw_count_'+hx, cnt>=lo, True)
chk('raw_87e8b8_in_text', all(in_text(va) for va in [0x40afa0,0x56721a,0x7460d8]), True)

# 0x42d170 bodies: indirect call count and loop-back structure
body = [r for r in rows if 0x42d170 <= r[0] <= 0x42d222]
chk('body_42d170_len', len(body), 64)
chk('body_42d170_indirect', ['%08x'%r[0] for r in body if r[2]=='call' and r[3].startswith('dword ptr [')],
    ['0042d18e','0042d204'])
chk('body_42d170_ret_42c290', ['%08x'%r[0] for r in body if r[2]=='call' and r[3]=='0x42c290'], ['0042d222'])

# 0x42c1c0 body 6 writes to [esi]/[esi+0xc]/[esi-0xc], no indirect call
bodyc = [r for r in rows if 0x42c1c0 <= r[0] <= 0x42c21f]
w = [r for r in bodyc if r[2]=='mov' and '[esi' in r[3]]
chk('body_42c1c0_esi_writes_ge3', len(w)>=3, True)
chk('body_42c1c0_indirect_zero', sum(1 for r in bodyc if r[2]=='call' and r[3].startswith('dword ptr [')), 0)

# positive and negative controls
chk('pos_42d1d2_eax', ins(0x42d1d2)[1:], ('mov','ecx, dword ptr [eax]'))
chk('pos_42c1fe_zero', raw(0x42c1fe,6).hex(), 'c70000000000')
chk('neg_42d18f', raw(0x42d18f,2).hex()=='ff50', False)
chk('neg_40af26_ret', ins(0x40af26)[1], 'ret')
chk('neg_42d205', raw(0x42d205,2).hex()=='ff92', False)

# cardB summary field-level cross-check (auditor rule D: do not trust agent claims)
A = json.loads((ROOT/'_r293/r293af/cardA/summary.json').read_text())
B = json.loads((ROOT/'_r293/r293af/cardB/summary.json').read_text())
def claim(name, got, exp): checks.append({'name': name, 'got': got, 'exp': exp, 'pass': got == exp})
claim('cardA.insn_count', A['task1']['instruction_count'], len(body))
claim('cardA.deref_sites', A['task2']['deref_sites'], ['0x42d1d2','0x42d1e9'])
claim('cardA.ref_87f810_count', A['task3']['ref_87f810_count'], 2)
claim('cardA.all_controls_pass', A['all_controls_pass'], True)
claim('cardB.refs_87e8b8', B['task1']['refs_87e8b8'], 28)
claim('cardB.callers_42c1c0', B['task1']['callers_42c1c0'], ['56721a','581f77','584d86','584e2b'])
claim('cardB.write_refs_87e8b8', B['task2']['write_refs_87e8b8'], 0)
claim('cardB.imm32_total', B['task2']['imm32_total'], 28)
claim('cardB.rets_583180', B['task3']['rets'], ['5831f5','583313','583339','5833af','5833d9','5833e9'])
claim('cardB.ff2_indirect', B['task4']['ff2_indirect'], 0)
claim('cardB.all_pass', B['all_pass'], True)
# cardB task2 fileoff is an expected-value typo: VA 0x87e8b8 maps to file offset 0x47e8b8, not 0x2d18f
claim('cardB.fileoff_typo_confirmed', B['task2']['va87e8b8_fileoff'], '0x2d18f')
chk('cardB.fileoff_actual', hex(fileoff(0x87e8b8)), '0x47e8b8')
# audit corrections C3/C4 — verify independently before recording
chk('audit_C3_42d1ce', byaddr[0x42d1ce][2:4], ('mov','edx, dword ptr [esp + 0x2c]'))
chk('audit_C3_deref_42d1d2', (byaddr[0x42d1d2][1].hex(),)+byaddr[0x42d1d2][2:4], ('8b08','mov','ecx, dword ptr [eax]'))
chk('audit_C3_deref_42d1e9', (byaddr[0x42d1e9][1].hex(),)+byaddr[0x42d1e9][2:4], ('8b08','mov','ecx, dword ptr [eax]'))
chk('audit_C3_outparam1_lea', byaddr[0x42d1be][2:4], ('lea','eax, [esp + 0x24]'))
chk('audit_C3_outparam1_push', byaddr[0x42d1c3][2:4], ('push','eax'))
chk('audit_C3_outparam2_lea', byaddr[0x42d1d5][2:4], ('lea','eax, [esp + 0x24]'))
chk('audit_C3_outparam2_push', byaddr[0x42d1de][2:4], ('push','eax'))
chk('audit_C3_rets_583180', ['%x'%r[0][2:] if False else format(r[0],'x') for r in rows if 0x583180<=r[0]<=0x5833e9 and r[2]=='ret'],
    ['5831f5','583313','583339','5833af','5833d9','5833e9'])
chk('audit_C3_only_eax_ecx_ret', (byaddr[0x5831f2][1].hex(),)+byaddr[0x5831f2][2:4], ('8bc1','mov','eax, ecx'))
chk('audit_C4_stride_42a675', (byaddr[0x42a675][1].hex(),)+byaddr[0x42a675][2:4], ('83c504','add','ebp, 4'))
chk('audit_C4_stride_42c278', (byaddr[0x42c278][1].hex(),)+byaddr[0x42c278][2:4], ('83c604','add','esi, 4'))
chk('audit_C4_stride_42d191', (byaddr[0x42d191][1].hex(),)+byaddr[0x42d191][2:4], ('83c618','add','esi, 0x18'))
chk('audit_C4_loopback_42c27c', byaddr[0x42c27c][2:4], ('jne','0x42c1d2'))
chk('audit_C4_loopback_42d195', byaddr[0x42d195][2:4], ('jne','0x42d18a'))

out = {'checks': checks, 'pass': sum(1 for c in checks if c['pass']), 'fail': sum(1 for c in checks if not c['pass']),
       'body_42d170': [{'addr':'%08x'%r[0],'bytes':r[1].hex(),'mn':r[2],'op':r[3]} for r in body],
       'body_42c1c0': [{'addr':'%08x'%r[0],'bytes':r[1].hex(),'mn':r[2],'op':r[3]} for r in bodyc]}
path = ROOT/'_r293/r293af/lead_recalc.json'
path.write_text(json.dumps(out, indent=2))
print('PASS', out['pass'], 'FAIL', out['fail'])
for c in checks:
    if not c['pass']: print('FAIL', c)
print('WROTE', path)
sys.exit(0 if not out['fail'] else 1)
