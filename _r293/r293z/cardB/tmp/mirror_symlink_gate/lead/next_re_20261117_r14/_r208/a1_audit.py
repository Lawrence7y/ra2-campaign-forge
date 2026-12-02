import json, struct, hashlib, capstone, pefile, re
from capstone import x86 as X

PATH = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
OUT = '/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r208/a1_audit.json'
raw = open(PATH, 'rb').read()
SHA = hashlib.sha256(raw).hexdigest()
PE = pefile.PE(PATH, fast_load=True)
IB = PE.OPTIONAL_HEADER.ImageBase
SECS = [(s.Name.rstrip(b'\0').decode(), IB + s.VirtualAddress, s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData) for s in PE.sections]


def fs(va):
    for t in SECS:
        if t[1] <= va < t[1] + max(t[2], t[4]):
            return t
    return None


def rd(va, n):
    t = fs(va)
    if not t:
        return None
    _, v, vs, pr, rs = t
    if va - v >= rs:
        return b'\x00' * n
    k = min(n, rs - (va - v))
    d = raw[pr + (va - v):pr + (va - v) + k]
    return d + b'\x00' * (n - len(d))


def u32(va):
    b = rd(va, 4)
    return struct.unpack('<I', b)[0] if b and len(b) == 4 else None


TV = [s for s in SECS if s[0] == '.text'][0]
TEXT_VA, TEXT_SZ, TEXT_PR = TV[1], TV[2], TV[3]
TEXT_END = TEXT_VA + TEXT_SZ
CODE = raw[TEXT_PR:TEXT_PR + TEXT_SZ]

mdl = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); mdl.detail = False
mdd = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); mdd.detail = True


def dec(a):
    b = raw[TEXT_PR + (a - TEXT_VA):TEXT_PR + (a - TEXT_VA) + 16]
    for i in mdd.disasm(b, a, 1):
        return i
    return None


def body(e, maxn=4000):
    seen, out, st = set(), [], [e]
    while st and len(out) < maxn:
        a = st.pop()
        if a in seen or not (TEXT_VA <= a < TEXT_END):
            continue
        i = dec(a)
        if i is None:
            continue
        seen.add(a); out.append(i)
        nx = a + i.size; mn = i.mnemonic
        if mn.startswith('ret') or mn.startswith('iret'):
            continue
        if mn == 'jmp':
            if i.operands and i.operands[0].type == X.X86_OP_IMM:
                st.append(i.operands[0].imm)
            continue
        if mn.startswith('j'):
            if i.operands and i.operands[0].type == X.X86_OP_IMM:
                st.append(i.operands[0].imm)
            st.append(nx); continue
        st.append(nx)
    out.sort(key=lambda x: x.address)
    return out


def fsum(e):
    b = body(e)
    return dict(n=len(b), lo=hex(b[0].address), end=hex(b[-1].address + b[-1].size),
                rets=[[hex(i.address), i.bytes.hex(), (i.op_str or '')] for i in b if i.mnemonic.startswith('ret')],
                calls=[[i.op_str, hex(i.operands[0].imm) if i.operands and i.operands[0].type == X.X86_OP_IMM else i.op_str]
                       for i in b if i.mnemonic == 'call']), b


def writes(b):
    out = []
    for i in b:
        if not i.operands or i.operands[0].type != X.X86_OP_MEM:
            continue
        if i.mnemonic in ('cmp', 'test', 'lea', 'push', 'call', 'jmp', 'nop', 'bt'):
            continue
        o = i.operands[0]
        src = i.operands[1] if len(i.operands) > 1 else None
        if src is None:
            continue
        if src.type == X.X86_OP_IMM:
            val = src.imm; kind = 'imm'
        elif src.type == X.X86_OP_REG:
            val = i.reg_name(src.reg); kind = 'reg'
        else:
            val = i.op_str; kind = 'other'
        out.append(dict(a=hex(i.address), mn=i.mnemonic, base=i.reg_name(o.mem.base) if o.mem.base else None,
                        idx=i.reg_name(o.mem.index) if o.mem.index else None,
                        disp=o.mem.disp, w=o.size, kind=kind, val=(hex(val) if isinstance(val, int) else val)))
    return out


def rtti(vt):
    col = u32(vt - 4); td = u32(col + 0xc) if col else None
    nm = None
    if td:
        b = rd(td + 8, 160)
        if b:
            nm = b.split(b'\0')[0].decode('latin1')
    return dict(vt=hex(vt), col=hex(col) if col else None, td=hex(td) if td else None, name=nm)


def slots(vt, maxn=48):
    v = []
    for k in range(maxn):
        x = u32(vt + 4 * k)
        if x is None or not (TEXT_VA <= x < TEXT_END):
            return v, x
        v.append(x)
    return v, None


# ---------------- one linear scan of .text (byte resync) ----------------
VT_IMM = (0x7eac08, 0x7eabe8, 0x7eabc8, 0x7eac28, 0x7eac88, 0x7eac48, 0x7eaca8, 0x7eac68, 0x7eacc8,
          0x7ea024, 0x7ea044, 0x7e4dd8)
vtsites, calls_of, glob = [], {}, []
pos = 0; NINS = 0
while pos < TEXT_SZ:
    moved = False
    for a, sz, mn, ops in mdl.disasm_lite(CODE[pos:], TEXT_VA + pos):
        moved = True; pos = a - TEXT_VA + sz; NINS += 1
        lo = ops.lower()
        for v in VT_IMM:
            if hex(v) in lo:
                vtsites.append([hex(a), mn, ops, hex(v)])
        if '0x8b41' in lo:
            glob.append([hex(a), mn, ops])
        if mn == 'call' and ops and ops[0] not in '[':
            try:
                calls_of.setdefault(int(ops.split(',')[0], 16), []).append(a)
            except ValueError:
                pass
    if not moved:
        pos += 1

CALLS_5113F0 = [hex(x) for x in calls_of.get(0x5113f0, [])]
CALLS_6A46D0 = [hex(x) for x in calls_of.get(0x6a46d0, [])]
CALLS_6A4550 = [hex(x) for x in calls_of.get(0x6a4550, [])]

R = {'card': 'R208-A1-AUDIT', 'role': 'audit', 'family': 'deepseek', 'verdicts': {}}
V = R['verdicts']

# A1
s1, b1 = fsum(0x512dc0)
V['A1'] = dict(verdict='TRUE' if (s1['n'] == 27 and s1['end'] == '0x512e1d' and s1['rets'] == [['0x512e1a', 'c20800', '8']]) else 'FALSE',
               measured=dict(n=s1['n'], lo=s1['lo'], end=s1['end'], rets=s1['rets']))
# A2
w1 = writes(b1)
vf1 = [(w['a'], w['val']) for w in w1 if w['signature'] if False] if False else [(w['a'], w['val']) for w in w1 if w['base'] == 'esi' and w['disp'] == 0 and w['kind'] == 'imm']
r2 = [rtti(0x7eac28), rtti(0x7eac88)]
V['A2'] = dict(verdict='TRUE' if ([x[1] for x in vf1] == ['0x7eac28', '0x7eac88'] and
                                  [x['name'] for x in r2] == ['.?AV?$VectorClass@PBVInfantryTypeClass@@@@',
                                                              '.?AV?$DynamicVectorClass@PBVInfantryTypeClass@@@@']) else 'FALSE',
               measured=dict(vfptr_write_order=vf1, rtti=r2,
                             scheme='COL=u32(vt-4); TD=u32(COL+0xc); name@TD+8'))
# A3
s19, b19 = fsum(0x513190); s56, b56 = fsum(0x513560)


def norm(b):
    return [i.mnemonic + ' ' + re.sub(r'0x[0-9a-f]+', 'IMM', i.op_str) for i in b]


iso19 = norm(b19) == norm(b1); iso56 = norm(b56) == norm(b1)
w19 = [(w['a'], w['val']) for w in writes(b19) if w['base'] == 'esi' and w['disp'] == 0 and w['kind'] == 'imm']
w56 = [(w['a'], w['val']) for w in writes(b56) if w['base'] == 'esi' and w['disp'] == 0 and w['kind'] == 'imm']
r3 = [rtti(0x7eac48), rtti(0x7eaca8), rtti(0x7eac68), rtti(0x7eacc8)]
V['A3'] = dict(verdict='TRUE' if (s19['n'] == 27 and s56['n'] == 27 and iso19 and iso56 and
                                  [x[1] for x in w19] == ['0x7eac48', '0x7eaca8'] and
                                  [x[1] for x in w56] == ['0x7eac68', '0x7eacc8'] and
                                  all(('Unit' in r3[i]['name']) if i < 2 else ('Aircraft' in r3[i]['name']) for i in range(4))) else 'FALSE',
               measured=dict(n_190=s19['n'], end_190=s19['end'], rets_190=s19['rets'],
                             n_560=s56['n'], end_560=s56['end'], rets_560=s56['rets'],
                             normalized_identical_190=iso19, normalized_identical_560=iso56,
                             vfptr_190=w19, vfptr_560=w56, rtti=r3))
# A4
A4 = {}
for vt in (0x7eac28, 0x7eac88, 0x7eac48, 0x7eaca8, 0x7eac68, 0x7eacc8):
    sl, nx = slots(vt)
    A4[hex(vt)] = dict(n=len(sl), slots=[hex(x) for x in sl], eighth=hex(nx) if nx else None,
                       rtti=rtti(vt)['name'])
V['A4'] = dict(verdict='TRUE' if all(A4[k]['n'] == 7 for k in A4) else 'FALSE', measured=A4)
# A5
s5, b5 = fsum(0x5113f0)
V['A5'] = dict(verdict='TRUE' if (s5['n'] == 147 and s5['end'] == '0x511648' and
                                  s5['rets'] == [['0x511637', 'c20400', '4'], ['0x511645', 'c20400', '4']]) else 'FALSE',
               measured=dict(n=s5['n'], lo=s5['lo'], end=s5['end'], rets=s5['rets']))
# A6
imm = [c[1] for c in s5['calls'] if c[1].startswith('0x')]
ind = [c[0] for c in s5['calls'] if not c[1].startswith('0x')]
V['A6'] = dict(verdict='TRUE' if (imm == ['0x410800', '0x5138f0', '0x513940', '0x513990', '0x410230'] and ind == ['dword ptr [edx + 8]']) else 'FALSE',
               measured=dict(calls_imm=imm, calls_ind=ind))
# A7
w5 = writes(b5)
vfh = [[w['a'], w['mn'], w['base'], hex(w['disp']) if isinstance(w['disp'], int) else w['disp'], w['val']]
       for w in w5 if isinstance(w['val'], str) and w['val'] in ('0x7eac08', '0x7eabe8', '0x7eabc8')]
lea = [[i.address and hex(i.address), i.mnemonic, i.op_str] for i in b5 if i.mnemonic == 'lea' and ('0x14c' in i.op_str or '0x168' in i.op_str or '0x184' in i.op_str)]
loader = [x for x in vtsites if 0x511650 <= int(x[0], 16) < 0x5116a0]
r7 = [rtti(0x7eac08), rtti(0x7eabe8), rtti(0x7eabc8)]
V['A7'] = dict(verdict='TRUE' if (len(lea) == 3 and len(vfh) == 3 and len(loader) == 3 and
                                  [x['name'] for x in r7] == ['.?AV?$TypeList@PBVInfantryTypeClass@@@@',
                                                              '.?AV?$TypeList@PBVUnitTypeClass@@@@',
                                                              '.?AV?$TypeList@PBVAircraftTypeClass@@@@']) else 'FALSE',
               measured=dict(container_bases=[hex(x) for x in (0x14c, 0x168, 0x184)],
                             spacing=[hex(0x168 - 0x14c), hex(0x184 - 0x168)],
                             lea_in_5113f0=lea, vfptr_writes_in_5113f0=vfh,
                             vfptr_rewrites_in_loader=loader, rtti=r7))
# A8
A8w = [[w['a'], w['base'], hex(w['disp']) if isinstance(w['disp'], int) else w['disp'], w['kind'], w['val']]
       for w in w5 if w['base'] == 'edi' and isinstance(w['disp'], int) and w['disp'] in (0x10, 0x14)]
ld18 = [[hex(a), mn, ops] for a, mn, ops in
        [tuple(x) for x in [] ]]
ld18 = []
a = 0x511650
while a < 0x512160:
    i = dec(a)
    if i is None:
        a += 1; continue
    if i.op_str and '[edi + 0x18]' in i.op_str:
        ld18.append([hex(i.address), i.mnemonic, i.op_str])
    a += i.size
ok_a8 = (len(A8w) == 6 and len(ld18) == 3 and
         [x[4] for x in A8w] == ['0xa', 'ebx', '0xa', 'ebx', '0xa', 'ebx'] and
         [x[2] for x in A8w] == ['0x14', '0x10', '0x14', '0x10', '0x14', '0x10'])
V['A8'] = dict(verdict='TRUE' if ok_a8 else 'FALSE',
               measured=dict(plus14_plus10_writes=A8w, loader_plus18_writes=ld18,
                             plus10_value='ebx（0x5113ff xor ebx, ebx ⇒ 0，寄存器承载非立即数）',
                             plus14_value='立即数 0xa',
                             plus18_source='ecx = [esp+0x28] / [esp+0x48]，即栈上临时容器的自身 +0x18 字段（0x511dee-0x511e02 / 0x511f24-0x511f38 / 0x51205a-0x51206c 三连写 +0x14/+0x10/+0x18）'))
# A9
b9 = [[w['a'], hex(w['disp']), w['kind'], w['val'], w['w']] for w in w5
      if w['base'] == 'esi' and isinstance(w['disp'], int) and 0x1a4 <= w['disp'] <= 0x1a8]
V['A9'] = dict(verdict='TRUE' if ([x[3] for x in b9] == ['0x41', 'bl', 'bl', '0x1', 'bl'] and
                                  [x[1] for x in b9] == ['0x1a4', '0x1a5', '0x1a6', '0x1a7', '0x1a8']) else 'FALSE',
               measured=dict(byte_writes=b9, ebx_zeroed_at='0x5113ff xor ebx, ebx'))
# A10
dbl = {}
for w in w5:
    if w['base'] == 'esi' and isinstance(w['disp'], int) and 0xc8 <= w['disp'] <= 0xfc:
        dbl[w['disp']] = (w['kind'], w['val'], w['a'])
flt = {}
for w in w5:
    if w['base'] == 'esi' and isinstance(w['disp'], int) and 0x100 <= w['disp'] <= 0x148:
        flt[w['disp']] = (w['kind'], w['val'], w['a'])
dlo = sorted([d for d in dbl if d % 8 == 0 and d <= 0xf8])
dhi = sorted([d for d in dbl if d % 8 == 4 and d <= 0xfc])
ok_a10 = (len(dlo) == 7 and len(dhi) == 7 and len(flt) == 19 and
          all(dbl[d][1] == 'ebx' for d in dlo) and
          all(dbl[d][1] == 'eax' for d in dhi) and
          all(flt[d][1] == 'eax' for d in flt))
V['A10'] = dict(verdict='TRUE' if ok_a10 else 'FALSE',
                measured=dict(dbl_low=[hex(d) for d in dlo], dbl_low_src='ebx(=0，0x5113ff xor)',
                              dbl_high=[hex(d) for d in dhi], dbl_high_src='eax=0x3ff00000（0x511422 一次性装载）',
                              float_slots=[hex(d) for d in sorted(flt)], float_src='eax=0x3f800000（0x511481 一次性装载）',
                              n_float=len(flt), encoding_note='0x3ff00000 / 0x3f800000 由 eax 承载，非逐槽立即数'))
# A11
obj = {}
for off in range(0, 0x1c, 4):
    t = fs(0x8b4120 + off)
    obj[hex(off)] = dict(va=hex(0x8b4120 + off), raw_val=u32(0x8b4120 + off),
                         sec=t[0], in_file_data=(0x8b4120 + off - t[1]) < t[4])
init = [[hex(a), mn, ops] for a, mn, ops in [(int(x[0], 16), x[1], x[2]) for x in glob if 0x4e6f60 <= int(x[0], 16) < 0x4e6fe0]]
dtor = [[hex(a), mn, ops] for a, mn, ops in [(int(x[0], 16), x[1], x[2]) for x in glob if 0x4e6fa0 <= int(x[0], 16) < 0x4e6fe0]]
setcap = fsum(0x4ec6e0)[0]
o0 = dec(0x4ec6f2); o1 = dec(0x4ec712); o2 = dec(0x4ec73e); o3 = dec(0x4ec745)
nxt = dict(vfptr_init=[x for x in glob if int(x[0], 16) in (0x4e677d, 0x4e67a8)])
V['A11'] = dict(verdict='PARTIAL',
                measured=dict(field_slots=obj, dvc_len=0x18,
                              init_fn=init, dtor_tail=dtor,
                              byte_0xc_usage=[[hex(o0.address), o0.mnemonic, o0.op_str, o0.bytes.hex()],
                                              [hex(o1.address), o1.mnemonic, o1.op_str, o1.bytes.hex()]],
                              byte_0xd_usage=[[hex(o2.address), o2.mnemonic, o2.op_str, o2.bytes.hex()],
                                              [hex(o3.address), o3.mnemonic, o3.op_str, o3.bytes.hex()]],
                              next_object_8b4138=nxt),
                note=('offsets/length TRUE；但 0xc/0xd 语义与断言相反：+0xc 在 0x4ec6f2 先置 0、'
                      '0x4ec712 置 1（IsInitialized），+0xd 在 0x4ec73e 被读、真则在 0x4ec745 调 0x7c8b3d 释放 Items'
                      '（IsAllocated），且 0x8b4138 对象析构 0x4e6fb6 检查 0x8b412d 后才 _delete。'
                      '+0x10 规范名为 Count（非 ActiveCount）。'),
                counterexample=['0x4ec6f2', '0x4ec712', '0x4ec73e', '0x4ec745', '0x4e6fb6'])
# A12
s12, b12 = fsum(0x6a46d0)
V['A12'] = dict(verdict='TRUE' if (s12['n'] == 28 and [x[1] for x in s12['rets']] == ['c3', 'c3'] and
                                   [hex(x.address) for x in b12 if x.mnemonic == 'call'] == ['0x6a46ec']) else 'FALSE',
                measured=dict(n=s12['n'], lo=s12['lo'], end=s12['end'], rets=s12['rets'],
                              glob_refs=[[hex(x.address), x.mnemonic, x.op_str] for x in b12 if '0x8b41' in x.op_str],
                              name_off='0x6a46e8 add ecx, 0x24', miss='0x6a4703 or eax, -1',
                              hit='0x6a4708 mov eax, esi', call_sites=CALLS_6A46D0,
                              name_reg='ecx（调用点 mov ecx, <name>）'))
# A13
s13, b13 = fsum(0x7c8d20)
V['A13'] = dict(verdict='TRUE' if (s13['n'] == 85 and s13['end'] == '0x7c8df0' and
                                   [x[1] for x in s13['rets']] == ['c3']) else 'FALSE',
                measured=dict(n=s13['n'], lo=s13['lo'], end=s13['end'], span_bytes=0x7c8df0 - 0x7c8d20,
                              rets=s13['rets'],
                              to_upper_inline='0x7c8d4a..0x7c8d64 sub 0x41/cmp 0x1a/sbb cl,cl/and cl,0x20/add 0x41',
                              to_upper_call='0x7cb063 at 0x7c8db4 / 0x7c7bd8e'))
# A14
s14, b14 = fsum(0x6a4550)
w14 = writes(b14)
vf14 = [[w['a'], w['mn'], hex(w['disp']) if isinstance(w['disp'], int) else w['disp'], w['val']]
        for w in w14 if w['kind'] == 'imm' and isinstance(w['val'], str) and w['val'] in
        ('0x7f2ec0', '0x7f2ea4', '0x7f2e9c', '0x7f2e94', '0x7e4dd8')]
r14 = [rtti(v) for v in (0x7f2ec0, 0x7f2ea4, 0x7f2e9c, 0x7f2e94, 0x7e4dd8)]
vf14_obj = [x[3] for x in vf14 if x[2] != '0x98']
vf14_98 = [x[3] for x in vf14 if x[2] == '0x98']
ok_a14 = (s14['n'] == 50 and s14['rets'] == [['0x6a460d', 'c20400', '4']] and
          vf14_obj == ['0x7f2ec0', '0x7f2ea4', '0x7f2e9c', '0x7f2e94'] and
          vf14_98 == ['0x7e4dd8'] and
          all(x['name'] == '.?AVSideClass@@' for x in r14[:4]) and
          all('0x8b41' in x.op_str for x in b14 if x.mnemonic == 'mov' and '0x8b41' in x.op_str) and
          len([x for x in b14 if '0x8b41' in x.op_str]) >= 6)
V['A14'] = dict(verdict='TRUE' if ok_a14 else 'FALSE',
                measured=dict(n=s14['n'], lo=s14['lo'], end=s14['end'], rets=s14['rets'],
                              vfptr_writes=vf14, vfptr_at_0_4_8_c=vf14_obj, vfptr_at_98=vf14_98,
                              rtti=r14,
                              append=[[hex(x.address), x.mnemonic, x.op_str] for x in b14 if '0x8b41' in x.op_str]))

# tallies
nT = sum(1 for k in V if V[k]['verdict'] == 'TRUE')
nF = sum(1 for k in V if V[k]['verdict'] == 'FALSE')
nP = sum(1 for k in V if V[k]['verdict'] == 'PARTIAL')
R['tally'] = dict(total=len(V), TRUE=nT, FALSE=nF, PARTIAL=nP)
R['binary'] = dict(path='ra2bench/gamemd.exe', sha256=SHA, imagebase=hex(IB))
R['scan'] = dict(text_va=hex(TEXT_VA), text_size=hex(TEXT_SZ), insns_linear=NINS,
                 method='disasm_lite 逐字节重同步（遇 bad byte 前进 1）; 函数体 count=1 递归可达遇 ret 停; 全程 detail=False 于全段扫描')
R['cross'] = dict(callers_0x5113f0=CALLS_5113F0, callers_0x6a46d0=CALLS_6A46D0,
                  callers_0x6a4550=CALLS_6A4550,
                  container_ctors=dict(f0_5138f0=fsum(0x5138f0)[0], f0_513940=fsum(0x513940)[0],
                                       f0_513990=fsum(0x513990)[0]),
                  side_dvc_rtti=[rtti(0x7ea024), rtti(0x7ea044)],
                  house_vfptr=[rtti(0x7eab58), rtti(0x7eab3c), rtti(0x7eab34), rtti(0x7eab2c)])
R['recompute'] = {
 'A1': "python3 -c \"import capstone,pefile;...\"  # 见 lead/.../_r208/a1_audit.py 的 body(0x512dc0)：27 条 / end 0x512e1d / ret(0x512e1a,c20800)",
 '最小命令': "python3 /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r208/a1_audit.py（重跑本审计，输出 JSON + 摘要）",
 'RTTI': "COL=u32(vt-4); TD=u32(COL+0xC); name=asciiz(TD+8)",
}

# ---------------- enrich JSON (deterministic, rerun-stable) ----------------
V['A11']['claim_vs_measured'] = {
    'claim': {'+0x0': 'vfptr', '+0x4': 'Items', '+0x8': 'Capacity', '+0xC': 'IsAllocated(byte)',
              '+0xD': 'IsFixed(byte)', '+0x10': 'ActiveCount', '+0x14': 'GrowthStep'},
    'measured': {'+0x0': 'vfptr（静态初始化 0x4e6f7d=0x7ea024，fini 0x4e6fa8=0x7ea044）',
                 '+0x4': 'Items', '+0x8': 'Capacity',
                 '+0xC': 'IsInitialized（0x4ec6f2 置 0 / 0x4ec712 置 1）',
                 '+0xD': 'IsAllocated 拥有位（0x4ec73e 读、0x4ec765 由 ebx==0 置位；真则 0x4ec745 释放 Items）',
                 '+0x10': 'Count', '+0x14': 'CapacityIncrement（=0xa）'},
    'wrong': ['+0xC/+0xD 语义互换（断言把 IsAllocated 放在 0xC）',
              '+0xD 命名 IsFixed 无据，实测为 IsAllocated 拥有位',
              '+0x10 命名 ActiveCount 应为 Count'],
    'unverifiable_static_file': '.data VSize=0x367be4 / RawSize=0x6c000，0x8b4120 落在 BSS 尾部，文件态全 0；数值只能由静态初始化器 0x4e6f60 与析构 0x4e6fa0 推出'}
V['A11']['repo_corroboration'] = ('docs/re/landing_pack_crt_l1.md:50 与 docs/re/ARCHITECTURE_ATLAS.md:4006 记 '
                                  'IsInitialized=+0x0C、IsAllocated=+0x0D，与本次代码实测一致（仅旁证，判定依据 0x4ec6e2..0x4ec784）')
V['A2']['note'] = '实测名字串含前导点号（TD+8 首字节 0x2E），断言正文省略该点号，等价'
V['A3']['note'] = ('归一化（立即数与位移全替换为 IMM）后 0x513190、0x513560 与 0x512dc0 指令序列完全一致，仅 vfptr 常量不同；'
                   '三者均 call 0x7c8e17（operator new[]）')
V['A5']['extra'] = ('函数尾部 0x511595-0x5115e8 对全局 0xa83c98（DynamicVectorClass<PAVHouseTypeClass>）做容量判定 + 追加，'
                    'Count=[0xa83ca8]、Capacity=[0xa83ca0]、步长=[0xa83cac]=0xa')
V['A7']['note'] = ('0x5113f0 内经 edi 写 vfptr；装载器 0x511650-0x511699（0x410960 基类 ctor 之后）以 '
                   '[esi+0x14c]/[esi+0x168]/[esi+0x184] 三次直接改写为同 3 个 vfptr；'
                   '容器 ctor 0x5138f0/0x513940/0x513990 各 27 条、ret 8')
V['A8']['note'] = ('+0x10 写的是 ebx（0x5113ff xor ebx, ebx），值为 0 但为寄存器承载；+0x14 为立即数 0x0a；'
                   '+0x18 三处写（0x511e02/0x511f38/0x51206e）源操作数 ecx=[esp+0x28]/[esp+0x48]，即栈上临时容器自身 +0x18')
V['A10']['note'] = ('1.0 常量由 eax 单次装载（0x511422 mov eax,0x3ff00000；0x511481 mov eax,0x3f800000）后逐槽写入，非逐槽立即数；'
                    '+0xc0 另有一槽被写 0（不计入 7 个 double）')
V['A14']['note'] = ('写入顺序实测为 [+0x98]=0x7e4dd8（0x6a458c）先于 4 个 vfptr（0x6a4597/0x6a459d/0x6a45a3/0x6a45aa），'
                    '断言仅列集合与归属，判 TRUE；[+0x98] 的 RTTI 为 .?AV?$TypeList@H@@（非 SideClass）')
R['hygiene'] = {'write_only': '_r208/a1_audit.json 与 _r208/a1_audit.py', 'read_only_elsewhere': True,
                'no_r208_x1_x4_read': True, 'no_detail_true_on_full_text': True, 'orphan_processes': 0,
                'full_scan_method': 'disasm_lite detail=False 逐字节重同步；函数体 detail=True 单条 count=1 解码（不常驻）'}

import os
os.makedirs(os.path.dirname(OUT), exist_ok=True)
json.dump(R, open(OUT, 'w'), ensure_ascii=False, indent=1)

# ---------------- stdout summary ----------------
def P(*a):
    print(*a)

P('BIN', SHA[:16], 'imagebase', hex(IB))
P('SCAN .text', hex(TEXT_VA), hex(TEXT_SZ), 'linear insns', NINS, '(byte-resync)')
P('A1', V['A1']['verdict'], json.dumps(V['A1']['measured']))
P('A2', V['A2']['verdict'], 'order', [x[1] for x in V['A2']['measured']['vfptr_write_order']],
  '| names', [x['name'] for x in V['A2']['measured']['rtti']])
P('A3', V['A3']['verdict'], 'n190', V['A3']['measured']['n_190'], 'n560', V['A3']['measured']['n_560'],
  'iso', V['A3']['measured']['normalized_identical_190'], V['A3']['measured']['normalized_identical_560'],
  'vf190', [x[1] for x in V['A3']['measured']['vfptr_190']], 'vf560', [x[1] for x in V['A3']['measured']['vfptr_560']])
P('   A3 rtti', [x['name'] for x in V['A3']['measured']['rtti']])
P('A4', V['A4']['verdict'], {k: v['n'] for k, v in V['A4']['measured'].items()})
P('A5', V['A5']['verdict'], json.dumps(V['A5']['measured']))
P('A6', V['A6']['verdict'], V['A6']['measured']['calls_imm'], V['A6']['measured']['calls_ind'])
P('A7', V['A7']['verdict'], 'lea', [x[2] for x in V['A7']['measured']['lea_in_5113f0']],
  'vf', [[x[2], x[3], x[4]] for x in V['A7']['measured']['vfptr_writes_in_5113f0']],
  'loader', [[x[2], x[3]] for x in V['A7']['measured']['vfptr_rewrites_in_loader']])
P('   A7 rtti', [x['name'] for x in V['A7']['measured']['rtti']])
P('A8', V['A8']['verdict'], 'f0', [[x[1], x[2], x[4]] for x in V['A8']['measured']['plus14_plus10_writes']],
  'loader+18', V['A8']['measured']['loader_plus18_writes'])
P('A9', V['A9']['verdict'], V['A9']['measured']['byte_writes'])
P('A10', V['A10']['verdict'], 'dbl_lo', V['A10']['measured']['dbl_low'], 'dbl_hi', V['A10']['measured']['dbl_high'],
  'nflt', V['A10']['measured']['n_float'])
P('A11', V['A11']['verdict'], 'in_file_data', {k: (v['in_file_data'], v['raw_val']) for k, v in V['A11']['measured']['field_slots'].items()})
P('   A11 0xc', V['A11']['measured']['byte_0xc_usage'], '0xd', V['A11']['measured']['byte_0xd_usage'])
P('   A11 note', V['A11']['note'])
P('   A11 counterexample', V['A11']['counterexample'])
P('   A11 next 0x8b4138', V['A11']['measured']['next_object_8b4138'])
P('A12', V['A12']['verdict'], 'n', V['A12']['measured']['n'], 'rets', V['A12']['measured']['rets'],
  'glob', V['A12']['measured']['glob_refs'], 'sites', V['A12']['measured']['call_sites'])
P('A13', V['A13']['verdict'], json.dumps(V['A13']['measured']))
P('A14', V['A14']['verdict'], 'n', V['A14']['measured']['n'], 'rets', V['A14']['measured']['rets'],
  'vf', V['A14']['measured']['vfptr_writes'])
P('   A14 rtti', [x['name'] for x in V['A14']['measured']['rtti']])
P('   A14 append', V['A14']['measured']['append'])
P('CROSS callers 0x5113f0', CALLS_5113F0)
P('CROSS callers 0x6a46d0', CALLS_6A46D0)
P('CROSS callers 0x6a4550', CALLS_6A4550)
P('CROSS container ctor lens', {k: v['n'] for k, v in R['cross']['container_ctors'].items()})
P('CROSS side dvc', [x['name'] for x in R['cross']['side_dvc_rtti']])
P('WROTE', OUT)
P('断言 14 项 / TRUE %d / FALSE %d / PARTIAL %d' % (nT, nF, nP))
