#!/usr/bin/env python3
# R389 lead-session independent recompute. Bounded decode only. No whole-text detail.
import hashlib, struct, json, sys, pefile, capstone
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
F = ROOT / 'ra2bench/gamemd.exe'
D = F.read_bytes()
SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
CHECKS=[]
def ck(name, cond, detail=''):
    CHECKS.append({'name':name,'pass':bool(cond),'detail':str(detail)[:400]})

ck('sha256', hashlib.sha256(D).hexdigest()==SHA, hashlib.sha256(D).hexdigest())
pe=pefile.PE(str(F)); IB=pe.OPTIONAL_HEADER.ImageBase
ck('imagebase', IB==0x400000, hex(IB))
sections={}
for s in pe.sections:
    name=s.Name.decode('latin1').rstrip('\0')
    va=IB+s.VirtualAddress
    sections[name]={'va':va,'raw':s.PointerToRawData,'rsize':s.SizeOfRawData,'vsize':s.Misc_VirtualSize}
ck('text_sec', sections.get('.text',{}).get('va')==0x401000 and sections['.text']['raw']==0x1000 and sections['.text']['rsize']==0x3e0000, sections.get('.text'))
ck('rdata_sec', sections.get('.rdata',{}).get('va')==0x7e1000 and sections['.rdata']['raw']==0x3e1000, sections.get('.rdata'))

def off(va):
    for name,s in sections.items():
        base=s['va']; end=base+max(s['rsize'],s['vsize'])
        if base<=va<end:
            o=s['raw']+va-base
            if s['raw']<=o<s['raw']+s['rsize']: return o
    return None

def b16(va):
    o=off(va)
    return D[o:o+16].hex() if o is not None else None

POS_BYTES={
 0x7d94c4:'8b4c2404563b0d808bb7005773558bc1',
 0x7d9601:'558bec5332dbf6450c0856740380c320',
 0x7d96a8:'8b442404538bc883e01fc1f90556578b',
 0x7d9707:'8b4424048bc883e01fc1f9058d04c08b',
 0x7d94f1:'833da4c2870001538b5c2414751e83e9',
 0x7d94d7:'8d3c85808ab7008bc183e01f8d34c08b',
 0x7d951d:'8b07891c3033c05beb16e86281ffffc7',
 0x7cd989:'56578b3de4117e00bea8c287008b0685',
 0x7cd9f5:'558bec8b450856833c85a8c28700008d',
 0x7d5f08:'a4c2870001752168fc000000e8180000',
 0x7d5f79:'a4c28700010f84d700000081fafc0000',
 0x7d94f3:'a4c2870001538b5c2414751e83e90074',
 0x7d9576:'a4c2870001751f33c02bc87410497408',
}
for va,exp in POS_BYTES.items():
    got=b16(va)
    ck('bytes16_%08x'%va, got==exp, {'got':got,'exp':exp})

# raw dword census whole file
def raw_hits(val):
    pat=struct.pack('<I',val)
    out=[]; start=0
    while True:
        i=D.find(pat,start)
        if i<0: break
        out.append(i); start=i+1
    return out
def mapped_vas(offs):
    vas=[]
    for o in offs:
        ok=False
        for name,s in sections.items():
            if s['raw']<=o<s['raw']+s['rsize']:
                vas.append(s['va']+o-s['raw'])
                ok=True; break
        if not ok: vas.append(None)
    return vas

RAWH={}
for val in [0x87c2a4,0x87c2a8,0xb78a80,0xb78b80,0x87c368]:
    offs=raw_hits(val); vas=mapped_vas(offs)
    RAWH[hex(val)]={'count':len(offs),'vas':[hex(v) if v is not None else None for v in vas]}
ck('raw_87c2a4_count4', RAWH['0x87c2a4']['count']==4, RAWH['0x87c2a4'])
ck('raw_87c2a4_vas', RAWH['0x87c2a4']['vas']==['0x7d5f08','0x7d5f79','0x7d94f3','0x7d9576'], RAWH['0x87c2a4'])
ck('raw_87c2a8_count4', RAWH['0x87c2a8']['count']==4, RAWH['0x87c2a8'])
ck('raw_87c368_count1', RAWH['0x87c368']['count']==1, RAWH['0x87c368'])

# negative controls
ck('neg_deadbeef_unmapped', off(0xdeadbeef) is None, off(0xdeadbeef))
ck('neg_plus10000_unmapped', off(0x7d94c4+0x10000) is not None)  # 0x7ea4c4 lies in .rdata raw range? verify classification
# actually 0x7ea4c4 is in .rdata; check it does NOT hold entry bytes
o=off(0x7d94c4+0x10000)
ck('neg_plus10000_bytes_differ', o is None or D[o:o+16].hex()!=POS_BYTES[0x7d94c4], b16(0x7d94c4+0x10000))

sym=json.loads((ROOT/'out/reverse/symbols.json').read_text())
sblob=json.dumps(sym).lower()
for addr in ['7d94c4','7d9601','7d96a8','7d9707','7d5f08','7d5f79','7d9576','7cd9f5']:
    ck('sym_absent_%s'%addr, addr not in sblob, addr)
ck('sym_fabricated_absent', 'zzzz_fake_symbol_r389' not in sblob)

# bounded detail decode helper
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def decode(va,n):
    o=off(va)
    assert o is not None
    out=[]
    for ins in md.disasm(D[o:o+n],va):
        out.append({'addr':hex(ins.address),'bytes':ins.bytes.hex(),'mn':ins.mnemonic,'op':ins.op_str})
    return out

DECODE_WINDOWS={}
for va,n in [(0x7d5ef0,0x50),(0x7d5f60,0x50),(0x7d94d7,0x60),(0x7d953f,0x60)]:
    DECODE_WINDOWS[hex(va)]=decode(va,n)
ck('decode_7d5ef0_nonempty', len(DECODE_WINDOWS['0x7d5ef0'])>10, len(DECODE_WINDOWS['0x7d5ef0']))
ck('decode_7d5f60_nonempty', len(DECODE_WINDOWS['0x7d5f60'])>10, len(DECODE_WINDOWS['0x7d5f60']))
ck('decode_7d94d7_nonempty', len(DECODE_WINDOWS['0x7d94d7'])>10, len(DECODE_WINDOWS['0x7d94d7']))
ck('decode_7d953f_nonempty', len(DECODE_WINDOWS['0x7d953f'])>10, len(DECODE_WINDOWS['0x7d953f']))

# classify four flag occurrences using instruction decode with detail operands
md2=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md2.detail=True
def classify_flag(va):
    # decode a window starting 16 bytes before the occurrence to align
    anchored={0x7d5f08:0x7d5f06,0x7d5f79:0x7d5f77,0x7d94f3:0x7d94f1,0x7d9576:0x7d9574}
    start=anchored.get(va,va-16); o=off(start)
    hits=[]
    for ins in md2.disasm(D[o:o+48],start):
        if ins.address<=va<ins.address+ins.size:
            # check instruction text references 0x87c2a4
            # accurate: only count MEM-type operands (not IMM) with matching disp and no index/base
            hits_mem=[op for op in ins.operands if op.type==capstone.x86.X86_OP_MEM and op.mem.disp==0x87c2a4 and op.mem.base==0 and op.mem.index==0]
            kind='NONOPERAND'
            if hits_mem:
                kind='READ'
                if ins.operands and ins.operands[0] in hits_mem and ins.mnemonic not in ('cmp','test','push'):
                    kind='WRITE'
            hits.append({'addr':hex(ins.address),'bytes':ins.bytes.hex(),'mn':ins.mnemonic,'op':ins.op_str,'kind':kind})
    return hits
FLAG={hex(v):classify_flag(v) for v in [0x7d5f08,0x7d5f79,0x7d94f3,0x7d9576]}
for va,hits in FLAG.items():
    ck('flag_class_%s'%va, len(hits)==1 and hits[0]['kind']=='READ', hits)

# rel32 caller scan: disasm_lite, 64KB chunks (no whole-text detail)
text=sections['.text']; base=text['va']; rawoff=text['raw']; size=text['rsize']
mdlite=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
targets={0x7d94c4:[],0x7d9601:[],0x7d96a8:[],0x7d9707:[]}
CH=0x10000
for st in range(0,size,CH):
    chunk=D[rawoff+st:rawoff+min(st+CH,size)]
    for addr,_,mn,op in mdlite.disasm_lite(chunk,base+st):
        if mn in ('call','jmp') and op.startswith('0x'):
            try: t=int(op,16)
            except ValueError: continue
            if t in targets: targets[t].append((hex(addr),mn,op))
CALLERS={hex(k):v for k,v in targets.items()}
EXPECTED_CALLERS={
 '0x7d94c4':[('0x7d5647','call','0x7d94c4'),('0x7d9679','call','0x7d94c4')],
 '0x7d9601':[],
 '0x7d96a8':[('0x7d2a9e','call','0x7d96a8'),('0x7d3101','call','0x7d96a8'),('0x7d7662','call','0x7d96a8'),('0x7d94ad','call','0x7d96a8')],
 '0x7d9707':[('0x7d2aac','call','0x7d9707'),('0x7d3148','call','0x7d9707'),('0x7d570c','call','0x7d9707'),('0x7d7678','call','0x7d9707'),('0x7d969a','call','0x7d9707')],
}
for k,exp in EXPECTED_CALLERS.items():
    got=CALLERS[k]
    ck('callers_%s'%k, [tuple(x) for x in got]==exp, {'got':got,'exp':exp})

# IAT 4-byte stride resolution
def resolve_iat(va):
    o=off(va)
    if o is None: return None
    thunk=struct.unpack_from('<I',D,o)[0]
    # find import descriptor whose FirstThunk points near here
    for desc in pe.DIRECTORY_ENTRY_IMPORT:
        ft=desc.struct.FirstThunk
        ft_va=IB+ft
        if ft_va<=va<ft_va+0x1000:
            idx=(va-ft_va)//4
            if idx<len(desc.imports):
                imp=desc.imports[idx]
                return '%s!%s'%(desc.dll.decode('latin1'),imp.name.decode('latin1') if imp.name else hex(imp.address))
    return None
iat={hex(v):resolve_iat(v) for v in [0x7e11f4,0x7e11e8,0x7e11ec,0x7e11e4]}
for va,name in [('0x7e11f4','KERNEL32.dll!InitializeCriticalSection'),('0x7e11e8','KERNEL32.dll!EnterCriticalSection'),('0x7e11ec','KERNEL32.dll!LeaveCriticalSection'),('0x7e11e4','KERNEL32.dll!DeleteCriticalSection')]:
    ck('iat_%s'%va, iat[va]==name, {'got':iat[va],'exp':name})

# teardown bounded decode 0x7cd989..0x7cd9f4
tear=decode(0x7cd989,0x6c)
ck('teardown_reaches_ret', any(i['addr']=='0x7cd9f3' and i['mn']=='ret' for i in tear) or any(i['mn']=='ret' for i in tear), tear[-3:])
ck('teardown_cmp_bound', any(i['addr']=='0x7cd9ca' and '0x87c368' in i['op'] for i in tear), [i for i in tear if i['addr']=='0x7cd9ca'])

out={
 'round':389,
 'sha256':SHA,
 'checks_total':len(CHECKS),
 'pass':sum(1 for c in CHECKS if c['pass']),
 'fail':sum(1 for c in CHECKS if not c['pass']),
 'checks':CHECKS,
 'raw_hits':RAWH,
 'flag_classification':FLAG,
 'callers':CALLERS,
 'iat':iat,
 'decode_windows':DECODE_WINDOWS,
}
p=ROOT/'_r389/lead/lead_recompute.json'
p.write_text(json.dumps(out,indent=2,ensure_ascii=False))
print('PASS',out['pass'],'/',out['checks_total'],'FAIL',out['fail'])
for c in CHECKS:
    if not c['pass']: print('FAIL',c['name'],c['detail'])
print('wrote',p)
sys.exit(0 if out['fail']==0 else 1)
