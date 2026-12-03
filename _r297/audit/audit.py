import hashlib, json, sys, struct, collections
import pefile

BIN='ra2bench/gamemd.exe'
TSV='_r281_lead/insn.tsv'
data=open(BIN,'rb').read()
pe=pefile.PE(BIN, fast_load=True)
imgbase=pe.OPTIONAL_HEADER.ImageBase
secs=[]
for s in pe.sections:
    secs.append((s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData,
                 s.Characteristics, s.Name.rstrip(b'\x00').decode('latin1')))
def va2off(va):
    rva=va-imgbase
    for va_,vsz,rsz,ptr,ch,name in secs:
        if va_<=rva<va_+max(vsz,rsz):
            d=rva-va_
            if d<rsz: return ptr+d
    return None
def off2va(off):
    for va_,vsz,rsz,ptr,ch,name in secs:
        if ptr and ptr<=off<ptr+rsz:
            return imgbase+va_+(off-ptr), name
    return None
def sec_of(va):
    rva=va-imgbase
    for va_,vsz,rsz,ptr,ch,name in secs:
        if va_<=rva<va_+max(vsz,rsz): return name, ch, va_, vsz, rsz
    return None,None,None,None,None
def raw(va,n):
    o=va2off(va)
    return None if o is None else data[o:o+n]

print('=== V1 ===')
print('bin_sha256', hashlib.sha256(data).hexdigest())
print('tsv_sha256', hashlib.sha256(open(TSV,'rb').read()).hexdigest())
print('bin_size', len(data), 'imagebase', hex(imgbase))
for va_,vsz,rsz,ptr,ch,name in secs:
    print('SEC %-8s va=%08x vsz=%08x raw=%08x ptr=%08x ch=%08x' % (name, va_, vsz, rsz, ptr, ch))

WATCH={0x7c8d20:'F_7c8d20',0x7c8b3d:'F_7c8b3d',0x7c8e25:'F_7c8e25',
       0x5d8730:'F_5d8730',0x5d8590:'F_5d8590',0x5c5990:'F_5c5990'}
PEEK=set()
for a in (0x4015d2,0x4015d1,0x4015d0,0x7348d3,0x7348d0,0x734e8a,0x734e87,0x734e90,0x734e93,0x734e92,0x734e91,0x5d874a,0x5d8751,0x5d8752,0x5d8795,0x5d8798,0x5d8799,0x5d87a1,0x5d85b6,0x5d8606,0x5c59a8,0x5c59b0,0x5c59cb,0x5c59c1,0x5c59d6,0x7c8e62,0x7c8ea1,0x7c8e5e,0x7c8e5f,0x7c8e5d,0x7c8dec,0x7c8def,0x7c8d21,0x7c8b3e):
    PEEK.add(a)

wins=collections.defaultdict(list)
active={}   # name -> (last_end_va)
peek={}
callers=collections.defaultdict(list)
operand_hits=collections.Counter()
ninsn=0
for line in open(TSV,'r',encoding='ascii',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    ninsn+=1
    va=int(p[0],16); hb=p[1]; mnem=p[2]; ops=p[3]
    size=len(hb)//2
    if va in WATCH:
        active[WATCH[va]]=[va+size]
    # append to active windows with contiguity
    dead=[]
    for nm,(endv,) in active.items():
        if va==endv:
            wins[nm].append((va,hb,mnem,ops,size))
            active[nm]=[va+size]
            if mnem in ('ret','retn') or (mnem=='ret' ):
                dead.append(nm)
        elif va>endv:
            dead.append(nm)
    for d in dead: active.pop(d,None)
    if va in PEEK: peek[va]=(hb,mnem,ops,size)
    if '0x7c8d20' in ops or '0x7c8d20' in mnem:
        operand_hits['7c8d20']+=1
    if mnem.startswith('call') and len(hb)==10 and hb.startswith('e8'):
        rel=int.from_bytes(bytes.fromhex(hb[2:]),'little',signed=True)
        tgt=(va+5+rel)&0xffffffff
        if tgt in (0x7c8d20,0x7c8e17,0x7c8b3d,0x7c8e25):
            callers[tgt].append(va)
print('tsv_insn_total', ninsn)
print('tsv_lines', sum(1 for _ in open(TSV,'rb')))

print('=== V2: function 0x7c8d20 ===')
w=wins['F_7c8d20']
print('prologue_raw_8', raw(0x7c8d20,8).hex(' '))
print('instr_count_to_first_ret', len(w))
rets=[va for (va,hb,m,o,s) in w if m in ('ret','retn','retf')]
print('ret_addrs_in_linear_run', [hex(x) for x in rets], 'run_end', hex(w[-1][0]+w[-1][4]))
for (va,hb,m,o,s) in w:
    print('  %08x %-14s %-7s %s' % (va,hb,m,o))
print('reads_ebp8', [ (hex(va),hb,m,o) for (va,hb,m,o,s) in w if 'ebp + 8' in o or 'ebp+8' in o ])
print('reads_ebpc', [ (hex(va),hb,m,o) for (va,hb,m,o,s) in w if 'ebp + 0xc' in o or 'ebp+0xc' in o ])
print('konst_41', [(hex(va),m,o) for (va,hb,m,o,s) in w if '0x41' in o])
print('konst_1a', [(hex(va),m,o) for (va,hb,m,o,s) in w if '0x1a' in o])
print('konst_0x20', [(hex(va),m,o) for (va,hb,m,o,s) in w if '0x20' in o])
cc=collections.Counter()
for (va,hb,m,o,s) in w:
    if m.startswith('call') and '0x' in o:
        try: cc[int(o.split('0x')[-1],16)]+=1
        except: pass
print('call_targets', {hex(k):v for k,v in cc.items()})

print('=== V3 ===')
print('e8_callers_7c8d20', len(callers[0x7c8d20]))
print('e8_callers_7c8e17', len(callers[0x7c8e17]))
print('e8_callers_7c8b3d', len(callers[0x7c8b3d]))
print('e8_callers_7c8e25', len(callers[0x7c8e25]))
print('operand_hits_7c8d20', operand_hits['7c8d20'])
occ=[]
i=0
needle=b'\x20\x8d\x7c\x00'
while True:
    i=data.find(needle,i)
    if i<0: break
    m=off2va(i)
    if m: occ.append((i,m[0],m[1]))
    else: occ.append((i,None,'HEADER'))
    i+=1
print('raw_dword_hits_total', len(occ))
for off,va,name in occ:
    print('   off=%08x va=%s sec=%s' % (off, hex(va) if va else 'UNMAPPED', name))
mapped=[x for x in occ if x[1] is not None]
print('mapped_hits', len(mapped), [hex(x[1]) for x in mapped])
for a in (0x4015d2,0x7348d3,0x734e8a,0x734e93,0x734e92,0x734e91,0x734e90):
    print('PEEK %08x %s' % (a, peek.get(a)))
print('pre4015d0', peek.get(0x4015d0), peek.get(0x4015d1))
print('pre734e87', peek.get(0x734e87), peek.get(0x734e90))
print('at_7348d3', peek.get(0x7348d3), peek.get(0x7348d0))
# is 0x4015d2 / 0x734e93 in 7c8e25 caller list
cl25=set(callers[0x7c8e25])
print('in_7c8e25_callers', hex(0x4015d2) if 0x4015d2 in cl25 else 'no', hex(0x734e93) if 0x734e93 in cl25 else 'no')
# is 0x7c8d20 a direct call target at those addrs?
print('7c8d20_callers_sample', [hex(x) for x in callers[0x7c8d20][:20]])

print('=== V4 ===')
s17=set(callers[0x7c8e17]); s3d=set(callers[0x7c8b3d]); s20=set(callers[0x7c8d20])
print('counts', len(s17), len(s3d), len(s20))
print('overlaps', '17&3d', len(s17&s3d), '17&20', len(s17&s20), '3d&20', len(s3d&s20))
print('union', len(s17|s3d|s20))
print('negctrl 7c8d21_callers', len(callers[0x7c8d21]) if 0x7c8d21 in callers else 0)
print('negctrl 7c8b3e_callers', len(callers[0x7c8b3e]) if 0x7c8b3e in callers else 0)
print('posctrl 5c59a8_insn', peek.get(0x5c59a8))

print('=== V5: 0x7c8b3d ===')
for (va,hb,m,o,s) in wins['F_7c8b3d']:
    print('  %08x %-12s %-7s %s' % (va,hb,m,o))

print('=== V6: 0x7c8e25 body ===')
w6=wins['F_7c8e25']
print('count', len(w6), 'start', hex(w6[0][0]) if w6 else None, 'end', hex(w6[-1][0]+w6[-1][4]) if w6 else None)
print('ff5518_hits_in_win', [(hex(va),hb,m,o) for (va,hb,m,o,s) in w6 if hb.startswith('ff5518')])
idxs=[i for i,(va,hb,m,o,s) in enumerate(w6) if hb.startswith('ff5518')]
for i in idxs:
    lo=max(0,i-8); hi=min(len(w6),i+3)
    print(' --- window around %08x ---' % w6[i][0])
    for j in range(lo,hi):
        va,hb,m,o,s=w6[j]
        print('   %08x %-14s %-7s %s' % (va,hb,m,o))
print('peek 7c8e62', peek.get(0x7c8e62), '7c8ea1', peek.get(0x7c8ea1))
print('peek 7c8e5d/5e/5f', peek.get(0x7c8e5d), peek.get(0x7c8e5e), peek.get(0x7c8e5f))
print('raw around 0x7c8e55-0x7c8e70:', raw(0x7c8e55,32).hex(' '))
print('raw at 0x7c8e62..0x7c8e70:', raw(0x7c8e62,14).hex(' '))
print('raw at 0x7c8ea1..0x7c8eaf:', raw(0x7c8ea1,14).hex(' '))
print('ebp_slots_referenced', sorted(set(o for (va,hb,m,o,s) in w6 if 'ebp +' in o)))

print('=== V7: 0x5d8730 ===')
for (va,hb,m,o,s) in wins['F_5d8730']:
    print('  %08x %-16s %-7s %s' % (va,hb,m,o))
print('--- base setter 0x5d8590 ---')
for (va,hb,m,o,s) in wins['F_5d8590']:
    print('  %08x %-16s %-7s %s' % (va,hb,m,o))

print('=== V8: destructor 0x5c5990 ===')
for (va,hb,m,o,s) in wins['F_5c5990']:
    print('  %08x %-16s %-7s %s' % (va,hb,m,o))

print('=== V9: symbols.json ===')
sj=json.load(open('out/reverse/symbols.json'))
print('top_keys', sorted(sj.keys()))
print('diag_keys', sorted(sj['diagnostics'].keys()) if isinstance(sj.get('diagnostics'),dict) else type(sj.get('diagnostics')))
print('classes_type', type(sj['classes']).__name__, 'n', len(sj['classes']))
print('image_base', sj.get('image_base'), 'text_sha256', sj.get('text_sha256'))
txt=open('out/reverse/symbols.json','r',encoding='utf-8').read().lower()
for pat in ('7c8d20','7c8e17','7c8b3d','7c8e25'):
    print('literal_hits', pat, txt.count(pat))
print('sample_class', json.dumps(sj['classes'][0] if isinstance(sj['classes'],list) else list(sj['classes'].items())[0])[:600])
# search all addresses in json for exact matches
found=collections.Counter()
def walk(o,path=''):
    if isinstance(o,dict):
        for k,v in o.items(): walk(v,path+'/'+str(k))
    elif isinstance(o,list):
        for v in o: walk(v,path+'[]')
    else:
        if isinstance(o,str):
            lo=o.lower()
            for t in ('7c8d20','7c8e17','7c8b3d','7c8e25'):
                if t in lo: found[(t,path)]+=1
walk(sj)
print('json_field_hits', dict(found))
