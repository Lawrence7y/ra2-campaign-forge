#!/usr/bin/env python3
# R293X audit part 3: A1 prev-ret, B1 window, B2 def-use provenance, B3, helper bodies, global gap scan.
import pathlib, re, struct, pefile
ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
raw = (ROOT/'ra2bench/gamemd.exe').read_bytes()
pe = pefile.PE(str(ROOT/'ra2bench/gamemd.exe')); sec=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text')
BASE=0x400000+sec.VirtualAddress; OFF=sec.PointerToRawData
rows=[]
for line in open(ROOT/'_r281_lead/insn.tsv'):
    a,b,m,o=line.rstrip('\n').split('\t'); rows.append((int(a,16),bytes.fromhex(b),m,o))
idx={a:i for i,(a,_,_,_) in enumerate(rows)}
def at(va,n): return raw[OFF+va-BASE:OFF+va-BASE+n]
def num(t):
    t=t.strip()
    if t.startswith('0x') or t.startswith('-0x'): return int(t,16)
    return int(t,10)
def mem(dst):
    mm=re.match(r'^(byte|word|dword|qword)\s+ptr\s+\[([^\]]+)\]$',dst.strip())
    if not mm: return None
    size={'byte':1,'word':2,'dword':4,'qword':8}[mm.group(1)]
    parts=[p.strip() for p in mm.group(2).split('+')]
    base=parts[0].split('*')[0].strip(); d=0; idr=None; sc=None
    for p in parts[1:]:
        if '*' in p:
            t=p.split('*'); idr=t[0].strip(); sc=num(t[1])
        elif re.fullmatch(r'-?(0x[0-9a-fA-F]+|\d+)',p): d+=num(p)
        else: idr=p
    return size,base,idr,sc,d
W={'mov','movzx','movsx','or','and','xor','add','sub','inc','dec','not','neg','movups','movaps','movd','shl','shr'}

print('== A1: previous ret before 0x58bdc0 and entry context ==')
i0=idx[0x58bdc0]
k=i0-1
while rows[k][2]!='ret': k-=1
print('prev_ret_va %x bytes %s (insn at 0x58bdbf: %s %s %s)'%(rows[k][0],rows[k][1].hex(),
      hex(rows[i0-1][0]),rows[i0-1][1].hex(),rows[i0-1][2]+' '+rows[i0-1][3]))
print('context 6 before entry:', [(hex(a),b.hex(),m,o) for a,b,m,o in rows[i0-6:i0]])
print('entry_pe_bytes', at(0x58bdc0,4).hex(), 'tsv', rows[i0][1].hex())
print('body_last_va %x bytes %s  next_insn %x %s %s'%(rows[idx[0x58be15]][0],rows[idx[0x58be15]][1].hex(),
      rows[idx[0x58be15]+1][0],rows[idx[0x58be15]+1][1].hex(),rows[idx[0x58be15]+1][2]))
print('A1_rets_in_0x58bdc0..0x58be15', [(hex(a),b.hex()) for a,b,m,o in rows[i0:idx[0x58be15]+1] if m=='ret'])

print('\n== B1: window 0x59e533..0x59e62f ==')
win=[r for r in rows if 0x59e533<=r[0]<=0x59e62f]
print('count', len(win), 'first', hex(win[0][0]), 'last', hex(win[-1][0]))
print('pe_tsv_mismatch', sum(1 for a,b,m,o in win if at(a,len(b))!=b))
print('ret_count', sum(1 for r in win if r[2]=='ret'), [(hex(a),b.hex()) for a,b,m,o in win if m=='ret'])
print('e8_count', sum(1 for r in win if r[2]=='call' and r[1][:1]==b'\xe8'))
for a,b,m,o in win:
    if m=='call' and b[:1]==b'\xe8':
        print('  e8 %08x bytes %s -> %08x (disp-derived) %s'%(a,b.hex(),a+5+struct.unpack('<i',b[1:5])[0],o))
print('non_e8_calls', [(hex(a),b.hex(),o) for a,b,m,o in win if m=='call' and b[:1]!=b'\xe8'])
print('cond_jumps', sum(1 for a,b,m,o in win if m.startswith('j') and m!='jmp'))
print('window_prev_insn', hex(rows[idx[0x59e533]-1][0]), rows[idx[0x59e533]-1][2], rows[idx[0x59e533]-1][3])
print('window_next_insn', hex(rows[idx[0x59e62f]+1][0]), rows[idx[0x59e62f]+1][2], rows[idx[0x59e62f]+1][3])

print('\n== B2: def-use provenance inside window (starts at window head, extends 40 back for context) ==')
lo=idx[0x59e533]-2; hi=idx[0x59e62f]
def lastdef(reg, upto, floorva=0x59e200):
    # scan backwards for writer of 32-bit reg
    k=idx[upto]-1
    while k>=0 and rows[k][0]>=floorva:
        a,b,m,o=rows[k]
        if m in ('mov','movsx','movzx','lea','add','sub','xor','imul','and','or','shl','shr','inc','dec','pop','call'):
            dst=o.split(',')[0].strip() if o else ''
            if dst==reg:
                return (a,b.hex(),m,o)
            if m=='call' and reg in ('eax','ecx','edx'):
                # call return: check declared defs
                return ('CALL', b.hex(), m, o)
        k-=1
    return None
for target in (0x59e57c,0x59e581,0x59e588,0x59e5f7,0x59e5fc,0x59e603):
    a,b,m,o=rows[idx[target]]
    pm=mem(o.split(',')[0])
    reg=pm[1]
    print('  SITE %08x bytes %s  %s %s  base=%s'%(a,b.hex(),m,o,reg))
    d=lastdef(reg,target)
    print('     last_def_of_%s: %s'%(reg.upper(), d if d is None else ('%08x %s %s %s'%d if d[0]!='CALL' else 'CALL return from %s at %08x %s'%(d[3],a,d[1]))))

print('\n== full window listing with eax/ecx/edx/esi/edi writers marked ==')
for a,b,m,o in win:
    dst=o.split(',')[0].strip() if o else ''
    mark=''
    if m in W or m in ('movsx','movzx','lea','imul','pop','call','shl','shr'):
        if re.fullmatch(r'(eax|ecx|edx|ebx|esi|edi|ebp|esp)',dst): mark='  <<< def %s'%dst
        elif m=='call': mark='  <<< call (eax/ecx/edx clobber)'
    print('  %08x %-20s %-6s %s%s'%(a,b.hex(),m,o,mark))
