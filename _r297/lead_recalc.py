# -*- coding: utf-8 -*-
# R297 主会话独立复算：容器头引用、写站点、正反控、槽函数、PE字节
import re, hashlib, pefile
from pathlib import Path

CORPUS = Path('_r281_lead/insn.tsv')
EXE = 'ra2bench/gamemd.exe'
ok = lambda c,m: print(('PASS ' if c else 'FAIL ')+m)

# --- 全语料一次扫描 ---
refs = {}   # addr -> (bytes,mnem,ops,line)
all_lines = 0
targets = ('abfda0','abfda4','abfdb0','abfdb4','83efd0','83efcf','83efd1')
ref_by_addr = {t:[] for t in targets}
plus28_writes = 0
call_targets = {}  # hex target -> count of 'call 0x...'
with CORPUS.open('r', encoding='utf-8', errors='replace') as f:
    for ln,line in enumerate(f,1):
        all_lines += 1
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 4: continue
        addr, b, mnem, ops = parts[0],parts[1],parts[2],parts[3]
        low = line.lower()
        for t in targets:
            if t in low:
                ref_by_addr[t].append((addr,b,mnem,ops,ln))
        # +0x28 writes: dest operand contains [reg+0x28] and mnem is a write
        if mnem.startswith('mov') and re.search(r'\[[^\]]*\+0x28\]',ops) and ',' in ops:
            dst = ops.split(',',1)[0]
            if re.search(r'\[[^\]]*\+0x28\]',dst):
                plus28_writes += 1

print('=== 语料与哈希 ===')
print('lines', all_lines)
for f in [CORPUS, Path(EXE), Path('out/reverse/symbols.json')]:
    print(f, hashlib.sha256(f.read_bytes()).hexdigest()[:16])

print('=== 容器头引用（abfda0/a4/b0/b4）===')
for t in ['abfda0','abfda4','abfdb0','abfdb4']:
    print(t, len(ref_by_addr[t]))

print('=== 正控/反控 ===')
ok(any(a.lower().endswith('5d5ec7') for a,_,_,_,_ in ref_by_addr['abfda4']), '0x5d5ec7 命中 abfda4 引用')
for t,exp in [('83efd0',6),('83efcf',0),('83efd1',0)]:
    n=len(ref_by_addr[t]); ok(n==exp, f'{t} 引用 {n} 期望 {exp}')

print('=== A卡三条关键写站点（insn.tsv 原文）===')
key_addrs = ['5d5adc','5d5af1','5d7b4d','5d7c10','5d7c14','5d5ec7','5d5fe6','5d7b31','5d7b44']
found = {}
with CORPUS.open('r',encoding='utf-8',errors='replace') as f:
    for line in f:
        a = line.split('\t',1)[0].lower().replace('0x','')
        for k in key_addrs:
            if a==k:
                found[k]=line.rstrip('\n')
for k in key_addrs:
    print(k, found.get(k,'NOT_FOUND'))

print('=== 槽函数入口/指令数（从入口到首个ret）===')
slots=['5d8900','5d8550','5d8730','5d8110','5d87e0','5d8140','5d8160']
for s in slots:
    cnt=0; first_ret=False
    with CORPUS.open('r',encoding='utf-8',errors='replace') as f:
        started=False
        for line in f:
            a=line.split('\t',1)[0].lower().replace('0x','')
            if a==s: started=True
            if not started: continue
            parts=line.rstrip('\n').split('\t')
            cnt+=1
            if len(parts)>2 and parts[2].lower().startswith('ret'):
                first_ret=True; break
    ok(first_ret, f'slot 0x{s} 首个ret终止 指令数 {cnt}')

print('=== PE 原始字节复核（RVA = VA-0x400000, .text）===')
pe = pefile.PE(EXE, fast_load=True)
def rd(va,n):
    rva = va-0x400000
    for sec in pe.sections:
        sva = pe.OPTIONAL_HEADER.ImageBase + sec.VirtualAddress
        if sva <= va < sva+max(sec.Misc_VirtualSize,sec.SizeOfRawData):
            off = sec.PointerToRawData + (rva-sec.VirtualAddress)
            return pe.__data__[off:off+n]
    return b''
checks = {
  '5d5ec7': 'a1a4fdab005b8b00c3',
  '5d5fe6': '394828',
  '5d5adc': 'a3a4fdab00',
  '5d7c14': 'ff05b0fdab00',
  '7eed1c': '28006f00',
  '7eed20': '00805d0085555d00',
}
for a,exp in checks.items():
    got=rd(int(a,16),len(exp)//2).hex()
    ok(got==exp, f'PE 0x{a} = {got} 期望 {exp}')
print('=== 完成 ===')
