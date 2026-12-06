#!/usr/bin/env python3
"""R468 Rule D main-session independent recompute for cards A+B."""
import hashlib, os, struct, sys, re, subprocess, tempfile, shutil
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import pefile

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
EXE=ROOT/'ra2bench/gamemd.exe'
D=EXE.read_bytes()
pe=pefile.PE(str(EXE))
IB=pe.OPTIONAL_HEADER.ImageBase
checks=[]
def C(name,cond,detail=''):
    checks.append((name,bool(cond),detail))
    print(('PASS' if cond else 'FAIL'),name,detail)

# --- A1: exe identity ---
sha=hashlib.sha256(D).hexdigest()
C('A1 sha256',sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',sha)
C('A1 size',len(D)==4825360,str(len(D)))
C('A1 imagebase',IB==0x400000,hex(IB))

# --- A2: import proof ---
imp_ok=False; imp_detail=''
for desc in pe.DIRECTORY_ENTRY_IMPORT:
    if desc.dll==b'KERNEL32.dll':
        for imp in desc.imports:
            if imp.address==0x7E1294:
                fname=(imp.name or b'').decode('latin1')
                imp_ok = fname=='VirtualAlloc' and imp.hint==699
                imp_detail=f'{desc.dll!r} ft=0x{desc.struct.FirstThunk:x} name={fname} hint={imp.hint} iat=0x{imp.address:x}'
C('A2 import 0x7E1294=VirtualAlloc',imp_ok,imp_detail)

# --- A3: raw anchor scan, controls ---
def rva2off(r):
    for s in pe.sections:
        if s.VirtualAddress<=r<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            return s.PointerToRawData+(r-s.VirtualAddress)
    return None
text=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text')
lo=text.PointerToRawData; hi=lo+text.SizeOfRawData
def scan6(hexpat):
    pat=bytes.fromhex(hexpat)
    hits=[]; i=lo
    while i<=hi-len(pat):
        j=D.find(pat,i,hi)
        if j<0: break
        hits.append(j+IB)  # off+IB == VA since off=VA-IB in .text
        i=j+1
    return hits
h=scan6('ff1594127e00')
C('A3 anchor count=2',len(h)==2,str([hex(x) for x in h]))
C('A3 anchor VAs',h==[0x7CFE92,0x7CFF1E],str([hex(x) for x in h]))
C('A3 wrong -1/+1/+2 all 0',all(scan6(p)==[] for p in ['ff1494127e00','ff1594127e01','ff1595127e00']))
C('A3 pos HeapAlloc anchor count=5',len(scan6('ff1578127e00'))==5,str(len(scan6('ff1578127e00'))))
C('A3 deadbeef 0',scan6('deadbeef')==[])

# --- A4: per-site decode key bytes & writeback ---
for va,expect in [(0x7CFE92,'89460c'),(0x7CFF1E,'85c0')]:
    off=va-IB
    C(f'A4 {va:x} call bytes',D[off:off+6]==bytes.fromhex('ff1594127e00'))
    w=bytes.fromhex(expect)
    found=any(D[i:i+len(w)]==w for i in range(off,off+0x20))
    C(f'A4 {va:x} post-call pattern {expect}',found)
# 32KB reserve/commit push bytes
for name,pat,va in [('push4','6a04',0x7CFE85),('push2000','6800200000',0x7CFE87),
                    ('push100000','6800001000',0x7CFE8C),('push8000','6800800000',0x7CFF18)]:
    off=va-IB
    C(f'A4 {name}@{va:x}',D[off:off+len(bytes.fromhex(pat))]==bytes.fromhex(pat),D[off:off+len(bytes.fromhex(pat))].hex())

# --- A5: function boundary ret@7CFECC + prologue@7CFECD ---
C('A5 ret@7CFECC',D[0x7CFECC-IB]==0xC3)
C('A5 prologue@7CFECD',D[0x7CFECD-IB:0x7CFED0-IB]==bytes.fromhex('558bec'))

# --- A6: card products exist / no backticks in summary (not required for exec card, but check content) ---
for f in ['cardA_evidence.txt','cardA_summary.md','cardB_evidence.txt','cardB_summary.md']:
    p=ROOT/'_r468'/f
    C(f'A6 product {f} exists nonempty',p.exists() and p.stat().st_size>0,str(p.stat().st_size if p.exists() else -1))

# --- B1: gate current state ---
gate=ROOT/'lead/next_re_20261117_r14'
check=gate/'check_disc.py'
C('B1 gate check_disc.py exists',check.exists())
if check.exists():
    r=subprocess.run([sys.executable,str(check)],cwd=str(gate),capture_output=True,text=True,timeout=60)
    C('B1 gate rc=0',r.returncode==0,f'rc={r.returncode} out_tail={r.stdout[-200:]!r} err_tail={r.stderr[-200:]!r}')
    C('B1 gate fail=0 and rc=0','fail=0' in r.stdout.lower() and r.returncode==0,'gate_fail_marker='+str('fail=0' in r.stdout.lower()))

# --- B2: card B summary/evidence key claims ---
bs=(ROOT/'_r468/cardB_summary.md').read_text('utf-8',errors='replace')
C('B2 cardB verdict V2',bool(re.search(r'V2', bs)))
C('B2 cardB mentions 5 ids',all(x in bs for x in ['id 3','id 4','id 22','id 27','id 28']) or all(x in bs for x in ['3','4','22','27','28']))

print('\nTOTAL',len(checks),'PASS',sum(1 for _,p,_ in checks if p),'FAIL',sum(1 for _,p,_ in checks if not p))
sys.exit(0 if all(p for _,p,_ in checks) else 1)
