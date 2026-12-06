#!/usr/bin/env python3
"""R429 main-session independent baseline verification. No business-file writes.
Recomputes EXE hash, sections, key bytes, prior-round constants and gate baseline."""
import os,sys,json,struct,hashlib
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
BASE='/home/t628/projects/ra2-campaign-forge';EXE=os.path.join(BASE,'ra2bench/gamemd.exe')
D=os.path.join(BASE,'lead/next_re_20261117_r14')
ex=open(EXE,'rb').read();pe=pefile.PE(data=ex);IB=pe.OPTIONAL_HEADER.ImageBase
md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=False
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def off(va):
 for nm,v,vs,p,rs in secs:
  if v<=va<v+vs:return p+(va-v)
def u32(va):return struct.unpack_from('<I',ex,off(va))[0]
P=[];F=[]
def ok(n,c,d=''):
 (P if c else F).append((n,d));print(('PASS' if c else 'FAIL'),n,d)
ok('EXE sha256',hashlib.sha256(ex).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
text=[s for s in secs if s[0]=='.text'];ok('text section present',len(text)==1,str(text))
rdata=[s for s in secs if s[0]=='.rdata'];ok('rdata section present',len(rdata)==1,str(rdata))
# key bytes
ok('0x47aa3c c70668167e00',ex[off(0x47aa3c):off(0x47aa3c)+6]==bytes.fromhex('c70668167e00'))
ok('0x47a9e3 c70668167e00',ex[off(0x47a9e3):off(0x47a9e3)+6]==bytes.fromhex('c70668167e00'))
ok('0x47af2a ff5040',ex[off(0x47af2a):off(0x47af2a)+3]==bytes.fromhex('ff5040'))
ok('0x47af42 ff5208',ex[off(0x47af42):off(0x47af42)+3]==bytes.fromhex('ff5208'))
ok('0x47ae31 a110e48900',ex[off(0x47ae31):off(0x47ae31)+5]==bytes.fromhex('a110e48900'))
ok('0x47ae4f 8b2d10e48900',ex[off(0x47ae4f):off(0x47ae4f)+6]==bytes.fromhex('8b2d10e48900'))
ok('0x47b020 8b1d10e48900',ex[off(0x47b020):off(0x47b020)+6]==bytes.fromhex('8b1d10e48900'))
ok('table 0x7e1668+8 = 0x47ae10',u32(0x7e1670)==0x47ae10,hex(u32(0x7e1670)))
ok('table 0x7e1668+0x40 = 0x65ca70',u32(0x7e16a8)==0x65ca70,hex(u32(0x7e16a8)))
ok('old table 0x7e3a2c dword = 0x432610',u32(0x7e3a2c)==0x432610,hex(u32(0x7e3a2c)))
# single-insn decode controls
for va,hexb,mnem,op in [(0x778abb,'8d4c2440','lea','ecx, [esp + 0x40]'),
                         (0x779daa,'8d4c2410','lea','ecx, [esp + 0x10]'),
                         (0x77a02a,'8d4c2410','lea','ecx, [esp + 0x10]')]:
 d=list(md.disasm(ex[off(va):off(va)+8],va));ok('decode %x'%va,bool(d) and d[0].mnemonic==mnem and d[0].op_str==op,(d[0].mnemonic+' '+d[0].op_str) if d else '')
# five CR invariants from get_goal contract (read-only files)
for name,p,cr in [('R14',os.path.join(D,'R14_COMMON.md'),1081),
                  ('LOCK',os.path.join(BASE,'lead/LEAD_LOCK'),137),
                  ('LED',os.path.join(BASE,'lead/GOAL_THREE_TARGETS_20261018.md'),337),
                  ('BOARD',os.path.join(D,'STATUS_BOARD.md'),0),
                  ('ARCHIVE',os.path.join(D,'BOARD_ARCHIVE.md'),2952)]:
 b=open(p,'rb').read();ok('CR '+name,b.count(b'\r')==cr,(b.count(b'\r'),cr))
ok('BOARD lines <=300',open(os.path.join(D,'STATUS_BOARD.md'),'rb').read().count(b'\n')<=300)
print('SUMMARY PASS=%d FAIL=%d'%(len(P),len(F)))
json.dump({'pass':len(P),'fail':len(F),'failures':F},open(os.path.join(BASE,'_r429/lead/baseline.json'),'w'),indent=2)
sys.exit(1 if F else 0)
