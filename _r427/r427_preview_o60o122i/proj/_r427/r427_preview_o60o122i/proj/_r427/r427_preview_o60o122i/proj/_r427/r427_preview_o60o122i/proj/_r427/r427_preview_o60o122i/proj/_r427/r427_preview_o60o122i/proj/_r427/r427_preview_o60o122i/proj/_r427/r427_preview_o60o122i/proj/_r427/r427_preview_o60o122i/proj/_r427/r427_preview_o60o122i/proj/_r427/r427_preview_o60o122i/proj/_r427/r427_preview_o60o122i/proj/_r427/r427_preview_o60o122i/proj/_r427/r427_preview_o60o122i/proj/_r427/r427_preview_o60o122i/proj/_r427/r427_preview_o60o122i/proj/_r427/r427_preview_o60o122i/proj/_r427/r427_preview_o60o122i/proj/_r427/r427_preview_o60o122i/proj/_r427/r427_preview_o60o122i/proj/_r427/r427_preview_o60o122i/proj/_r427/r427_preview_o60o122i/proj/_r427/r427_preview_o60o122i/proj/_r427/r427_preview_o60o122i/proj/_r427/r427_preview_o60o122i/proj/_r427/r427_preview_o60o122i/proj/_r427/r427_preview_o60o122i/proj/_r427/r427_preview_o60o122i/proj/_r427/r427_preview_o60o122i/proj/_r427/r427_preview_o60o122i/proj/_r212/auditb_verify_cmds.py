# -*- coding: utf-8 -*-
"""R212 审计 B：把交付用的最小复算命令逐条真实执行，验证命令可跑且输出与本审计一致。"""
import subprocess, json, textwrap

PY = 'python3'
CMDS = {
 'C1': PY + " -c \"import sys;sys.path.insert(0,'_r211/s0');import pe_x as X;"
            "print([X.dw(0x87c958+i*0x30) for i in range(5)],hex(0x87c958+5*0x30),hex(X.dw(0x87c958+5*0x30)))\"",
 'C2': PY + " -c \"import sys;sys.path.insert(0,'_r211/s0');import pe_x as X;"
            "o=X.r2o(0x87c950);print(X.RAW[o:o+4].hex(),X.dw(0x87c954))\"",
 'C3': PY + " -c \"import sys;sys.path.insert(0,'_r211/s0');import pe_x as X;"
            "print([X.RAW[X.r2o(a+0x10):X.r2o(a+0x10)+8].hex() for a in [0x87c958+i*0x30 for i in range(5)]])\"",
 'C5const': PY + " -c \"import sys;sys.path.insert(0,'_r211/s0');import pe_x as X;"
            "f=lambda a:[(lambda i:(i.mnemonic,i.op_str))(next(iter(X.md_l.disasm(X.RAW[X.r2o(a):X.r2o(a)+16],a))))for a in [0x7d36a6,0x7d36a0,0x7d369a,0x7d3694]];print(f(0))\"",
 'C6iat': PY + " -c \"import sys;sys.path.insert(0,'_r211/s0');import pe_x as X;"
           "print(X.iatn(0x7e12d8),X.iatn(0x7e12dc))\"",
 'C7callers': PY + " -c \"import sys,struct;sys.path.insert(0,'_r211/s0');import pe_x as X;"
               "T=X.B['.text'];O=X.r2o(T['lo']);D=X.RAW[O:O+T['hi_file']-T['lo']];t=0x7d5ac0;"
               "print([hex(T['lo']+j) for j in [k for k in range(len(D)) if D.startswith(b'\\xe8'+struct.pack('<i',t-(T['lo']+k+5)),k)]])\"",
 'C8callers': PY + " -c \"import sys,struct;sys.path.insert(0,'_r211/s0');import pe_x as X;"
               "T=X.B['.text'];O=X.r2o(T['lo']);D=X.RAW[O:O+T['hi_file']-T['lo']];t=0x7d5b79;"
               "print([hex(T['lo']+j) for j in [k for k in range(len(D)) if D.startswith(b'\\xe8'+struct.pack('<i',t-(T['lo']+k+5)),k)]])\"",
 'C10callers': PY + " -c \"import sys,struct;sys.path.insert(0,'_r211/s0');import pe_x as X;"
                "T=X.B['.text'];O=X.r2o(T['lo']);D=X.RAW[O:O+T['hi_file']-T['lo']];t=0x7cbe1c;"
                "print([hex(T['lo']+j) for j in [k for k in range(len(D)) if D.startswith(b'\\xe8'+struct.pack('<i',t-(T['lo']+k+5)),k)]])\"",
 'C11': PY + " -c \"import sys;sys.path.insert(0,'_r211/s0');import pe_x as X;"
         "t=lambda a,b:[X.dw(x) for x in range(a,b,4)];"
         "r=[(a,b,t(a,b)) for a,b in ((0x812000,0x815da4),(0x815da8,0x815dbc),(0x815dc0,0x815dd0),(0x815dd4,0x815ddc))];"
         "print([(len(v),v.count(0)) for _,_,v in r],r[1][2][:5],hex(min(x for x in r[0][2] if x)),hex(max(x for x in r[0][2] if x)),all(0x401000<=x<0x7e038d for x in r[0][2] if x))\"",
 'C13bytes': PY + " -c \"import sys;sys.path.insert(0,'_r211/s0');import pe_x as X;"
             "o=X.r2o(0x6be0c6);print(X.RAW[o:o+5].hex(),hex(0x6be0c6+5+int.from_bytes(X.RAW[o+1:o+5],'little',signed=True)))\"",
 'C14': PY + " -c \"import sys;sys.path.insert(0,'_r211/s0');import pe_x as X;"
         "e=[(X.dw(0x87cba8+i*8),X.dw(0x87cba8+i*8+4)) for i in range(18)];"
         "print([c for c,_ in e]);print([(c,X.cstr_at(p,80)) for c,p in e if c in (9,24)])\"",
}
CFG = (
 "import sys;sys.path.insert(0,'_r211/s0');import pe_x as X\n"
 "JC={'je','jne','jz','jnz','jb','jbe','ja','jae','jl','jle','jg','jge','js','jns','jo','jno','jp','jnp','jpe','jpo'}\n"
 "def d(a):\n"
 " o=X.r2o(a)\n"
 " for i in X.md_l.disasm(X.RAW[o:o+16],a):return i\n"
 "def f(e,allj):\n"
 " b={};w=[e];m=e;r=0\n"
 " while w:\n"
 "  a=w.pop()\n"
 "  if a in b:continue\n"
 "  i=d(a)\n"
 "  if not i:continue\n"
 "  b[a]=(i.size,i.mnemonic,i.op_str);m=max(m,a+i.size)\n"
 "  if i.mnemonic.startswith('ret'):r+=1;continue\n"
 "  t=int(i.op_str,16) if i.op_str.startswith('0x') else None\n"
 "  if i.mnemonic=='jmp':\n"
 "   if t is not None and (allj or (e<=t<m and t not in b)):w.append(t)\n"
 "   continue\n"
 "  if i.mnemonic in JC:\n"
 "   if t is not None:w.append(t)\n"
 "   w.append(a+i.size);continue\n"
 "  w.append(a+i.size)\n"
 " print(hex(e),'insn',len(b),'bytes',sum(v[0] for v in b.values()),'ret',r,'maxend',hex(m),"
 "'6be0cb' , 0x6be0cb in b, '6be14e', 0x6be14e in b)\n"
 "f(int(sys.argv[1],16), sys.argv[2]=='all')\n"
)
open('/home/t628/projects/ra2-campaign-forge/_r212/auditb_cfg.py', 'w').write(CFG)
for ea, tag in (('0x7d3482','C4'), ('0x7d3679','C5'), ('0x7d362f','C6'), ('0x7d5ac0','C7'),
                ('0x7d5b79','C8'), ('0x7dabac','C9'), ('0x7cbe1c','C10'),
                ('0x6bb9a0','C12')):
    CMDS[tag + '_cfg'] = PY + ' _r212/auditb_cfg.py ' + ea + ' all'
    CMDS[tag + '_cfgcard'] = PY + ' _r212/auditb_cfg.py ' + ea + ' card'

for k, c in CMDS.items():
    p = subprocess.run(c, shell=True, capture_output=True, text=True)
    print('---', k, 'rc', p.returncode, '|', c[:90].replace('\n', ' '))
    print('   OUT:', p.stdout.strip()[:600])
    if p.returncode: print('   ERR:', p.stderr.strip()[:300])
