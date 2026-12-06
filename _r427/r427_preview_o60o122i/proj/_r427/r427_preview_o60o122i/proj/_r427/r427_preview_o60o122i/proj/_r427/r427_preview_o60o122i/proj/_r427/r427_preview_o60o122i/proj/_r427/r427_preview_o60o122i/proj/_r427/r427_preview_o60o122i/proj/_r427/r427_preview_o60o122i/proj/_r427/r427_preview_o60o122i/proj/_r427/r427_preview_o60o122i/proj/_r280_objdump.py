# -*- coding: utf-8 -*-
"""R280 m32: 独立工具交叉（objdump）——对 6 个 IFlyControl 真函数做第二次反汇编，
与 capstone 结果逐指令比对，并对每个内存操作数手工归属「接口相对 / 完整对象」。"""
import sys,subprocess,struct,re,os
sys.path.insert(0,'_r279')
from common import B,sec_of
IMG='ra2bench/gamemd.exe'
F6=[0x41b6a0,0x41b760,0x41b7d0,0x41b7f0,0x41b840,0x41b860]
END={0x41b6a0:0x41b751,0x41b760:0x41b7b7,0x41b7d0:0x41b7e7,0x41b7f0:0x41b80f,0x41b840:0x41b857,0x41b860:0x41b86c}
out=[]
for f in F6:
    e=END[f]; size=e-f
    o=sec_of(f)[1]
    # build a tiny PE-less raw dump: objdump -D -b binary -m i386 with adjust offset
    fn='/tmp/r280_%x.bin'%f
    open(fn,'wb').write(B[o:o+size])
    r=subprocess.run(['i686-w64-mingw32-objdump','-D','-b','binary','-m','i386','-M','intel',
                      '--adjust-vma=%d'%f,fn],capture_output=True,text=True)
    out.append('=== %s len=%d (objdump) ==='%(hex(f),size))
    for ln in r.stdout.splitlines():
        if re.match(r'^\s+[0-9a-f]+:',ln): out.append(ln.rstrip())
txt='\n'.join(out)
open('_r280/objdump.txt','w').write(txt+'\n')
print(txt[:4000])
