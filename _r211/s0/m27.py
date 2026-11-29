import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
print('== 0x6bde00..0x6be0d0 稀疏扫描 找 push ebp/mov ebp,esp 或 c3+90')
o=X.r2o(0x6bddf0)
b=R[o:o+0x2e0]
import re
for m in re.finditer(rb'\xc3\x90{2,}',b):
    print('  ret+NOP @0x%08x'%(0x6bddf0+m.start()))
for m in re.finditer(rb'\x55\x8b\xec',b):
    print('  func prologue @0x%08x'%(0x6bddf0+m.start()))
print('== 0x6bddf0 起 objdump 前 90 条（-w）')
import subprocess
lo=0x6bddf0; hi=lo+0x2e0
open('/tmp/q.bin','wb').write(R[X.r2o(lo):X.r2o(lo)+(hi-lo)])
r=subprocess.run(['i686-w64-mingw32-objdump','-D','-b','binary','-m','i386','-M','intel','-w','--insn-width=16','--adjust-vma=0x%x'%lo,'/tmp/q.bin'],capture_output=True,text=True)
ls=[l for l in r.stdout.splitlines() if re.match(r'^\s+[0-9a-f]+:\t',l)]
print('  total %d 条'%len(ls))
for l in ls[:60]: print('  ',l.strip()[:80])
