import sys,re,subprocess
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
print('== 0x6be0cb 之前最近的 ret+填充 与 0x6be176 之后到 0x6be1c0')
for lo,hi,nm in [(0x6bdf00,0x6be0d0,'A'),(0x6be176,0x6be1c2,'B')]:
    open('/tmp/s.bin','wb').write(R[X.r2o(lo):X.r2o(lo)+(hi-lo)])
    r=subprocess.run(['i686-w64-mingw32-objdump','-D','-b','binary','-m','i386','-M','intel','-w','--insn-width=16','--adjust-vma=0x%x'%lo,'/tmp/s.bin'],capture_output=True,text=True)
    ls=[l.strip() for l in r.stdout.splitlines() if re.match(r'^\s+[0-9a-f]+:\t',l)]
    print('---- %s 0x%08x..0x%08x  %d 条'%(nm,lo,hi,len(ls)))
    for l in ls[-14:]: print('   ',l[:78])
print('== 0x6be151 站点前后 24 B')
print('  ',R[X.r2o(0x6be140):X.r2o(0x6be140)+0x30].hex())
print('== 0x6be1b6..0x6be1c2 填充')
print('  ',R[X.r2o(0x6be1b0):X.r2o(0x6be1b0)+0x18].hex())
