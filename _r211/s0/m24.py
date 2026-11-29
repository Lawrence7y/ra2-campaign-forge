import sys,re,subprocess
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
lo=0x6be0c0; hi=0x6be1c0
open('/tmp/r211h.bin','wb').write(R[X.r2o(lo):X.r2o(lo)+(hi-lo)])
r=subprocess.run(['i686-w64-mingw32-objdump','-D','-b','binary','-m','i386','-M','intel','-w','--insn-width=16','--adjust-vma=0x%x'%lo,'/tmp/r211h.bin'],capture_output=True,text=True,timeout=120)
lines=[l for l in r.stdout.splitlines() if re.match(r'^\s+[0-9a-f]+:\t',l)]
print('== objdump 0x6be0c0..0x6be1c0 (%d 条)'%len(lines))
for l in lines: print('  ',l.strip()[:90])
print('== 找 0x6be0c0 之前最近的 c3+填充')
o=X.r2o(0x6be0c0)
for back in range(0,6000):
    p=o-back
    if R[p]==0xC3 and R[p+1:p+4]==b'\x90\x90\x90':
        q=p+1
        while R[q]==0x90: q+=1
        print('   last ret=0x%08x 围栏后=0x%08x'%(0x6be0c0-back,0x6be0c0-back+(q-(p+1))))
        if 0x6be0c0-back+ (q-(p+1)) < 0x6be0c0: break
