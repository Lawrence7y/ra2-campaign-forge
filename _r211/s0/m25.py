import sys,re,subprocess,importlib.util as u,io,contextlib
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
sp=u.spec_from_file_location('sf','/home/t628/projects/ra2-campaign-forge/_r211/s1_FINAL.py')
m=u.module_from_spec(sp)
with contextlib.redirect_stdout(io.StringIO()): sp.loader.exec_module(m)
def od(lo,hi,extra):
    f='/tmp/r211x.bin'; open(f,'wb').write(R[X.r2o(lo):X.r2o(lo)+(hi-lo)])
    r=subprocess.run(['i686-w64-mingw32-objdump','-D','-b','binary','-m','i386','-M','intel','--adjust-vma=0x%x'%lo]+extra+[f],capture_output=True,text=True,timeout=120)
    return len([l for l in r.stdout.splitlines() if re.match(r'^\s+[0-9a-f]+:\t',l)])
cases=[('T2[1]',0x7c979c,0x7c97cb),('T2[2]',0x7cb33d,0x7cb3e5),('T2[3]',0x7d386a,0x7d3886),('T2[4]',0x7d9fac,0x7d9fbd),('0x7b86b0',0x7b86b0,0x7b8724),('0x6be1c0',0x6be1c0,0x6bec49),('0x6bec60',0x6bec60,0x6bed4f)]
print('%-10s %9s %7s %8s'%('func','capstone','od-w','od-noW'))
for nm,lo,hi in cases:
    d,ks,e,t=m.cfg(lo)
    print('%-10s %9d %7d %8d'%(nm,len(ks),od(lo,hi,['-w','--insn-width=16']),od(lo,hi,[])))
