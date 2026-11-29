import sys,struct,re,subprocess
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
print('=== 审计#678 三条硬修正逐条复算 ===')
print('-- C5 比较次序（0x7d9f66 体）')
for ins in X.insns(0x7d9f66,10,160):
    print('   %08x %-22s %s %s'%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str))
print('-- C7 0x6be1c0 的两类引用')
print('   0x6bd83c:',R[X.r2o(0x6bd83c):X.r2o(0x6bd83c)+10].hex())
print('   0x6bed48:',R[X.r2o(0x6bed48):X.r2o(0x6bed48)+6].hex())
# 全镜像 dword 站点
t=struct.pack('<I',0x6be1c0); i=R.find(t); st=[]
while i>=0:
    va=None
    for s in X.SECS:
        if s['rawptr']<=i<s['rawptr']+s['rawsize']: va=s['lo']+(i-s['rawptr'])
    st.append((va,X.sec_of(va))); i=R.find(t,i+1)
print('   dword 站点:',[(hex(a),s) for a,s in st])
print('-- objdump 指令条数：不加 -w 会虚增？')
for va,n in ((0x7cb33d,798+40),(0x7b86b0,60)):
    pass
import tempfile,os
base=P_=0x400000
def objdump_range(lo,hi,pfx,extra=[]):
    f='/tmp/r211o.bin'; open(f,'wb').write(R[X.r2o(lo):X.r2o(lo)+(hi-lo)])
    r=subprocess.run(['i686-w64-mingw32-objdump','-D','-b','binary','-m','i386','-M','intel','--adjust-vma=0x%x'%lo]+extra+[f],capture_output=True,text=True,timeout=120)
    n=0
    for l in r.stdout.splitlines():
        if re.match(r'^\s+[0-9a-f]+:\t',l): n+=1
    return n
print('   c7  0x6be1c0..0x6bec49 无 -w:',objdump_range(0x6be1c0,0x6bec49,'c7'))
print('   c7  0x6be1c0..0x6bec49 有 -w:',objdump_range(0x6be1c0,0x6bec49,'c7',['-w','--insn-width=16']))
print('   c6  0x7b86b0..0x7b8724 无 -w:',objdump_range(0x7b86b0,0x7b8724,'c6'))
print('   c6  0x7b86b0..0x7b8724 有 -w:',objdump_range(0x7b86b0,0x7b8724,'c6',['-w','--insn-width=16']))
print('   c4c 0x7d9fac..0x7d9fbd 无 -w:',objdump_range(0x7d9fac,0x7d9fbd,'c4c'))
print('   c4c 0x7d9fac..0x7d9fbd 有 -w:',objdump_range(0x7d9fac,0x7d9fbd,'c4c',['-w','--insn-width=16']))
print('-- C9 两处是否同一函数')
print('   0x6be151 所在函数（0x6be1c0 起）: 0x6be1c0 <= 0x6be151 < 0x6bec49 ?',0x6be1c0<=0x6be151<0x6bec49)
print('   0x6becbd 所在:', '0x6bec60 体' if 0x6bec60<=0x6becbd<0x6bed4f else '?')
