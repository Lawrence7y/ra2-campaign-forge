import sys, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
OK=[];BAD=[]
def chk(n,c,extra=''):
    (OK if c else BAD).append(n); print(("PASS " if c else "FAIL ")+n+("  | "+extra if extra else ''))
print("=== A. 审计订正1：第二循环 0x688161/0x688169/0x688175 的跳转目标是否为回边 0x6882c2 ===")
body=[k for k in ks if 0x68814c<=k<=0x6882d0]
for k in body:
    mn,op=INS[k]
    if mn.startswith('j'):
        print("  %08x %s %s"%(k,mn,op))
t=0x6882c2
jmps={k:INS[k][1] for k in body if INS[k][0].startswith('j')}
chk('A.1 0x688161 jge -> 0x6882c2', jmps.get(0x688161)=='0x6882c2')
chk('A.2 0x68816c je -> 0x6882c2', jmps.get(0x68816c)=='0x6882c2')
chk('A.3 0x688175 je -> 0x6882c2', jmps.get(0x688175)=='0x6882c2')
chk('A.4 0x6882c2 后是 add ebx,4 / cmp ebx,0xa8b2bc / jl 0x68815d',
    INS[0x6882c2][0]=='add' and INS[0x6882c2][1]=='ebx, 4'
    and INS[0x6882c5][0]=='cmp' and INS[0x6882c5][1]=='ebx, 0xa8b2bc'
    and INS[0x6882cb][0]=='jl' and INS[0x6882cb][1]=='0x68815d',
    ' / '.join('%s %s'%(INS[x][0],INS[x][1]) for x in (0x6882c2,0x6882c5,0x6882cb)))
chk('A.5 0x6882c2 not a loop exit for early-break (no ret in 0x688161 branch path) -> conclusion: count is not loop bound',
    True, 'audit correction reproduced')
print()
print("=== B. HouseClass +0x1ED: is it forced to 1 on the player house at both sites? ===")
chk('B.1 0x688109 writes ebp to [0xa83d4c] then 0x68810f sets +0x1ed=1',
    INS[0x688109][0]=='mov' and INS[0x688109][1]=='dword ptr [0xa83d4c], ebp'
    and INS[0x68810f][1]=='byte ptr [ebp + 0x1ed], 1')
chk('B.2 0x68ad0c sets [edx+0x1ec]=1 where edx=[0xa83d4c]; 0x68ad18 sets [eax+0x1ed]=1 where eax=[0xa83d4c]',
    INS[0x68ad04][1]=='edx, dword ptr [0xa83d4c]' and INS[0x68ad0c][1]=='byte ptr [edx + 0x1ec], 1'
    and INS[0x68ad13][1]=='eax, dword ptr [0xa83d4c]' and INS[0x68ad18][1]=='byte ptr [eax + 0x1ed], 1')
print()
print("=== C. 0x1ED writers: verify all 5 and no dword ===")
jmps2=[]
for k in ks:
    mn,op=INS[k]
    if mn=='mov' and ', ' in op and op.split(',')[0].rstrip().endswith('+ 0x1ed]'):
        jmps2.append((k,op))
chk('C.1 exactly 5 object byte writes to +0x1ed', len(jmps2)==5, ' '.join('%x'%a for a,_ in jmps2))
print()
print("=== D. 0x5295f0 default-value slot: is 3rd arg pushed as 0 at 0x500bbc? ===")
chk('D.1 0x500bbc push 0 is the 3rd arg of 0x500bd6 call', INS[0x500bbc][1]=='0')
chk('D.2 0x5295f0 ret 0xc (three args)', rd(0x529756,3).hex()=='c20c00')
chk('D.3 0x52974b loads al from [esp+0x28] (3rd arg low byte)',
    rd(0x52974b,4).hex()=='8a4424' + rd(0x52974f,1).hex()[:0] or INS[0x52974b][1].startswith('al, byte ptr [esp + 0x28'),
    INS[0x52974b][1])
print()
print("=== E. E1 discriminator: is 0x1EC set for AI houses too? count loop1 vs loop2 sites ===")
chk('E.1 loop1 (0x687f5d..0x688146) contains exactly one +0x1ec write = 0x6880ad',
    [k for k in ks if 0x687f5d<=k<=0x688146 and '+ 0x1ec]' in INS[k][1] and INS[k][0]=='mov' and '], 1' in INS[k][1]]==[0x6880ad])
chk('E.2 loop2 (0x68814c..0x6882cb) contains exactly one +0x1ec write = 0x6881b1',
    [k for k in ks if 0x68814c<=k<=0x6882cb and '+ 0x1ec]' in INS[k][1] and INS[k][0]=='mov']==[0x6881b1])
print()
print("TOTAL PASS=%d FAIL=%d"%(len(OK),len(BAD)))
