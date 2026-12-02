# R293 m11: adjudicate A's L2 vs L1 — does the load path store GameType into +0x3f0?
import sys,re,struct,bisect
sys.path.insert(0,'_r293')
import lib293 as L
c=L.Corpus(); S=L.Strings()
P=F=0
def chk(n,cond,ex=''):
    global P,F
    if cond: P+=1; print('PASS %-60s %s'%(n,ex))
    else: F+=1; print('FAIL %-60s %s'%(n,ex))
def win(s,e):
    lo=bisect.bisect_left(c.i2a,s); hi=bisect.bisect_right(c.i2a,e); return c.ins[lo:hi]

print('== A1 execution order inside 0x67e440 (loader BEFORE getter) ==')
seq=[(a,mn,op) for a,bs,mn,op in win(0x67e45a,0x67e4e8) if mn=='call']
for a,mn,op in seq: print('  %x call %s'%(a,op))
chk('A1a 0x681840 (loader) is called at 0x67e4ca, before 0x6812d0 at 0x67e4e3',
    seq[0][2]=='0x680ff0' and [x for x in seq if x[2]=='0x681840'][0][0]==0x67e4ca
    and [x for x in seq if x[2]=='0x6812d0'][0][0]==0x67e4e3)

print('== A2 0x682570 writes the read value THROUGH the dest pointer (edi) ==')
b=L.fbody(c,0x682570)
store=[('%x'%a,mn,op) for a,bs,mn,op in b if mn=='mov' and op.startswith('dword ptr [edi]')]
for x in store: print('  ',x)
chk('A2a 0x68258a mov [edi],0 (init)', any(a=='68258a' for a,_,_ in store))
chk('A2b 0x682621 mov [edi],edx (stores value read by IPropertyStorage::Read)',
    any(a=='682621' and op=='dword ptr [edi], edx' for a,_,op in store))
chk('A2c edi loaded from [esp+0x2c] == 3rd arg (dest pointer)',
    any(mn=='mov' and op=='edi, dword ptr [esp + 0x2c]' for a,bs,mn,op in b))
rd=[('%x'%a,op) for a,bs,mn,op in b if mn=='call' and '[' in op]
print('  indirect calls:',rd)
chk('A2d reads via IPropertyStorage vtable +0x10 (count/type) and +0xc (Read)',
    any(op=='dword ptr [ecx + 0x10]' for _,op in rd) and any(op=='dword ptr [ecx + 0xc]' for _,op in rd))

print('== A3 the loader really targets +0x3f0 for id 0x66 ==')
fb=L.fbody(c,0x681840)
pairs=[]
for k,(a,bs,mn,op) in enumerate(fb):
    if mn=='call' and op in ('0x682570','0x6824b0','0x682d30','0x6822f0','0x682150'):
        pid=None;dest=None
        for x in reversed(fb[max(0,k-8):k]):
            if x[2]=='push' and re.match(r'^0x[0-9a-f]+$',x[3]) and int(x[3],16)<=0x100 and pid is None: pid=int(x[3],16)
            if x[2]=='lea' and 'ebx' in x[3] and dest is None: dest=x[3]
        pairs.append((a,op,pid,dest))
for a,op,pid,dest in pairs: print('  %x %-10s id=%s dest=%s'%(a,op,('0x%x'%pid) if pid else 'NA',dest))
chk('A3a 0x681b70 lea edx,[ebx+0x3f0] ; 0x681b77 push 0x66 ; 0x681b7c call 0x682570',
    c.at(0x681b70)[3]=='edx, [ebx + 0x3f0]' and c.at(0x681b77)[3]=='0x66' and c.at(0x681b7c)[3]=='0x682570')
chk('A3b 0x682103 lea edx,[ebx+0x3f0] ; 0x68210c push 0x66 ; 0x68210f call 0x6824b0 (4-byte read)',
    c.at(0x682103)[3]=='edx, [ebx + 0x3f0]' and c.at(0x68210c)[3]=='0x66' and c.at(0x68210f)[3]=='0x6824b0')

print('== A4 sibling ids prove the id->field convention ==')
chk('A4a id 0x64 Scenario Number -> [ebx+0x18c]', c.at(0x681af8)[3]=='ecx, [ebx + 0x18c]' and c.at(0x681aff)[3]=='0x64')
chk('A4b id 0x65 Campaign -> [ebx+0x188]', c.at(0x681b34)[3]=='edx, [ebx + 0x188]' and c.at(0x681b3b)[3]=='0x65')
chk('A4c NC: 0x6823d0 (id 2) writes to stack buffer, not +0x3f0',
    not any('0x3f0' in op for a,bs,mn,op in L.fbody(c,0x6823d0)))

print('== A5 round trip: serializer writes [esi+0x3f0] back out as id 0x66 ==')
sb=L.fbody(c,0x6812e0)
rt=[('%x'%a,op) for a,bs,mn,op in sb if mn=='mov' and op=='edx, dword ptr [esi + 0x3f0]']
print('  ',rt)
chk('A5a serializer reads [esi+0x3f0] at 0x68158d and 0x6817fb', [a for a,_ in rt]==['68158d','6817fb'], str(rt))
chk('A5b id 0x66 pushed at 0x681598 and 0x681804, right after the [esi+0x3f0] read',
    c.at(0x681598)[3]=='0x66' and c.at(0x681804)[3]=='0x66'
    and c.at(0x68159d)[3]=='0x682b80' and c.at(0x681807)[3]=='0x682a90')
chk('A5c NC: 0x6812e0 callers == 1 (save path 0x67d055)',
    [hex(x) for x in c.callers(0x6812e0)]==['0x67d055'])

print('== A6 verdict (each clause recomputed, no tautology) ==')
# L1 needs all four: loader runs, loader writes dest, ctor zeroed earlier, getter reads dest
calls=[(a,op) for a,bs,mn,op in win(0x67e45a,0x67e4e8) if mn=='call']
order=[op for a,op in calls]
chk('A6a L1 clause 1: ctor(0x680ff0) -> loader(0x681840) -> getter(0x6812d0) in that order',
    order.index('0x680ff0')<order.index('0x681840')<order.index('0x6812d0'), str(order))
chk('A6b L1 clause 2: helper 0x682570 stores the Read result into dest (0x682621 mov [edi],edx)',
    c.at(0x682621)[3]=='dword ptr [edi], edx' and c.at(0x682579)[3]=='edi, dword ptr [esp + 0x2c]')
chk('A6c L1 clause 3: loader maps id 0x66 to [ebx+0x3f0] on both paths',
    c.at(0x681b77)[3]=='0x66' and c.at(0x68210c)[3]=='0x66')
chk('A6d L1 clause 4: getter returns exactly [ecx+0x3f0] and the very next insn writes the global',
    c.at(0x6812d0)[3]=='eax, dword ptr [ecx + 0x3f0]' and c.at(0x67e4e8)[3]=='dword ptr [0xa8b238], eax')
chk('A6e L2 refuted: the ctor call site (0x67e461) precedes the loader call site (0x67e4ca), and the ctor does zero +0x3f0',
    0x67e461<0x67e4ca and c.at(0x67e461)[3]=='0x680ff0' and c.at(0x67e4ca)[3]=='0x681840')
# 0x681009 is inside the insn.tsv desync region (see m10 T4b); use objdump's true decoding
import subprocess
_obj=subprocess.run(['i686-w64-mingw32-objdump','-D','--start-address=0x680ff0','--stop-address=0x681051','-M','intel','ra2bench/gamemd.exe'],capture_output=True,text=True).stdout
_ctor_zero=[l.strip() for l in _obj.splitlines() if 'dwordptr[eax+0x3f0],ecx' in l.replace(' ','').lower()]
chk('A6f L2 refuted: objdump confirms the ctor zeroes +0x3f0 with ecx(==0) at 0x681009',
    len(_ctor_zero)==1 and _ctor_zero[0].startswith('681009'), str(_ctor_zero))

print('\nTOTAL PASS=%d FAIL=%d'%(P,F))
