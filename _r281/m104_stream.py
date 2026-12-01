import re,sys
res=[]
def chk(n,c,d=''):
    d=str(d); res.append((n,bool(c))); print(("PASS " if c else "FAIL ")+n+("  "+d if d else ""),flush=True)
# pass 1: old desync rows + resync
old_seg=[]
with open('_r281_lead/insn.tsv') as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t')
        if '530ffd'<=a<='531003': old_seg.append((a,m,o))
print("old 530ffd..531003:",old_seg)
chk("A1 old desync rows 530ffd..531001 = 5",len([x for x in old_seg if x[0]<='531001'])==5,len(old_seg))
chk("A2 old resync 0x531003 is add",any(a=='531003' and m=='add' for a,m,o in old_seg),'')
# pass 2: single streaming pass over NEW collecting everything needed
L=[]; S=[]; ind=0; reb=[]; newresync=False; e08=[]; e08reb=False
with open('_r281/insn2.tsv') as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t')
        v=int(a,16)
        if 0x530460<=v<=0x53129f:
            L.append((a,m,o))
            if m=='call' and o.startswith('dword ptr'): ind+=1
        if 0x530ffd<=v<=0x531003 and m=='add' and v==0x531003: newresync=True
        if 0x6be176<=v<=0x6bec44:
            S.append((a,m,o))
            if a=='6bec33' and m=='call': pass
            if m=='mov' and o=='dword ptr [0x884e08], eax': e08.append(('IN',a))
        if m=='mov' and o=='dword ptr [0x884e08], eax' and a=='534b05': e08reb=True
print("loader insns",len(L),"indirect calls",ind)
chk("A3 loader indirect calls == 25",ind==25,ind)
# release-then-rebuild inside loader
for k in range(len(L)-6):
    a,m,o=L[k]
    if m=='mov' and o.startswith('ecx, dword ptr [0x8'):
        nx=[L[k+n][1:3] for n in range(1,7)]
        if nx[0][0]=='cmp' and nx[1][0]=='je' and nx[2][0]=='mov' and nx[3][0]=='push' and nx[4][0]=='call':
            reb.append((a,o,L[k+5][0]))
print("rebuild sites",[(a,c) for a,o,c in reb])
chk("A4 four release-then-rebuild sites",len(reb)==4,len(reb))
chk("A5 rebuild call sites 53050d/53054d/53058d/5305c9",[c for a,o,c in reb]==['53050d','53054d','53058d','5305c9'],[c for a,o,c in reb])
chk("A6 no 0x7c8b3d call inside loader",not any(m=='call' and o=='0x7c8b3d' for a,m,o in L),'')
chk("A7 shutdown fn calls 0x406d40 at 6bec33",[(a) for a,m,o in S if m=='call' and o=='0x406d40']==['6bec33'],[(a,o) for a,m,o in S if m=='call' and o=='0x406d40'])
chk("A8 new corpus resync at 0x531003 add",newresync,'')
chk("A9 no 0x884e08 eax-store inside shutdown window",e08==[],e08)
chk("A10 0x884e08 rebuild at 0x534b05 outside window",e08reb,'')
f=sum(1 for n,c in res if not c)
print(f"\nTOTAL {len(res)} PASS {len(res)-f} FAIL {f}")
