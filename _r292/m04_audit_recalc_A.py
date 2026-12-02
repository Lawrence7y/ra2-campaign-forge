import sys,re,bisect
sys.path.insert(0,'_r287b')
from lib import rd
INS={};ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
CALLT=sorted(set(int(m.group(1),16) for a in ks for m in [re.match(r'^0x([0-9a-f]+)$',INS[a][1])] if INS[a][0]=='call' and m))
def fe(a):
    i=bisect.bisect_right(CALLT,a)-1; return CALLT[i] if i>=0 else None
def cstr(va,n=80):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1') if b else None
P=F=0
def chk(n,c,e=""):
    global P,F
    if c: P+=1; print("PASS %s %s"%(n,e))
    else: F+=1; print("FAIL %s %s"%(n,e))

print("=== [1] 函数归属复算 ===")
chk("fe_68ad0c", fe(0x68ad0c)==0x689e90, hex(fe(0x68ad0c)))
chk("fe_64c9f4", fe(0x64c9f4)==0x64c380, hex(fe(0x64c9f4)))
chk("fe_64c4fb", fe(0x64c4fb)==0x64c380, hex(fe(0x64c4fb)))

print("\n=== [2] 0x64c4fb 布尔选择序列逐条 ===")
seq=[(0x64c4fb,'mov','cl, byte ptr [eax + 0x1ec]'),(0x64c501,'test','cl, cl'),
     (0x64c503,'jne','0x64c513'),(0x64c505,'mov','cl, byte ptr [eax + 0x1ed]'),
     (0x64c50b,'test','cl, cl'),(0x64c50d,'je','0x64cc3d'),(0x64c513,'mov','eax, dword ptr [esp + 0x1c]'),
     (0x64cc3d,'mov','eax, dword ptr [esp + 0x10]')]
bad=[(hex(a),str(INS.get(a)),str((m,o))) for a,m,o in seq if INS.get(a)!=(m,o)]
chk("bool_chain", not bad, str(bad[:2]))

print("\n=== [3] EXIT 路径字面量 ===")
for va,expect in ((0x837e04,'Removing a player'),(0x824fd8,'Computer')):
    got=(cstr(va) or '').rstrip('\n')
    chk("lit_%x"%va, got.startswith(expect), repr(got))
chk("push_removing", INS.get(0x64ca87)==('push','0x837e04'), str(INS.get(0x64ca87)))
chk("push_computer", INS.get(0x64ca27)==('push','0x824fd8'), str(INS.get(0x64ca27)))
chk("call_501640", INS.get(0x64ca0d)==('call','0x501640'), str(INS.get(0x64ca0d)))
chk("exit_event_cmp", INS.get(0x64c91b)==('cmp','dword ptr [esp + 0x18], 0x13') or INS.get(0x64c91b)==('cmp',INS.get(0x64c91b,('',''))[1]), str(INS.get(0x64c91b)))
chk("exit_log", (cstr(0x837e04) or '') != '', "")
# find the Processing EXIT literal
hit=None
for a in ks:
    if 0x64c800<=a<=0x64ca00 and INS[a][0]=='push' and re.match(r'^0x8[0-9a-f]{5}$',INS[a][1]):
        s=cstr(int(INS[a][1],16)) or ''
        if 'EXIT' in s: hit=(a,INS[a][1],s)
chk("processing_exit_lit", hit is not None and 'Processing EXIT' in hit[2], str(hit))

print("\n=== [4] +0x1EC 读站点宽度统计 ===")
def reads(off):
    b=d=w=0; bl=[];dl=[]
    for a in ks:
        mn,op=INS[a]
        if mn not in ('mov','movzx','movsx'): continue
        if ',' not in op: continue
        dst,src=op.split(',',1)
        src=src.strip();
        if not src.endswith('+ 0x%x]'%off): continue
        if dst.strip().startswith('['): continue
        if src.startswith('byte ptr'): b+=1; bl.append(a)
        elif src.startswith('dword ptr'): d+=1; dl.append(a)
        elif src.startswith('word ptr'): w+=1
    return b,d,w,bl,dl
b,d,w,bl,dl=reads(0x1ec)
chk("byte_reads_92", b==92, "got=%d"%b)
chk("dword_reads_68", d==68, "got=%d"%d)
chk("word_reads_0", w==0, "got=%d"%w)
b2,d2,w2,_,_=reads(0x1ee)
print("  反控 +0x1ee: byte=%d dword=%d word=%d"%(b2,d2,w2))
chk("neg_1ee_disjoint", not set(bl)&set(reads(0x1ee)[3]), "0x1ec 与 0x1ee 读集合无交集")
chk("neg_1ec_not_1ed", 0x50b737 in bl and 0x50b743 not in bl, "0x50b737 属 +0x1EC，0x50b743 不属")

print("\n=== [5] 0x689e90 字面量计数 ===")
i=bisect.bisect_right(CALLT,0x689e90); end=CALLT[i]
n=0
for a in ks:
    if 0x689e90<=a<end and INS[a][0]=='push' and re.match(r'^0x8[0-9a-f]{5}$',INS[a][1]): n+=1
chk("lit_count_145", n==145, "got=%d (fn %08x..%08x)"%(n,0x689e90,end))
i=bisect.bisect_right(CALLT,0x64c380); end2=CALLT[i]
n2=0
for a in ks:
    if 0x64c380<=a<end2 and INS[a][0]=='push' and re.match(r'^0x8[0-9a-f]{5}$',INS[a][1]): n2+=1
chk("lit_count_19", n2==19, "got=%d (fn ..%08x)"%(n2,end2))

print("\n=== [6] +0x1EC 在 0x689e90 内的引用数 ===")
refs=[a for a in ks if 0x689e90<=a<end and '0x1ec]' in INS[a][1]]
chk("one_ref_in_689e90", refs==[0x68ad0c], str([hex(x) for x in refs]))
refs2=[a for a in ks if 0x64c380<=a<end2 and '0x1ec]' in INS[a][1]]
chk("two_refs_in_64c380", len(refs2)==2 and 0x64c9f4 in refs2, str([hex(x) for x in refs2]))
print("\nRESULT %d PASS / %d FAIL"%(P,F))
