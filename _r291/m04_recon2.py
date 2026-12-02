import sys, struct, bisect, re
sys.path.insert(0, '_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
CALLT=sorted(set(int(m.group(1),16) for a in ks for m in [re.match(r'^0x([0-9a-f]+)$',INS[a][1])] if INS[a][0]=='call' and m))
def fent(a):
    i=bisect.bisect_right(CALLT,a)-1; return CALLT[i] if i>=0 else None
def d32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None

print("=== R1. ALL operand mentions of +0x1ec / +0x1ed / +0x1ee, classified ===")
for off in (0x1ec,0x1ed,0x1ee):
    pat='+ 0x%x]'%off
    tot=[a for a in ks if INS[a][1].endswith(pat) or (pat+',') in INS[a][1] or (pat+' ') in INS[a][1]]
    stack=[a for a in tot if '[esp' in INS[a][1]]
    obj=[a for a in tot if '[esp' not in INS[a][1]]
    wr=[a for a in obj if INS[a][0]=='mov' and (pat+',') in INS[a][1] and '(esp' not in INS[a][1]]
    print(" offset %#x total=%d stack_fp=%d obj=%d writes(obj)=%d" % (off,len(tot),len(stack),len(obj),len(wr)))
    nonwrite=[a for a in obj if a not in wr]
    print("   NON-WRITE mentions (%d):"%len(nonwrite))
    for a in nonwrite:
        print("     %08x fn=%s  %s %s" % (a, ('%x'%fent(a)) if fent(a) else '?', INS[a][0], INS[a][1]))
print()
print("=== R2. 0x4f54a0 ctor prologue (bl source for +0x1ec/1ed/1ee init) ===")
for a,sz,mn,op in dis(0x4f54a0, 0x120):
    print("%08x %-28s %s %s" % (a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print()
print("=== R3. final init sequence at 0x4f56d0..0x4f5710 ===")
for a,sz,mn,op in dis(0x4f56d0, 0x50):
    print("%08x %-28s %s %s" % (a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print()
print("=== R4. who WRITES the rosters 0xa8da78/0xa8da84/0xa8b274/0xa8b29c ===")
for g in ('0xa8da78','0xa8da84','0xa8b274','0xa8b29c','0xa8b25c','0xa83c9c'):
    hits=[a for a in ks if g in INS[a][1] and INS[a][0] in ('mov','movzx','or','and','inc','dec','add','cmp','push','lea')]
    wr=[a for a in hits if INS[a][0]=='mov' and INS[a][1].split(',')[0].strip() in ('dword ptr ['+g+']','byte ptr ['+g+']','['+g+']')]
    print("  %s writes=%s" % (g, ' '.join('%x(%s)'%(a,INS[a][1]) for a in wr)))
