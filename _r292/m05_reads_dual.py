import sys,re,bisect
sys.path.insert(0,'_r287b')
INS={};ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
P=F=0
def chk(n,c,e=""):
    global P,F
    if c: P+=1; print("PASS %s %s"%(n,e))
    else: F+=1; print("FAIL %s %s"%(n,e))
def sel(off,ptr,forms,allow_call=False,exclude_stack=True):
    out=[]
    for a in ks:
        mn,op=INS[a]
        if mn not in forms and not (allow_call and mn=='call'): continue
        m=re.search(r'\b%s ptr \[([^\]]*)\+\s*0x%x\]'%(ptr,off),op)
        if not m: continue
        mem=m.group(1)
        if exclude_stack and mem.strip().startswith('esp'): continue
        if mn in ('mov','movzx','movsx'):
            d=op.split(',')[0].strip()
            if d.startswith('[') or ' ptr [' in d: continue
        out.append(a)
    return out
print("=== [+0x1EC] 双口径读站点 ===")
bm=sel(0x1ec,'byte',('mov','movzx','movsx'))
bc=sel(0x1ec,'byte',('cmp','test'))
dc=sel(0x1ec,'dword',(),allow_call=True)
print("  byte mov/movzx/movsx (非栈)      =",len(bm))
print("  byte cmp/test   (非栈)          =",len(bc))
print("  dword call 间接 (非栈)          =",len(dc))
chk("bm83", len(bm)==83, str(len(bm)))
chk("bc9", len(bc)==9, str(len(bc)))
chk("dc60", len(dc)==60, str(len(dc)))
chk("report_byte92", len(bm)+len(bc)==92, "%d+%d=%d"%(len(bm),len(bc),len(bm)+len(bc)))
chk("report_dword68", len(dc)+8==68, "%d+8=%d"%(len(dc),len(dc)+8))
print("  含栈的反控：byte mov 含 esp 形态 =",len(sel(0x1ec,'byte',('mov','movzx','movsx'),exclude_stack=False)))
chk("stack_forms_12", len(sel(0x1ec,'byte',('mov','movzx','movsx'),exclude_stack=False))-83==12)
print("\n=== 反控 ===")
chk("neg_0x1ee_byte_mov", len(sel(0x1ee,'byte',('mov','movzx','movsx')))==1, "仅 1 处（0x4f7870 族）")
chk("neg_0x1ec_write_not_in_reads", 0x68ad0c not in bm and 0x64c9f4 not in bm and 0x6880ad not in bm, "写站点不入读表")
chk("neg_no_word", len(sel(0x1ec,'word',('mov','movzx','movsx')))==0, "word 读 0 处")
print("\nRESULT %d PASS / %d FAIL"%(P,F))
