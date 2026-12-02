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
P=F=0
def chk(n,c,e=""):
    global P,F
    if c: P+=1; print("PASS %s %s"%(n,e))
    else: F+=1; print("FAIL %s %s"%(n,e))

print("=== [A4] 清零点另受 (0xa8d5f8 & 2) 门控 ===")
g=[a for a in ks if '0xa8d5f8' in INS[a][1] and 0x64c380<=a<0x64cda0]
print("   0x64c380 体内 0xa8d5f8 引用:", [(hex(a),INS[a]) for a in g])
chk("a4_gate", any(INS[a][0]=='test' and INS[a][1]=='byte ptr [0xa8d5f8], 2' for a in g), str([(hex(a),INS[a]) for a in g]))
ev=[a for a in ks if 0x64c380<=a<0x64cda0 and INS[a][0]=='cmp' and '0x13' in INS[a][1]]
print("   事件类型 0x13 比较:", [(hex(a),INS[a][1]) for a in ev])
chk("a4_event13", len(ev)>=1, str([hex(a) for a in ev]))
print("   审计称 A4 的「三元顺序与真实字节序不符」：实测 0x64c9f4 前后 ——")
for a in ks:
    if 0x64c9e0<=a<=0x64ca40: print("      %08x %-9s %s"%(a,INS[a][0],INS[a][1]))

print("\n=== [A6] 92/68 口径不对称 ===")
bm=[a for a in ks if INS[a][0] in ('mov','movzx','movsx') and re.search(r'byte ptr \[([^\]]*)\+\s*0x1ec\]',INS[a][1]) and not INS[a][1].split(',')[0].strip().startswith('[') and not INS[a][1].split(',')[0].strip().startswith(('byte','word','dword')) and not re.search(r'byte ptr \[([^\]]*)\+\s*0x1ec\]',INS[a][1]).group(1).strip().startswith('esp')]
bc=[a for a in ks if INS[a][0] in ('cmp','test') and re.search(r'byte ptr \[([^\]]*)\+\s*0x1ec\]',INS[a][1]) and not re.search(r'byte ptr \[([^\]]*)\+\s*0x1ec\]',INS[a][1]).group(1).strip().startswith('esp')]
dc=[a for a in ks if INS[a][0]=='call' and re.search(r'dword ptr \[([^\]]*)\+\s*0x1ec\]',INS[a][1]) and not re.search(r'dword ptr \[([^\]]*)\+\s*0x1ec\]',INS[a][1]).group(1).strip().startswith('esp')]
dm=[a for a in ks if INS[a][0]=='mov' and re.search(r'dword ptr \[([^\]]*)\+\s*0x1ec\]',INS[a][1]) and not INS[a][1].split(',')[0].strip().startswith('[') and not INS[a][1].split(',')[0].strip().startswith(('byte','word','dword')) and not re.search(r'dword ptr \[([^\]]*)\+\s*0x1ec\]',INS[a][1]).group(1).strip().startswith('esp')]
print("   byte mov=%d cmp=%d -> %d ; dword call=%d mov=%d -> %d"%(len(bm),len(bc),len(bm)+len(bc),len(dc),len(dm),len(dc)+len(dm)))
chk("a6_bytes_92", len(bm)+len(bc)==92, str(len(bm)+len(bc)))
chk("a6_dword_68", len(dc)+len(dm)==68, str(len(dc)+len(dm)))
chk("a6_dword_call_60", len(dc)==60, "68 里 %d 条是间接 call 穿越"%len(dc))

print("\n=== [B6] +0x48 / +0x49 漏字段 ===")
for a,exp in ((0x5c401e,'mov'),(0x5c3f96,'mov'),(0x5c400a,'mov'),(0x5c4196,'mov'),(0x5c4282,'mov')):
    got=INS.get(a)
    ok = got and got[0]==exp and re.search(r'(0x48|0x49)\]',got[1]) is not None
    chk("b6_%x"%a, ok, str(got))
chk("b6_in_family", all(0x5c3ec0<=a<0x5c4f30 for a in (0x5c401e,0x5c3f96,0x5c400a,0x5c4196,0x5c4282)), "全落 0x5c3ec0")
print("\n   +0x7f 活字段阅读链:")
for a in ks:
    if 0x5dcf99<=a<=0x5dcfc5: print("      %08x %-9s %s"%(a,INS[a][0],INS[a][1]))
chk("b6_7f_read", INS.get(0x5dcfa2)==('mov','edx, dword ptr [eax + 0x7f]'), str(INS.get(0x5dcfa2)))
chk("b6_7f_test", INS.get(0x5dcfa5)==('test','edx, edx'), str(INS.get(0x5dcfa5)))
def cstr(va,n=64):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1') if b else None
chk("b6_hostnomap", (cstr(0x831288) or '').find('netdlg2')>=0 and (cstr(0x831460) or '')=='GUI:HostNoMap', "%r / %r"%(cstr(0x831288),cstr(0x831460)))
chk("b6_call7c", INS.get(0x78a3f6)==('call','dword ptr [eax + 0x7c]'), str(INS.get(0x78a3f6)))
chk("b6_call84", INS.get(0x7a5457)==('call','dword ptr [edx + 0x84]'), str(INS.get(0x7a5457)))

print("\n=== [B2] 0x5e1360 的 12 字节写回反驳「10 字节」 ===")
for a in ks:
    if 0x5e1360<=a<=0x5e1400: print("   %08x %-9s %s"%(a,INS[a][0],INS[a][1]))
print("\n=== [B3] +0x4b 写站点计数 ===")
w4b=[a for a in ks if INS[a][0]=='mov' and INS[a][1].split(',')[0].strip().endswith('+ 0x4b]')]
print("   全语料 +0x4b 写站点 %d 处"%len(w4b))
chk("b3_writes_30", len(w4b)==30, str(len(w4b)))
print("\n=== [B5] 三处插入路径用立即数 ===")
w73=[(a,INS[a][1]) for a in ks if INS[a][0]=='mov' and INS[a][1].split(',')[0].strip().endswith('+ 0x73]')]
print("   +0x73 写站点:", [(hex(a),o) for a,o in w73])
chk("b5_imm_writers", len([1 for a,o in w73 if '0xffffffff' in o])>=2, "%d 处用立即数 -1"%len([1 for a,o in w73 if '0xffffffff' in o]))
print("\nRESULT %d PASS / %d FAIL"%(P,F))
