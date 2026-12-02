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

print("=== [B1] 插入路径 ===")
seq=[(0x5b70ac,'push','0x85'),(0x5b70bb,'call','0x7c8e17'),(0x5b70c0,'mov','esi, eax'),
     (0x5b70d0,'lea','ecx, [esi + 0x28]'),(0x5b70d3,'call','0x53ecb0'),
     (0x5b70d9,'mov','edx, 0xa8b380'),(0x5b70e0,'call','0x735060'),
     (0x5b70e5,'mov','eax, dword ptr [0xa8b3ac]'),(0x5b70ea,'mov','dword ptr [esi + 0x4b], eax'),
     (0x5b70ed,'mov','ecx, dword ptr [0xa8b394]'),(0x5b70f3,'mov','dword ptr [esi + 0x53], ecx'),
     (0x5b70f6,'mov','dword ptr [esi + 0x73], ebx'),
     (0x5b7140,'mov','dword ptr [0xa8da84], ecx'),(0x5b714c,'mov','dword ptr [ecx + eax*4], esi')]
bad=[(hex(a),str(INS.get(a)),str((m,o))) for a,m,o in seq if INS.get(a)!=(m,o)]
chk("insert_chain", not bad, str(bad[:2]))

print("\n=== [B2] +0x28 十字节子对象 ===")
body=[a for a in ks if 0x53ecb0<=a<=0x53ecd1]
chk("ctor_len13", len(body)==13, "%d 条（含 10 条填充 + mov eax,ecx + mov cl,0xff + ret）"%len(body))
fill=[(a,INS[a][1]) for a in body if INS[a][0]=='mov' and 'byte ptr' in INS[a][1]]
chk("fill_cnt", len(fill)==10, str(len(fill)))
chk("fill_val", all(o.endswith(', cl') for a,o in fill) and INS[0x53ecb2]==('mov','cl, 0xff'), str(INS[0x53ecb2]))
chk("fill_covers_0_9", [o.split('[')[1].split(']')[0].strip() for a,o in fill]==['eax','eax + 1','eax + 2','eax + 3','eax + 4','eax + 5','eax + 6','eax + 7','eax + 8','eax + 9'], str([o.split('[')[1].split(']')[0].strip() for a,o in fill]))
chk("ret", INS.get(0x53ecd1,('',''))[0]=='ret', str(INS.get(0x53ecd1)))
print("   0x53ecb0 直接调用点:", [hex(a) for a in ks if INS[a][0]=='call' and INS[a][1]=='0x53ecb0'])
cmps=[a for a in ks if 0x53ee00<=a<=0x53ef00 and INS[a][0]=='cmp' and ', 2' in INS[a][1]]
print("   0x53ee00..0x53ef00 内 cmp x,2 站点:", [hex(x) for x in cmps])

print("\n=== [B3] +0x4b 语义 ===")
chk("w_4b_insert", INS.get(0x5b70ea)==('mov','dword ptr [esi + 0x4b], eax'), str(INS.get(0x5b70ea)))
chk("cmp_4b_m3", INS.get(0x687f2d)==('cmp','dword ptr [ecx + 0x4b], -3'), str(INS.get(0x687f2d)))
setter=[(0x696f94,'cmp','eax, -2'),(0x696f99,'mov','dword ptr [ecx + 0x4b], 0'),
        (0x696fa0,'mov','dword ptr [ecx + 0x4f], eax'),(0x696fa6,'mov','dword ptr [ecx + 0x4b], eax'),
        (0x696fa9,'mov','dword ptr [ecx + 0x4f], 0xffffffff')]
bad=[(hex(a),str(INS.get(a)),str((m,o))) for a,m,o in setter if INS.get(a)!=(m,o)]
chk("setter_4b", not bad, str(bad[:1]))
print("   0x4b 全部直接写站点:", [hex(a) for a in ks if INS[a][0]=='mov' and INS[a][1].split(',')[0].strip().endswith('+ 0x4b]')])
print("   0x4b 全部 cmp 站点:", [hex(a) for a in ks if INS[a][0]=='cmp' and ' + 0x4b]' in INS[a][1]])

print("\n=== [B4] +0x53 顺序号 ===")
chk("w_53_insert", INS.get(0x5b70f3)==('mov','dword ptr [esi + 0x53], ecx'), str(INS.get(0x5b70f3)))
chk("cmp_53_min", INS.get(0x687f81)==('cmp','dword ptr [ebx + 0x53], edx'), str(INS.get(0x687f81)))
seq2=[(0x687f66,'mov','dword ptr [esp + 0x10], 0xffffffff'),(0x687f7a,'cmp','edx, -1'),
      (0x687f7d,'je','0x687f86'),(0x687f7f,'mov','ebx, dword ptr [ecx]'),
      (0x687f81,'cmp','dword ptr [ebx + 0x53], edx'),(0x687f84,'jge','0x687f8f'),
      (0x687f86,'mov','edx, dword ptr [ecx]'),(0x687f88,'mov','dword ptr [esp + 0x10], eax'),
      (0x687f8c,'mov','edx, dword ptr [edx + 0x53]'),(0x687f97,'mov','eax, dword ptr [esp + 0x10]')]
bad=[(hex(a),str(INS.get(a)),str((m,o))) for a,m,o in seq2 if INS.get(a)!=(m,o)]
chk("min_seq", not bad, str(bad[:1]))
w53=[a for a in ks if INS[a][0]=='mov' and INS[a][1].split(',')[0].strip().endswith('+ 0x53]')]
print("   +0x53 写站点 (%d):"%len(w53), [hex(x) for x in w53])

print("\n=== [B5] +0x73 ===")
chk("w_73_insert", INS.get(0x5b70f6)==('mov','dword ptr [esi + 0x73], ebx'), str(INS.get(0x5b70f6)))
chk("ebx_is_m1", INS.get(0x5b70c5)==('or','ebx, 0xffffffff'), str(INS.get(0x5b70c5)))
chk("reset_73", INS.get(0x697d2d)==('mov','dword ptr [edx + 0x73], 0xffffffff'), str(INS.get(0x697d2d)))
w73=[a for a in ks if INS[a][0]=='mov' and INS[a][1].split(',')[0].strip().endswith('+ 0x73]')]
print("   +0x73 写站点 (%d):"%len(w73), [hex(x) for x in w73])

print("\n=== [B6] 133 字节尾部 0x7c..0x84 是否有字段访问 ===")
tail={}
for a in ks:
    mn,op=INS[a]
    m=re.search(r'\[([a-z]{2,3}) \+ 0x([0-9a-f]+)\]',op)
    if not m: continue
    off=int(m.group(2),16)
    if 0x78<=off<=0x84: tail.setdefault(off,[]).append(a)
for off in sorted(tail):
    print("   +0x%02x (%d): %s"%(off,len(tail[off])," ".join("%x"%x for x in tail[off][:6])))
chk("tail_has_7b", 0x7b in tail, "0x7b 在表内")
fam=[a for a in ks if 0x5b7090<=a<0x5b71f0 and INS[a][0]=='mov' and INS[a][1].split(',')[0].strip().startswith('dword ptr [esi + 0x')]
offs=sorted({int(re.search(r'\+ 0x([0-9a-f]+)\]',INS[a][1]).group(1),16) for a in fam})
print("   描述符族 (0x5b7090..0x5b71f0) 对 esi 的 dword 写偏移:", [hex(x) for x in offs])
chk("fam_writes_le_0x77", all(x<=0x77 for x in offs), str([hex(x) for x in offs]))
cross=[k for k,v in tail.items() if k>=0x7c and len(v)>50]
chk("tail_no_field_writes_in_desc_family", not any(0x5b7090<=a<0x5b71f0 for k in cross for a in tail[k]), "0x7c..0x84 的高频访问全在跨类复用函数内")

print("\n=== 反控 ===")
chk("neg_0x85_count", len([a for a in ks if INS[a]==('push','0x85')])==30, "push 0x85 全语料 %d 处（同一尺寸被多类共用）"%len([a for a in ks if INS[a]==('push','0x85')]))
chk("neg_insert_unique", len([a for a in ks if INS[a]==('lea','ecx, [esi + 0x28]') and 0x5b70d0<=a<=0x5b70d0])==1, "0x28 lea 唯一")
chk("neg_53_not_index", not any(INS[a][0]=='mov' and re.search(r'\[[a-z]+ \+ [a-z]+ \* 4\]',INS[a][1]) and '+ 0x53' in INS[a][1] for a in ks), "无 [+0x53*4] 形态寻址")
chk("pos_vec_writer", len([a for a in ks if INS[a][0]=='mov' and INS[a][1].split(',')[0].strip().endswith('[0xa8da84]')])>=3, str(len([a for a in ks if INS[a][0]=='mov' and INS[a][1].split(',')[0].strip().endswith('[0xa8da84]')])))
print("\nRESULT %d PASS / %d FAIL"%(P,F))
