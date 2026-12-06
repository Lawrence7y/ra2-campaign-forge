import hashlib,time,os
p='lead/next_re_20261117_r14/FACT_INDEX_CURRENT.md'
old=open(p,'rb').read()
assert old.count(b'\r')==0
bak='R17_LEAD_BASELINE/FACT_INDEX_CURRENT.md.before_r275_'+time.strftime('%Y%m%d_%H%M%S')+'.bak'
fd=os.open(bak,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(old)
t=old.decode('utf-8')
ck=[]
def rep(a,b,exp=1):
    c=t.count(a); ck.append((a[:30],c))
    assert c==exp,(a,c)
    return t.replace(a,b)
t=rep('R17_R131_FACTINDEX_V636','R17_R131_FACTINDEX_V637',exp=2)
t=rep('| sha256 | 2daa0435c6a4fb83a43a11a121ff1f60b4ed9f22404e5342b727bdd53f06d9f5 |','| sha256 | 36f9c1699c30db919e57f76527d7a9fdec3586a22df24737c04185c269a5fd7c |')
t=rep('| 字节数 | 469653 |','| 字节数 | 474761 |')
marker='| 声明轮次 | R274（V636（F61 追加 R274 组'
assert t.count(marker)==1
t=t.replace(marker,'| 声明轮次 | R275（V637（F58 追加 R275 组：虚表总体从字节独立重建（COL 1216 / vtable 1214 / 类名 954，直方图 1:860,2:10,3:6,4:76,5:1,7:1），symbols.json 954 个 vtable 全在 census 内且 vfuncs 与字节 954/954 相等、260 张次级虚表全被 .text 立即数引用 260/260（随机反控 0/260）；COL 配对律——954 条里 dword[vt-4]==col_va 者 866、不等 88，88 条的 td 与 pCHD 各 88/88 相同、集合交集 0/88、自身 COL 自洽 88/88，故 col_va 恒等于家族最小地址主视图 COL（954/954），用 col_va 当「该 vtable 的 COL」会在这 88 类上取错偏移；装表位移律——多 COL 家族 254 组装表组全部满足 disp+根基址增量==COL 偏移字段（违例 0，强口径 6 组全成员 0 违例），反控链 44 组伪违例→189 组 3 违例→解析寄存器别名后 0；.detour 前 64 字节描述符 16 dword 全列（0x40/0x727444/0x25c0/0x25c0/0x40f0e0/0x140/0/0/0x3e1000/0x608/0x793000/0x108/…），载荷 0x497040 起 MZ、e_lfanew 0x108 处 01 00 00 80，载荷内 372 个自相对 dword 以 .detour 自身 RVA 为基）；历史：R274（V636（F61 追加 R274 组')
rb=t.encode('utf-8')
open(p,'wb').write(rb)
bk=open(p,'rb').read()
print('BAK',bak); print('reps',ck)
print('CR',bk.count(b'\r'),'LF',bk.count(b'\n'),'bytes',len(bk))
assert bk.count(b'\r')==0
s=bk.decode('utf-8')
assert 'V637' in s and '36f9c1699c30db919e57f76527d7a9fdec3586a22df24737c04185c269a5fd7c' in s and '| 字节数 | 474761 |' in s
print('OK pointer -> V637')
