import os,hashlib
TIER='lead/next_re_20261117_r14'
SRC=TIER+'/R17_R131_FACTINDEX_V655'
DST=TIER+'/R17_R131_FACTINDEX_V656'
BASE=TIER+'/R17_LEAD_BASELINE'
TS='20261203T121000'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
src=os.path.join(SRC,'FACT_INDEX.tsv')
d=open(src,'rb').read()
assert d.count(b'\r')==0
assert sha(src).startswith('fa278da9ed81ac00')
print('src bytes=%d sha=%s lines=%d'%(len(d),sha(src)[:16],d.count(b'\n')))
os.makedirs(DST,exist_ok=True)
ADD=(" 【R293DC 组】F01 链在七个 MultiplayerGameMode Initializer 条目上再证，并订正 vt-4 例外适用范围："
     "symbols.json 的 7 条（基类 InitializerBase@MultiplayerGameMode vt 0x7eee74/vfuncs 0x5d7fd0,0x4c9150；"
     "FreeForAll 0x7eee8c/0x5d8070,0x5d8270；MPCooperative 0x7eee80/0x5d8090,0x5d82b0；"
     "MultiplayerBattle 0x7eeebc/0x5d7ff0,0x5d8170；MultiplayerManBattle 0x7eeeb0/0x5d8010,0x5d81b0；"
     "MultiplayerSiege 0x7eeea4/0x5d8030,0x5d81f0；UnholyAlliance 0x7eee98/0x5d8050,0x5d8230）"
     "全部满足 dword[vt]=decl0、dword[vt+4]=decl1、dword[vt-4]=col_va、dword[col+12]=td，"
     "且 td+8 处为内联名串（.?AV...，首 dword 0x56413f2e 是 .?A 签名字节而非指针；按指针解引用落不可映射 RVA），"
     "七名逐类匹配，vt 集合与槽对集合各 7 无别名。订正 R291B 所述『vt-4=CHD 指针』仅适用于 0x7eed20 的 DynamicVectorClass 表，"
     "本七表 vt-4 即 COL，不得普遍化。"
     "函数体：14 入口全在 insn.tsv 且 PE 前 16 字节逐字节一致；slot0 七体各 12 指令/1 次直接 call、结构同构"
     "（读 al=[esp+4]→写 vptr→条件 call 0x7c8b3d→ret 4），slot1 六体各 20 指令/2 次直接 call、结构同构"
     "（push 0x40→call 0x7c8e17→六次成对传参→call 类特异 0x5c5ce0/0x5c1470/0x5c0dd0/0x5c6150/0x5ca630/0x5cb3a0→ret 0x18）；"
     "严格 8 位十六进制掩码下 12 体各异（卡 B 规则），任意位宽掩码下 slot0/slot1 各塌缩为 1 组，组数必须连掩码规则一起引用。"
     "语义风险：七个 slot0 第五句全写 mov [esi],0x7eee74（基类 vptr），无一类写自身 vtable，子类 vptr 安装点不在 12 体内，须另证；"
     "卡 B 据此判『12 个不同实现区分六模式』须降格为『代码形状同构、仅嵌入常量与类特异 callee 不同』。"
     "free 1364 9 轮/3.48 分、1365 11 轮/1.87 分无 OVERTIME，audit 1366 12 轮/5.15 分 A1-A7 全 PASS；"
     "主会话 lead_recalc 88/88 PASS，R1 与 A6 掩码规则独立复算确认；数字先实测再填，运行期 vptr 与 callee 落点留 win-main。")
EVPATHS=";_r293/r293dc/EVIDENCE_R293DC.md;_r293/r293dc/lead_recalc.py;_r293/r293dc/lead_recalc.txt;_r293/r293dc_cardA/cardA.py;_r293/r293dc_cardA/cardA.txt;_r293/r293dc_cardB/cardB.py;_r293/r293dc_cardB/cardB.txt"
out=[];hit=0
for l in d.decode('utf-8').split('\n'):
    if l.startswith('F01\t'):
        c=l.split('\t'); assert len(c)==5
        assert c[1].startswith('类名恢复链')
        c[1]=c[1]+' '+ADD
        c[3]=c[3]+EVPATHS
        l='\t'.join(c); hit+=1
    out.append(l)
assert hit==1,hit
nd='\n'.join(out).encode('utf-8')
dst=os.path.join(DST,'FACT_INDEX.tsv')
assert not os.path.exists(dst)
fd=os.open(dst,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
with os.fdopen(fd,'wb') as f: f.write(nd)
assert nd.count(b'\r')==0
assert len(nd)>len(d)
print('dst bytes=%d sha=%s lines=%d'%(len(nd),sha(dst)[:16],nd.count(b'\n')))
open(TIER+'/../_r293/r293dc/fact_new_sha.txt','w').write('%s %d'%(sha(dst),len(nd)))
print('WROTE',TIER+'/../_r293/r293dc/fact_new_sha.txt')
