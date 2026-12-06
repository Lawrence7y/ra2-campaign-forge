import os,shutil,hashlib,csv,io,datetime,json
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead/next_re_20261117_r14')
SRC=os.path.join(TIER,'R17_R131_FACTINDEX_V628','FACT_INDEX.tsv')
DSTD=os.path.join(TIER,'R17_R131_FACTINDEX_V629')
DST=os.path.join(DSTD,'FACT_INDEX.tsv')
BASE=os.path.join(ROOT,'R17_LEAD_BASELINE')
raw=open(SRC,'rb').read()
print('src sha',hashlib.sha256(raw).hexdigest()[:12],'bytes',len(raw),'CR',raw.count(b'\r'))
rows=list(csv.reader(io.StringIO(raw.decode('utf-8')),delimiter='\t'))
print('rows',len(rows))
hdr=rows[0]; data=rows[1:]
# locate F58
idx={r[0]:i for i,r in enumerate(data)}
i58=idx['F58']
stmt_add=("【R263 补强 · 0xabefc0..0xabf018 静态簇逐槽语义】①窗口不是单一对象：23 个 4 字节槽 / 19 有引用 / 4 个零引用洞（0xabefcc、0xabefd4、0xabeff4、0xabf014）；绝对形引用 54 条（W 27 / R 27）；把窗口地址装入通用寄存器的仅 2 处且都是对象内部哨兵（0x5b3b73 mov eax,0xabefe8、0x5b3bbe mov eax,0xabefdc）；mov ecx,<窗口槽> 0 处 ⇒ 全窗无 this 指针 ABI，与 R260/R261 的 177 个 c7 05 <abs>,V 槽（164/177 有 this 直证）形状相反；密度基线 .data 4 字节槽被引用率 20156/892665=2.258%，窗口 19/23=82.6%，二项尾概率 P(X>=19|n=23,p=0.02258)=4.3e-28（36.6 倍）；负控：窗口整体 +0x1000 命中 0 槽、.data 随机 200 槽命中 4（期望 4.52）。"
 "②GenericList 静态对象边界 0xabefd8..0xabeff4（跨度 >= 0x1c）：ctor 0x5b3ac0（启动表项）7 条绝对写全在 +0x00..+0x18——+0x0c←0（0x5b3acc 89 0d）、+0x04←0x7e1b0c（0x5b3ad2 a3 形）、+0x10←0x7e1b0c（0x5b3ad7 a3 形）、+0x14←0（0x5b3adc 89 0d）、+0x18←0xabefdc（0x5b3ae2 c7 05）、+0x08←0xabefe8（0x5b3aec c7 05）、+0x00←0x7edf38（0x5b3af6 c7 05）；dtor 0x5b46e0 最大位移 +0x10、ctor 末写 +0x18；右邻 +0x1c=0xabeff4 为零引用洞、0xabeff8 起由另一启动表项 0x5b3aa0 一次清 4 dword ⇒ 右边界 0xabeff8；两节点 next 互指对方 self 地址（空表哨兵互指）。"
 "③0x5b3b10 = 该静态 List 的 _onexit 清理函数（析构侧，非第二 ctor）：注册点 0x5b3ac7 push 0x5b3b10 + 0x5b3b00 call 0x7c978a(_onexit) + pop ecx;ret；0x5b3b10 in_startup=False、e8/e9 直接调用者 0、全 .text 立即数 0x5b3b10 仅 1 处（注册点）⇒ 唯一到达路径为 _onexit 链表；守卫 0xabf008 是字节标志（读-测-或-写，已设则 jne 0x5b3bfa 直接返回）⇒ 幂等；首条实质动作 0x5b3b2b 把 vptr 由派生 0x7edf38 降回基类 0x7e1b04（?AVGenericList@@），随后按 +0x08/+0x10 两哨兵拆链、逐个 free、清零 +0x04..+0x18。"
 "④COMDAT 折叠：0x5b46e0 与 GenericList 标量删除析构 0x40e3e0 前 166 字节逐字节相同；0x5b46e0 全 .text 零立即数引用，唯一到达路径是 List<MixFileClass*> 表 0x7edf38 的 slot0（连续 .text 指针长度 = 1，下一 dword 0x7edf3c 已是下一表 COL 指针 0x805e30）。"
 "⑤FPU 组（0xabefc0/c4/c8/d0）= 角度/坡度双向查表，不是计时器：0x4cad50 角度→tan（fmull 0x7e8970 实读 651.8986469044033 = 4096/2π → ftol → and 0x80000fff → flds 0x85d0a4(,eax,4)），表 0x85d0a4 = tan(2πi/4096)，signed 4094/4096（仅 i=1024/3072 因 |tan|≈1.6e16 超 float 精度）、sign-flipped 0、表长 4096、终点 0x8610a4；0x4cade0 斜率→atan（fdivs 0x8650b8 实读 0.024413354694843292 ≈ 25/1024 → ftol → abs → cmp 0x1001 → flds 0x8610b4(,eax,4)，越界取 0x7e897c=π/2 并 fchs），表 0x8610b4 = atan(i×25/1024) 4095/4095 全匹配（2e-5）、表长 4097、终点 0x8650b8（与除数常量同址）。"
 "⑥0xabf00c = 整数键 BST 根指针（全局共享注册表）：push 0x10; call 0x7c8e17(operator new) → mov [esi+8],edi(key) → mov edx,[0xabf00c](根)；根空则写根并清左右子，否则 cmp [edx+8],edi / jge / add edx,4 / call 0x5b3ff0(挂接)；节点 0x10 B：left@+0 / right@+4 / key@+8 / value@+0xc；直接调用者 0x5b40b0 116、0x5b4270 5、释放 0x5b4310 1（0x6be28f）。"
 "⑦0xabf010 / 0xabf018 = 第二组角度标量：0x5b4870（启动表项）fld 0x7edf60（实读 π/180）× 0x7e1730(90.0) → 0xabf010（= 90° 弧度值，两常量直证）；0x5b4850 π/180 × 0x7e1728 → 0xabf038；0x5b4890 (0xabf010−0xabf038) → tan 查表 → ×0xabf030 → ×0.5 → ftol → 0xabf088；0x5b47a0 一次 a3 清 0xabf018/1c/20/24。"
 "⑧同对象检验（反控）：6 个 0xabf00c 组宿主函数体内对链表槽 0xabefd8/dc/e0/e4/e8/ec/f0 的立即数命中 0、对 0x5b3b10/0x5b3e97/0x5b4357/0x5b44a1 的 call 命中 0；随机 3 个 .text 入口反控亦 0。"
 "⑨自抓错（登记）：m7 初版读写判据按首个逗号切 dst/src，对 fdivl/fldl/fildl 单操作数指令全错（曾得 W=40/R=14），改助记符表后 W=27/R=27，site 集合不变；执行卡 #873 的 .rdata 常量读数把 dword 对当 float 读（「0x7e1718={1.0,22.0,30.0,44.0}」等）作废，双精度实读 2.0/256.0/1.0/90.0/0.5/1÷256/0.0/60.0/π÷180/60.0/π÷180，其余项复算成立。")
lim_add=("R263 补强的作用域：①0xabefc0 / 0xabefc4 的语义命名未取得（只知 0xabefc4 是 ftol 取整结果、0xabefc0 由 0x5b2d60 置 0 作门控）；②x87 helper 0x7c8fb0 / 0x4cac40 未定性（0xabef78 的产生式 fld 256.0; fld 2.0; call 0x7c8fb0; fadd st,st; call 0x4cac40）；③0xabf030 的写入者函数入口未定位（只知被 0x5b4890 读）；④0xabf00c 树的 value 字段无观察写点；⑤tan/atan 两表的游戏侧调用方未追；⑥0xabefc4 的三条读点（0x5b2ca0/0x5b2cd1/0x5b2d01 之外的 0x5b2d20 写）只证明它是整数标量，不证明其物理量纲。")
evid_add=['_r263/EVIDENCE.md','_r263/A_cluster/census.json','_r263/m17_rw_fix.json','_r263/m9_rawbytes.json','_r263/m11_timer_region.json','_r263/m20.json','_r263/m6_rtti_verify.py']
r=data[i58]
assert r[0]=='F58'
new_stmt=r[1]+' '+stmt_add
new_lim=r[4]+' '+lim_add
cur_ev=[x.strip() for x in r[3].split(';') if x.strip()]
for p in evid_add:
    if p not in cur_ev: cur_ev.append(p)
data[i58]=[r[0], new_stmt, r[2], '; '.join(cur_ev), new_lim]
out=[hdr]+data
buf=io.StringIO()
w=csv.writer(buf,delimiter='\t',lineterminator='\n',quoting=csv.QUOTE_MINIMAL)
for row in out: w.writerow(row)
nb=buf.getvalue().encode('utf-8')
os.makedirs(DSTD,exist_ok=True)
assert not os.path.exists(DST), 'V629 already exists'
with open(DST,'wb') as f: f.write(nb)
print('dst sha',hashlib.sha256(nb).hexdigest())
print('dst bytes',len(nb),'CR',nb.count(b'\r'),'lines',nb.count(b'\n'))
print('stmt bytes',len(new_stmt.encode()),'lim bytes',len(new_lim.encode()),'evid',len('; '.join(cur_ev).encode()),'evid items',len(cur_ev))
json.dump({'sha':hashlib.sha256(nb).hexdigest(),'bytes':len(nb),'stmt':len(new_stmt.encode()),
           'lim':len(new_lim.encode()),'evidb':len('; '.join(cur_ev).encode()),'items':len(cur_ev),
           'evid':cur_ev},open('_r263/w7_fi.json','w'),indent=1)
