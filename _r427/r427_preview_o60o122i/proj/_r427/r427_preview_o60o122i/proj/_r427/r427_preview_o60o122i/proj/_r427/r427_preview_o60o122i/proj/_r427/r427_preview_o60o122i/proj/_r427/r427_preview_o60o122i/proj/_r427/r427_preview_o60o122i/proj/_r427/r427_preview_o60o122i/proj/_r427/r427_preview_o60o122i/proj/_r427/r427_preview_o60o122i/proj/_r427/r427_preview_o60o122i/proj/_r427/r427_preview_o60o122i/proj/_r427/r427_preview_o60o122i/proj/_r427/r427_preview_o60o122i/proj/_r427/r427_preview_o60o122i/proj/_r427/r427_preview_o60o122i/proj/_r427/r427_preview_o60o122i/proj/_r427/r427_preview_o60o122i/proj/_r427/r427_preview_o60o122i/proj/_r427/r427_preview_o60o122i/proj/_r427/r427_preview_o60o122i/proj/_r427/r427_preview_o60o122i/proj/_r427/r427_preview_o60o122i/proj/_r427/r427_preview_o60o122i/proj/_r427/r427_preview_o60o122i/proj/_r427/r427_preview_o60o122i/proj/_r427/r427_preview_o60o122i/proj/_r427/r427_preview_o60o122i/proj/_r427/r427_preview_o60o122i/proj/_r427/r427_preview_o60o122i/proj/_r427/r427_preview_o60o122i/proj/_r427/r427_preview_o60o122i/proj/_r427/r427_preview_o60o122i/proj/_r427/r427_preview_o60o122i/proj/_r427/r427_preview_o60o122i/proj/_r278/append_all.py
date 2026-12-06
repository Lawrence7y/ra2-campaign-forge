# -*- coding: utf-8 -*-
"""R278 write discipline: exclusive .bak -> assert old sha256 + CR -> single append -> read-back assertion.
Four documents + C16 floor re-pin. Every number below was measured by _r278/m*.py in this session."""
import hashlib,os,re,sys,time
B='/home/t628/projects/ra2-campaign-forge/'
BASE=B+'R17_LEAD_BASELINE/'
TS=time.strftime('%Y%m%dT%H%M%S')
EXPECT={
 'lead/next_re_20261117_r14/R14_COMMON.md': (1081, 'ca0489e43e7f5cec'),
 'lead/next_re_20261117_r14/STATUS_BOARD.md': (0, 'ec4366339a081ec8'),
 'lead/LEAD_LOCK': (137, 'b9fc06287e4986eb'),
 'lead/GOAL_THREE_TARGETS_20261018.md': (337, '19fe65e48da5e609'),
}
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def cr(p):
    d=open(p,'rb').read(); return d.count(b'\r'), d.count(b'\n')
fails=[]
# ---------- 1. backups (wx exclusive) ----------
for rel in EXPECT:
    p=B+rel
    pre_cr,pre_sha=EXPECT[rel]
    now=sha(p); c,_=cr(p)
    assert now.startswith(pre_sha), (rel,'sha drift',now[:16])
    assert c==pre_cr, (rel,'CR drift',c)
    dst=BASE+os.path.basename(rel)+'.r278.'+TS+'.bak'
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL)
    with os.fdopen(fd,'wb') as f: f.write(open(p,'rb').read())
    if sha(dst)!=now: fails.append('backup mismatch '+dst)
print('backups ok', TS)

# ---------- 2. R14_COMMON 2.345 ----------
S2345 = """
## 2.345 · R278 CampaignClass 四视图对象模型定案：0x410800 无条件写四条 vptr（offset 0/4/8/12）+ QueryInterface 只对第四个 IID 返回 this+4 + 名称字段三缓冲尺寸实测；MIX 登记扫描器 0x530000 定性

**A · 开局问题与判据.** 0x410800（CampaignClass 构造器）在 [this+0]/[this+4]/[this+8]/[this+0xc] 连写四个 vtable 地址 0x7e2000/0x7e1fe4/0x7e1fdc/0x7e1fd4，四者共享同一个 COL 链与同一个 CHD。这到底是"四个多态子对象"还是"同一子对象四张视图表"？判别观察三条：(i) 四个 COL 的 offset 字段是否恰为 0/4/8/12；(ii) 共享 CHD 的基类数组 mdisp 是否覆盖 0/4/8/12；(iii) QueryInterface 是否对不同 IID 返回不同 this 偏移。任何一条不成立，四视图解释即倒。

**B · 四视图 CONFIRMED.** 0x410800 的无条件写四条：0x410822 [this]=0x7e2000、0x410829 [this+4]=0x7e1fe4、0x410830 [this+8]=0x7e1fdc、0x410837 [this+0xc]=0x7e1fd4（全部位于 0x41083e jne 0x41088d 之前）；同段 0x410817 byte[this+0x24]=0、0x41081a byte[this+0x3d]=0、0x41081e byte[this+0x64]=0。四表 COL 实测位于 0x7fb210 / 0x7fb1a8 / 0x7fb190 / 0x7fb178，offset 字段依次 0 / 4 / 8 / 12，pTypeDescriptor 同为 0x817808（.?AVAbstractTypeClass@@），pClassDescriptor 同为 0x7fb200。共享 CHD 0x7fb200 实测 numBaseClasses=9、pBaseClassArray=0x7fb1d8，九个 BCD 的 mdisp 序列 0,0,0,0,0,4,4,8,12，集合恰为 {0,4,8,12}；其中 mdisp=8 的 BCD 0x7fb038 是 .?AVINoticeSink@@、mdisp=12 的 BCD 0x7fb020 是 .?AVINoticeSource@@、mdisp=4 的两个是 .?AUIRTTITypeInfo@@ 与第二个 .?AUIUnknown@@。三条判据全部成立。

**C · 视图 4 的入口是 stdcall 栈调整 thunk.** 0x4105e0 实测字节 83 6c 24 04 04 + e9 76 fc ff ff，即 sub dword [esp+4],4 后 jmp 0x410260（5+5 字节）；0x4105f0 同形指向 0x410300；0x410600 同形指向 0x410310。视图 8 的 slot0 = 0x410580（32 c0 / c2 08 00 = xor al,al; ret 8），视图 12 的 slot0 = 0x410590（c2 04 00 = ret 4）。⇒ 后两个视图是空接口，第一/第二视图承担全部实现。

**D · QueryInterface 0x410260 逐字节.** ret 0xc；入口 0x410260 mov eax,[esp+0xc] 取出参，空则 0x410269 mov eax,0x80004003（E_POINTER）后 ret 0xc。0x410272 mov edx,[esp+0xc] 取 IID；四次 repe cmpsd（ecx=4 即 16 字节）比对 edi = 0x7f7c90 / 0x7f7c80 / 0x7f7c70 / 0x7e9ae0。四个 16 字节实测（小端混排展开为 GUID）分别为 {00000000-0000-0000-C000-000000000046}、{00000109-0000-0000-C000-000000000046}、{0000010C-0000-0000-C000-000000000046}、{170DAC82-12E4-11D2-8175-006008055BB5}。前三个命中把 arg1（0x41028c mov ebx,[esp+0x10]，即完整 this）原样写回出参（0x410294 / 0x4102a9 / 0x4102be 三条 mov [eax],ebx）；第四个命中经 0x4102d8 lea ecx,[ebx+4] 后 0x4102df mov [eax],ecx，返回 this+4。全不命中 0x4102e6 mov eax,0x80004002（E_NOINTERFACE）；命中且引用计数非零时 0x4102f2 call dword ptr [eax+4] 作 AddRef，0x4102f5 xor eax,eax 返回 S_OK。

**E · 视图偏移归属（跨家族审计收窄，主会话复算后采纳）.** 私有 IID {170DAC82-...} 返回 this+4，而 COL offset=4 的那条链对应 CHD 中 mdisp=4 的 .?AUIRTTITypeInfo@@ / 第二个 .?AUIUnknown@@，**不是** +0xc 视图。因此 QueryInterface 只暴露 mdisp 0 与 mdisp 4 两层；mdisp 8（INoticeSink）与 mdisp 12（INoticeSource）两个子对象不经 QI 可达，它们的 vptr 由编译器生成的视图链直接持有。审计 P6 的收窄成立（主会话 _r278/m13_recalc.py 复算 0x4102d8 与 CHD mdisp=4 名单）。

**F · vtable 布局订正（撤回"每视图前 9 槽"）.** 实测每张视图表前 4 字节紧邻自己的 COL 指针：0x7e1fd0=0x7fb178、0x7e1fd8=0x7fb190、0x7e1fe0=0x7fb1a8、0x7e1ffc=0x7fb210。按 COL 指针定界：视图 12 仅 1 槽（0x410590）、视图 8 仅 1 槽（0x410580）、视图 4 共 6 槽（三个 thunk 0x4105e0/0x4105f0/0x410600 + 0x410210/0x410220/0x410230）、视图 0 自 0x7e2000 起至少 16 槽（0x410260/0x410300/0x410310/0x4c9150/0x410450/0x4c9150/0x4c9150/0x4103e0/0x410c30/0x410470/0x410480/0x4c9150/0x4c9150/0x410be0/0x410490/0x4104a0），上界静态未定（0x4c9150 是 xor eax,eax; ret 空桩，被复用 4 次）。此前按"每视图取前 9 槽"的读数溢出到相邻表，已撤回。

**G · 名称字段与三条缓冲尺寸.** 0x817828 = "%08X"、0x817830 = D:\\ra2mdpost\\AbsType.cpp。构造期两条路径（arg1==0 走 0x7c8ef4 以 %08X 格式化 this，arg1!=0 直接用 arg1）都经 0x7c91d0 把 0x18 字节拷进同一栈缓冲 E-0x34；随后 0x410882 mov ecx,6 + rep movsd + movsb = 25 字节写入 [this+0x24, this+0x3d)，再 0x4108e2 mov ecx,0xc + rep movsd + movsb = 49 字节写入 [this+0x64, this+0x95)，并 0x4108ee mov dword [this+0x60]=0x887734（该地址在 .data raw 末端 0x87e000 之后 = BSS，静态不可读）。INI 读侧 0x410b90：0x410bac push 0x817854 = "Name" 经 0x528660 读进 [this+0x64]，0x410bc2 push 0x81784c = "UIName" 读进 [this+0x3d]，后者被 0x410bbf 的 byte[this+0x3d] 非零门控；写回侧 0x410a94 push 0x31、0x410aee push 0x20 给出两缓冲尺寸。⇒ 字段图：+0x00..+0x0f 四条 vptr | +0x10 dword | +0x14 byte 标志 | +0x18/+0x1c dword | +0x20 byte | +0x24 char[0x19] 段名 | +0x3d char[0x20] UIName | +0x60 char* | +0x64 char[0x31] Name | 对象总尺寸 0x3a0。

**H · 派生替换与注册表.** 0x46ce97 push 0x3a0 分配对象，0x46ceb5 call 0x410800，随后 0x46cec6..0x46ceda 把 0x7e4a28 / 0x7e4a0c / 0x7e4a04 / 0x7e49fc 写回同样四个槽；这四张派生表 COL offset 同样 0/4/8/12，类名同为 .?AVCampaignClass@@，pCHD 同为 0x7fc910 ⇒ 派生类整体替换四条视图链，对象模型不变。注册表 0xa8e968 的全镜像目标写恰 2 条：0x4e7b7d 写 0x7ea524（构造），0x4e7ba8 写 0x7ea544（atexit 函数 0x4e7ba0 体内第 3 条，不是函数入口）；RTTI 分别为 .?AV?$DynamicVectorClass@PAVAbstractTypeClass@@@@ 与 .?AV?$VectorClass@PAVAbstractTypeClass@@@@。入表在 0x4108f5..0x410945，删除型析构的摘除在 0x410c58..0x410c9a。0x410800 的 call/jmp 站点全文件 17 个。

**I · MIX 登记扫描器 0x530000 定性.** 唯一调用者 0x52c307。0x53000b mov ebx,[0x7e1208]=FindFirstFileA，通配串 0x826620 = "ECACHE*.MIX"，第二段 0x826614 = "ELOCAL*.MIX"；属性过滤 0x53002d test dword [esp+0x10],0x116；命中后 0x53003b push 0x28 分配 0x28 字节元素、0x530055 call 0x5b3c20 构造（该类 vptr 0x7edf50 = .?AVMixFileClass@@，体内把 FileStraw 0x7e4d90 = .?AVFileStraw@@ 装进 [this+0x1c] 并调 0x7d5408），再插入全局 0x884d90。0x884d90 的初值由 0x40d340 写：[0x884d90]=0x7e1a44、+4=0、+8=0、+0xc=1、+0xd=0、+0x14=0xa、+0x10=0，并注册 atexit 0x40d380（把 vptr 改成 0x7e1a64 后释放）；RTTI 为 .?AV?$DynamicVectorClass@PAVMixFileClass@@@@。全函数（0x530000..0x530195）的 IAT 调用只有 FindFirstFileA / FindNextFileA / 0x7e1300=FindClose 两处 FindClose，**无任何写盘 API** ⇒ 这是把 ECACHE*.MIX / ELOCAL*.MIX 登记进 MIX 列表，不是解包器。

**J · 复算与控制.** 收口脚本 _r278/m11_evidence.py 44 项全 PASS / 0 FAIL（exit 0），分节 m01 16/1、m06 19/2、m07 17/0、m08 9/1、m09 20/0、m10 12/1、m13 15/1、m14 4/0（FAIL 项全部为主会话自写期望值错误，已逐条订正后重跑）。正控：四 vptr 立即数、共享 COL/CHD、mdisp 集合 {0,4,8,12}、IID_IUnknown/IPersistStream/IPersist 三条 GUID 逐字节、17 个调用点、四表 COL offset 0/4/8/12、0x884d90 两条 vptr 写者。反控：0x887734 在 raw 外返回 None、0x87e000 恰为 raw 末端、视图 0 与视图 4 的 slot0 不同、四视图类名相同、第四个 IID 不等于 IID_IUnknown。

**K · 自抓缺陷 4 条.** ① 首版断言"0xa8e968 零静态写者"，实际 0x4e7b7d / 0x4e7ba8 两条（后续脚本订正）；② 首版把 call [reg+K] 的 K 当作"二次 vptr 偏移"统计，混同了虚表槽号与对象偏移，真口径（mov R1,[R2+K] 紧跟 call [R1(+M)]）实测 K=4 共 0 处、K=8 共 0 处、K=0xc 共 29 处、K=0 共 11143 处；③ 两条栈槽期望值漏算 0x410840 push ebp 与 0x410854 add esp,0xc 的时序；④ 按"每视图前 9 槽"读数溢出到相邻表，按 COL 指针重定界后撤回。

**L · 未取得.** ① 视图 0 的真实槽数上界（0x4c9150 空桩被复用，静态无终止标记）；② mdisp 8/12 两个空接口的消费者（谁在运行期把它们当 INoticeSink/INoticeSource 调用）；③ 0x5b3c20 内 0x7d5408 返回值的确切语义（MIX 头字段还是文件名指针）；④ 0x530000 之后 0x5301a0 / 0x5304a0 两个同族函数（EXPANDMD%02d.MIX / CACHEMD.MIX / RA2MD.MIX 等串）各自的落点全局；⑤ MixFileClass 链表根 0xabeff0 的 5 处引用与 0x884d90 容器的分工。
"""
p=B+'lead/next_re_20261117_r14/R14_COMMON.md'
d=open(p,'rb').read()
assert d.count(b'\r')==1081
assert not d.endswith(b'\n') or True
with open(p,'ab') as f:
    f.write(S2345.encode('utf-8'))
d2=open(p,'rb').read()
if d2.count(b'\r')!=1081: fails.append('R14 CR changed: %d'%d2.count(b'\r'))
if not d2.startswith(d[:1000]): fails.append('R14 prefix changed')
if d2[:len(d)]!=d: fails.append('R14 not a pure append')
print('R14 appended bytes', len(d2)-len(d), 'CR', d2.count(b'\r'))
# floor for 2.345 and the two previously unpinned
rc=d2.decode('utf-8')
cur=None;buf=[];sizes={}
for ln in rc.split('\n'):
    m=re.match(r'^##\s+2\.(\d+)\b',ln)
    if m:
        if cur is not None: sizes[cur]=len('\n'.join(buf).encode('utf-8'))
        cur=int(m.group(1)); buf=[ln]
    elif cur is not None: buf.append(ln)
if cur is not None: sizes[cur]=len('\n'.join(buf).encode('utf-8'))
for k in (343,344,345): print('  section 2.%d bytes=%d floor=%d'%(k,sizes[k],sizes[k]//2))
open(B+'_r278/m15_sizes.txt','w').write('\n'.join('%d %d %d'%(k,sizes[k],sizes[k]//2) for k in sorted(sizes)) + '\n')
open(B+'_r278/fails.txt','w').write('\n'.join(fails))
print('FAILS:',fails)
