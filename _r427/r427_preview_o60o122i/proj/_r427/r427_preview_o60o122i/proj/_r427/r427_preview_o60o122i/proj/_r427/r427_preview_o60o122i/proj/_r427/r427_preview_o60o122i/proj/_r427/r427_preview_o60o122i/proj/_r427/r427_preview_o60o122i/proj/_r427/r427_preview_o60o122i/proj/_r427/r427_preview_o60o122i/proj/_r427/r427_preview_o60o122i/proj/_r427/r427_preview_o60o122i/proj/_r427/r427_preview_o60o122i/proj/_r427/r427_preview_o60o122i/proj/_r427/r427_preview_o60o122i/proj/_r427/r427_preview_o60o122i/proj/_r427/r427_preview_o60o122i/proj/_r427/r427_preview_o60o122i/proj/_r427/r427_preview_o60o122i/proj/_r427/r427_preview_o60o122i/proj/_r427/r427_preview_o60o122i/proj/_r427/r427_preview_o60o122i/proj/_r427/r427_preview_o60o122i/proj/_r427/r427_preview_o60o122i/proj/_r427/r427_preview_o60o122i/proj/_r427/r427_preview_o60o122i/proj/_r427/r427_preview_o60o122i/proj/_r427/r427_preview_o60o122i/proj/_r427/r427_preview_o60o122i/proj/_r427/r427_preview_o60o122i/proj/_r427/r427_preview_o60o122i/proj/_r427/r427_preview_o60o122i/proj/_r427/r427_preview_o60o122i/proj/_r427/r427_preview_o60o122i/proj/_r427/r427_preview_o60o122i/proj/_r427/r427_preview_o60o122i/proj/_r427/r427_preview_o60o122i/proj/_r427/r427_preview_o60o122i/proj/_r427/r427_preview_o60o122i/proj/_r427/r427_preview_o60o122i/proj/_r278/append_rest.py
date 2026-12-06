# -*- coding: utf-8 -*-
"""R278 append: LEAD_LOCK section SC, LEDGER 1398, STATUS_BOARD R278 record.
Pure append, CR invariants asserted before and after. Backups already taken by append_all.py
for R14/BOARD/LOCK/LEDGER? Only R14 was written; LOCK/LEDGER/BOARD backups were taken there too."""
import hashlib,os,time
B='/home/t628/projects/ra2-campaign-forge/'
fails=[]
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
# --- LOCK (CR=137) ---
LOCK=B+'lead/LEAD_LOCK'
SC = """
## SC · R278 CampaignClass 四视图对象模型定案（0x410800 四条 vptr offset 0/4/8/12 + 共享 CHD mdisp {0,4,8,12} + QueryInterface 四分派只对私有 IID 返回 this+4）＋ 名称字段三缓冲尺寸实测（+0x24 char[0x19] / +0x3d char[0x20] / +0x64 char[0x31]，对象 0x3a0）＋ MIX 登记扫描器 0x530000 定性（ECACHE*.MIX / ELOCAL*.MIX 登记进 0x884d90，全函数无写盘 API）＋ 撤回"每视图前 9 槽"口径

**A · 开局问题与判据.** 0x410800 在 [this+0]/[this+4]/[this+8]/[this+0xc] 连写四个 vtable 地址且四者共享同一条 COL/CHD 链，是"四个多态子对象"还是"同一子对象四张视图表"？判据三条：四 COL 的 offset 是否恰为 0/4/8/12；共享 CHD 基类数组 mdisp 是否覆盖 0/4/8/12；QueryInterface 是否按 IID 返回不同 this 偏移。三条全立则四视图成立。

**B · 四视图 CONFIRMED.** 无条件写四条 vptr：0x410822 [this]=0x7e2000、0x410829 +4=0x7e1fe4、0x410830 +8=0x7e1fdc、0x410837 +0xc=0x7e1fd4（均早于 0x41083e jne 0x41088d）；另有 0x410817 / 0x41081a / 0x41081e 三个 byte 清零落 +0x24 / +0x3d / +0x64。四 COL 实测 0x7fb210 / 0x7fb1a8 / 0x7fb190 / 0x7fb178，offset = 0 / 4 / 8 / 12，pTD 同 0x817808（.?AVAbstractTypeClass@@），pCHD 同 0x7fb200；CHD numBase=9、pBCA=0x7fb1d8，九条 BCD 的 mdisp 序列 0,0,0,0,0,4,4,8,12。

**C · 接口归属.** mdisp=4 的两条是 .?AUIRTTITypeInfo@@ 与第二个 .?AUIUnknown@@（BCD 0x7fb068）；mdisp=8 是 .?AVINoticeSink@@（BCD 0x7fb038）；mdisp=12 是 .?AVINoticeSource@@（BCD 0x7fb020）。视图 4 的入口是三个 stdcall 栈调整 thunk 0x4105e0 / 0x4105f0 / 0x410600（字节 83 6c 24 04 04 + e9 ...，分别 jmp 0x410260 / 0x410300 / 0x410310）；视图 8 slot0 = 0x410580（xor al,al; ret 8）、视图 12 slot0 = 0x410590（ret 4），二者均为空实现。

**D · QueryInterface 0x410260.** ret 0xc；0x410260 mov eax,[esp+0xc] 取出参，空则 0x410269 返回 0x80004003。四次 repe cmpsd（ecx=4 = 16 字节）比对 0x7f7c90 / 0x7f7c80 / 0x7f7c70 / 0x7e9ae0，展开 GUID 为 {00000000-0000-0000-C000-000000000046} / {00000109-0000-0000-C000-000000000046} / {0000010C-0000-0000-C000-000000000046} / {170DAC82-12E4-11D2-8175-006008055BB5}。前三命中写回 arg1 原值（0x410294 / 0x4102a9 / 0x4102be）；第四命中经 0x4102d8 lea ecx,[ebx+4] 返回 this+4；全不中 0x4102e6 返回 0x80004002；命中后 0x4102f2 call [eax+4] 作 AddRef。⇒ 私有 IID 暴露的是 mdisp=4 视图而非 +0xc 视图（跨家族审计 P6 收窄，主会话 _r278/m13_recalc.py 复算成立）。

**E · 名称字段三缓冲.** 构造期两条路径（arg1==0 用 0x7c8ef4 + 0x817828="%08X" 格式化 this；arg1!=0 直取 arg1）都经 0x7c91d0 把 0x18 字节拷到 E-0x34，再 0x410882 mov ecx,6 + rep movsd + movsb = 25 字节写 [this+0x24,this+0x3d)，随后 0x4108e2 mov ecx,0xc + rep movsd + movsb = 49 字节写 [this+0x64,this+0x95)，并 0x4108ee 写 [this+0x60]=0x887734（BSS）。INI 读 0x410b90：0x817854="Name" -> [this+0x64]、0x81784c="UIName" -> [this+0x3d]（后者由 byte[this+0x3d] 门控）；写回侧 0x410a94 push 0x31 / 0x410aee push 0x20 给出两缓冲尺寸。字段图：+0x00..+0x0f 四 vptr | +0x10 dword | +0x14 byte | +0x18/+0x1c dword | +0x20 byte | +0x24 char[0x19] | +0x3d char[0x20] | +0x60 char* | +0x64 char[0x31]；对象 0x3a0。

**F · 派生替换与注册表.** 0x46ce97 push 0x3a0 分配，0x46ceb5 call 0x410800，0x46cec6..0x46ceda 把 0x7e4a28 / 0x7e4a0c / 0x7e4a04 / 0x7e49fc 写回同四槽；四表 COL offset 亦 0/4/8/12、类名同为 .?AVCampaignClass@@、pCHD 同为 0x7fc910。注册表 0xa8e968 = DynamicVectorClass<AbstractTypeClass*>，全镜像目标写恰两条：0x4e7b7d 写 0x7ea524、0x4e7ba8 写 0x7ea544（后者在 atexit 函数 0x4e7ba0 体内）。入表 0x4108f5..0x410945，删除型析构摘除 0x410c58..0x410c9a。0x410800 调用点 17 个。

**G · MIX 登记扫描器 0x530000.** 唯一调用者 0x52c307。0x53000b 取 [0x7e1208]=FindFirstFileA，通配 0x826620="ECACHE*.MIX" 与 0x826614="ELOCAL*.MIX"；0x53002d test dword [esp+0x10],0x116 属性过滤；命中后 0x53003b push 0x28 分配、0x530055 call 0x5b3c20（vptr 0x7edf50=.?AVMixFileClass@@，内含 FileStraw 0x7e4d90 与 0x7d5408），插入 0x884d90 = DynamicVectorClass<MixFileClass*>（0x40d340 初始化写 0x7e1a44 与 +0x14=0xa，atexit 0x40d380 改 0x7e1a64）。全函数 IAT 调用仅 FindFirstFileA / FindNextFileA / FindClose，无写盘 API ⇒ 登记而非解包。

**H · 复算与自抓缺陷.** _r278/m11_evidence.py 44 项全 PASS；分节 m01 16/1、m06 19/2、m07 17/0、m08 9/1、m09 20/0、m10 12/1、m13 15/1、m14 4/0，全部 FAIL 均为主会话自写期望值错误并已订正重跑。自抓 4 条：① 误称 0xa8e968 零静态写者；② 把 call [reg+K] 的 K 当二次 vptr 偏移（真口径实测 K=4 共 0、K=8 共 0、K=0xc 共 29、K=0 共 11143）；③ 两条栈槽期望漏算 0x410840 push ebp 与 0x410854 add esp,0xc；④ 按"每视图前 9 槽"读数溢出相邻表（每表前紧邻自己的 COL：0x7e1fd0/0x7e1fd8/0x7e1fe0/0x7e1ffc），已按 COL 定界撤回——视图 12 与 8 各 1 槽、视图 4 共 6 槽、视图 0 至少 16 槽（0x4c9150 空桩复用 4 次，上界静态未定）。

**I · 未取得.** ① 视图 0 槽数上界；② mdisp 8/12 两空接口的运行期消费者；③ 0x7d5408 返回值的语义；④ 0x5301a0 / 0x5304a0 同族函数（EXPANDMD%02d.MIX / CACHEMD.MIX / RA2MD.MIX）各自落点全局；⑤ MixFileClass 链表根 0xabeff0 的 5 处引用与 0x884d90 的分工。
"""
p=LOCK
d=open(p,'rb').read(); assert d.count(b'\r')==137
with open(p,'ab') as f: f.write(SC.encode('utf-8'))
d2=open(p,'rb').read()
if d2.count(b'\r')!=137: fails.append('LOCK CR=%d'%d2.count(b'\r'))
if d2[:len(d)]!=d: fails.append('LOCK not pure append')
print('LOCK +%d bytes CR=%d'%(len(d2)-len(d), d2.count(b'\r')))
# --- LEDGER (CR=337) ---
LED=B+'lead/GOAL_THREE_TARGETS_20261018.md'
S1398 = """
## §1398 · R278 CampaignClass 四视图对象模型定案（四条 vptr offset 0/4/8/12 + 共享 CHD mdisp {0,4,8,12} + QueryInterface 四分派）＋ 名称字段三缓冲尺寸（+0x24 char[0x19] / +0x3d char[0x20] / +0x64 char[0x31]，对象 0x3a0）＋ MIX 登记扫描器 0x530000（ECACHE*.MIX / ELOCAL*.MIX -> 0x884d90，无写盘 API）
- 开局问题：0x410800 连写四条 vptr 且共享同一 COL/CHD 链，是四个多态子对象还是同一子对象四张视图表。判据：COL offset 是否 0/4/8/12；CHD 基类 mdisp 是否覆盖 0/4/8/12；QueryInterface 是否按 IID 返回不同 this 偏移。
- 四视图 CONFIRMED：0x410822 [this]=0x7e2000、0x410829 +4=0x7e1fe4、0x410830 +8=0x7e1fdc、0x410837 +0xc=0x7e1fd4，全部早于 0x41083e jne 0x41088d（无条件）。四 COL 0x7fb210/0x7fb1a8/0x7fb190/0x7fb178，offset 0/4/8/12，pTD 同 0x817808，pCHD 同 0x7fb200，numBase=9，pBCA=0x7fb1d8，mdisp 序列 0,0,0,0,0,4,4,8,12。
- 接口归属：mdisp=4 = IRTTITypeInfo + IUnknown（BCD 0x7fb068）；mdisp=8 = INoticeSink（BCD 0x7fb038）；mdisp=12 = INoticeSource（BCD 0x7fb020）。视图 4 入口为三 thunk 0x4105e0/0x4105f0/0x410600（83 6c 24 04 04 + e9，jmp 0x410260/0x410300/0x410310）；视图 8 slot0=0x410580（xor al,al; ret 8）、视图 12 slot0=0x410590（ret 4）。
- QueryInterface 0x410260：ret 0xc；四个 IID 0x7f7c90/0x7f7c80/0x7f7c70/0x7e9ae0 = {00000000-0000-0000-C000-000000000046} / {00000109-...} / {0000010C-...} / {170DAC82-12E4-11D2-8175-006008055BB5}；前三个写回 arg1，第四个 0x4102d8 lea ecx,[ebx+4] 返回 this+4；全不中 0x4102e6 返回 0x80004002，出参空 0x410269 返回 0x80004003，命中后 0x4102f2 call [eax+4] AddRef。
- 名称字段：构造期 0x7c91d0 拷 0x18 字节到 E-0x34 后 rep movsd(6)+movsb = 25 字节写 [this+0x24,this+0x3d)，rep movsd(0xc)+movsb = 49 字节写 [this+0x64,this+0x95)，0x4108ee 写 [this+0x60]=0x887734（BSS）。INI 读 0x410b90 用 "Name"(0x817854)/"UIName"(0x81784c)，写回 0x410a94 push 0x31 / 0x410aee push 0x20。对象尺寸 0x3a0（0x46ce97）。
- 派生替换：0x46cec6..0x46ceda 把 0x7e4a28/0x7e4a0c/0x7e4a04/0x7e49fc 写回同四槽，COL offset 亦 0/4/8/12、类名 .?AVCampaignClass@@、pCHD 0x7fc910。注册表 0xa8e968 目标写恰 2 条（0x4e7b7d 写 0x7ea524、0x4e7ba8 写 0x7ea544，后者在 atexit 函数 0x4e7ba0 体内）。0x410800 调用点 17 个。
- MIX 登记扫描器 0x530000（唯一调用者 0x52c307）：FindFirstFileA 通配 0x826620="ECACHE*.MIX" 与 0x826614="ELOCAL*.MIX"，属性过滤 0x116，命中后 push 0x28 + 0x5b3c20 构造 MixFileClass（vptr 0x7edf50，内含 FileStraw 0x7e4d90），插入 0x884d90（0x40d340 初始化，atexit 0x40d380 改 0x7e1a64）。全函数 IAT 调用仅 FindFirstFileA/FindNextFileA/FindClose ⇒ 登记而非解包。
- 自抓缺陷 4 条：① 误称 0xa8e968 零静态写者；② 把 call [reg+K] 的 K 当二次 vptr 偏移（真口径 K=4 共 0 处、K=8 共 0 处、K=0xc 共 29 处、K=0 共 11143 处）；③ 栈槽期望漏算 0x410840 push ebp 与 0x410854 add esp,0xc；④ 每视图前 9 槽读数溢出（每表前紧邻自身 COL），已撤回：视图 12/8 各 1 槽、视图 4 共 6 槽、视图 0 至少 16 槽。
- 复算：_r278/m11_evidence.py 44 项全 PASS；分节 m01 16/1、m06 19/2、m07 17/0、m08 9/1、m09 20/0、m10 12/1、m13 15/1、m14 4/0，FAIL 全为主会话自写期望值错误并已订正。
- 子代理：#1015 hy4flash-free/exec（R278-A-CTOR410800，80 轮配额）13 轮 / 229 s，SELFTEST 19 PASS；#1016 hy4flash-free/exec（R278-B-MULTIVTBL，80 轮配额）18 轮 / 162 s，14 PASS，独立给出 H1 与 CHD mdisp 证据；#1017 hy4flash-free/exec（R278-C-MIXLOAD，80 轮配额）交付 H1 定性；#1018 deepseek-v4.1-flash/audit（R278-D-AUDIT，50 轮配额）12 轮 / 382 s，P1..P16 = 15 CONFIRMED / 1 REFUTED（私有 IID 返回 this+4 而非 +0xc），另收窄 atexit 入口为 0x4e7ba0。主会话 _r278/m13_recalc.py 复算全部采纳。并发峰值 3 <= MAX_SUBAGENTS=4。
- 未取得：① 视图 0 槽数上界；② mdisp 8/12 两空接口的运行期消费者；③ 0x7d5408 返回值语义；④ 0x5301a0 / 0x5304a0 同族函数落点全局；⑤ 0xabeff0 链表根 5 处引用与 0x884d90 的分工。
- 门禁：R14_COMMON 新增 2.345 后 C16 重钉 345: 4451，条目 331（330 + 新节），C16_FLOORS_SHA256 665772a8… -> 5935d4b9…，check_disc exit 0（31 项 live check、unpinned 2 未变）。
"""
p=LED
d=open(p,'rb').read(); assert d.count(b'\r')==337
with open(p,'ab') as f: f.write(S1398.encode('utf-8'))
d2=open(p,'rb').read()
if d2.count(b'\r')!=337: fails.append('LEDGER CR=%d'%d2.count(b'\r'))
if d2[:len(d)]!=d: fails.append('LEDGER not pure append')
print('LEDGER +%d bytes CR=%d'%(len(d2)-len(d), d2.count(b'\r')))
open(B+'_r278/fails2.txt','w').write('\n'.join(fails))
print('FAILS', fails)
