# -*- coding: utf-8 -*-
"""R278 append: STATUS_BOARD new record at TOP (existing file puts newest first).
All LF (CR must stay 0). Line cap 300; current 258 -> must archive if it would exceed 260."""
import hashlib,os,time
B='/home/t628/projects/ra2-campaign-forge/'
P=B+'lead/next_re_20261117_r14/STATUS_BOARD.md'
d=open(P,'rb').read()
assert d.count(b'\r')==0, 'board has CR'
lines=d.count(b'\n')
print('board lines', lines)
REC = """## R278（2026-12-02）· CampaignClass 四视图对象模型定案（0x410800 四条 vptr offset 0/4/8/12 + 共享 CHD mdisp {0,4,8,12} + QueryInterface 四分派只对私有 IID 返回 this+4）＋ 名称字段三缓冲尺寸实测 ＋ MIX 登记扫描器 0x530000 定性 ＋ 撤回每视图 9 槽口径
- 基线状态：R14_COMMON 2.345 (CR=1081) | 台账 §1398 (CR=337) | LEAD_LOCK SC (CR=137) | 看板 (CR=0) | 归档 CR=2952
- 开局问题：0x410800 在 [this+0]/[this+4]/[this+8]/[this+0xc] 连写四个 vtable 地址且四者共享同一条 COL/CHD 链，是四个多态子对象还是同一子对象四张视图表。判据：四 COL 的 offset 是否恰为 0/4/8/12；共享 CHD 的基类 mdisp 是否覆盖 0/4/8/12；QueryInterface 是否按 IID 返回不同 this 偏移
- 主结果 1（四视图 CONFIRMED）：0x410822 [this]=0x7e2000 / 0x410829 +4=0x7e1fe4 / 0x410830 +8=0x7e1fdc / 0x410837 +0xc=0x7e1fd4，四条全部早于 0x41083e jne 0x41088d（无条件）；另有 0x410817 / 0x41081a / 0x41081e 三处 byte 清零落 +0x24 / +0x3d / +0x64。四 COL 实测 0x7fb210 / 0x7fb1a8 / 0x7fb190 / 0x7fb178，offset = 0/4/8/12，pTD 同 0x817808（.?AVAbstractTypeClass@@），pCHD 同 0x7fb200
- 主结果 2（共享 CHD）：0x7fb200 numBase=9、pBCA=0x7fb1d8，九条 BCD 的 mdisp 序列 0,0,0,0,0,4,4,8,12；mdisp=4 两条为 .?AUIRTTITypeInfo@@（BCD 0x7fb068）与第二个 .?AUIUnknown@@（BCD 0x7fb050），mdisp=8 为 .?AVINoticeSink@@（BCD 0x7fb038），mdisp=12 为 .?AVINoticeSource@@（BCD 0x7fb020）
- 主结果 3（视图入口）：视图 4 由三个 stdcall 栈调整 thunk 进入——0x4105e0 字节 83 6c 24 04 04 + e9 76 fc ff ff（sub [esp+4],4 后 jmp 0x410260）、0x4105f0 同形 jmp 0x410300、0x410600 同形 jmp 0x410310；视图 8 slot0=0x410580（32 c0 / c2 08 00 = xor al,al; ret 8）、视图 12 slot0=0x410590（c2 04 00 = ret 4），二者为空接口
- 主结果 4（QueryInterface 0x410260）：ret 0xc；0x410260 取出参，空则 0x410269 返回 0x80004003；四次 repe cmpsd（ecx=4）比对 0x7f7c90 / 0x7f7c80 / 0x7f7c70 / 0x7e9ae0，GUID 实测 {00000000-0000-0000-C000-000000000046} / {00000109-0000-0000-C000-000000000046} / {0000010C-0000-0000-C000-000000000046} / {170DAC82-12E4-11D2-8175-006008055BB5}；前三个写回 arg1 原值（0x410294/0x4102a9/0x4102be），第四个 0x4102d8 lea ecx,[ebx+4] 返回 this+4，全不中 0x4102e6 返回 0x80004002，命中后 0x4102f2 call [eax+4] 作 AddRef
- 主结果 5（名称字段）：构造期两条路径（arg1==0 用 0x7c8ef4 + 0x817828="%08X" 格式化 this；arg1!=0 直取 arg1）都经 0x7c91d0 拷 0x18 字节到 E-0x34，再 0x410882 mov ecx,6 + rep movsd + movsb = 25 字节写 [this+0x24, this+0x3d)，0x4108e2 mov ecx,0xc + rep movsd + movsb = 49 字节写 [this+0x64, this+0x95)，0x4108ee 写 [this+0x60]=0x887734（raw 末端 0x87e000 之外 = BSS）。INI 读 0x410b90：0x817854="Name" -> [this+0x64]、0x81784c="UIName" -> [this+0x3d]（后者由 byte[this+0x3d] 门控）；写回 0x410a94 push 0x31 / 0x410aee push 0x20。对象 0x3a0
- 主结果 6（派生替换）：0x46ce97 push 0x3a0 分配，0x46ceb5 call 0x410800，0x46cec6..0x46ceda 把 0x7e4a28/0x7e4a0c/0x7e4a04/0x7e49fc 写回同四槽；四表 COL offset 亦 0/4/8/12、类名同为 .?AVCampaignClass@@、pCHD 同为 0x7fc910。注册表 0xa8e968 目标写恰 2 条（0x4e7b7d 写 0x7ea524、0x4e7ba8 写 0x7ea544，后者在 atexit 函数 0x4e7ba0 体内），入表 0x4108f5..0x410945、删除型析构摘除 0x410c58..0x410c9a；0x410800 调用点 17 个
- 主结果 7（MIX 登记扫描器 0x530000）：唯一调用者 0x52c307；0x53000b 取 [0x7e1208]=FindFirstFileA，通配 0x826620="ECACHE*.MIX" 与 0x826614="ELOCAL*.MIX"，0x53002d test dword [esp+0x10],0x116 属性过滤，命中后 0x53003b push 0x28 分配 + 0x530055 call 0x5b3c20 构造（vptr 0x7edf50 = .?AVMixFileClass@@，内含 FileStraw 0x7e4d90 与 0x7d5408），插入 0x884d90 = DynamicVectorClass<MixFileClass*>（0x40d340 初始化写 0x7e1a44 与 +0x14=0xa，atexit 0x40d380 改 0x7e1a64）。全函数 IAT 调用仅 FindFirstFileA / FindNextFileA / FindClose，无写盘 API ⇒ 登记而非解包
- 撤回与订正：原按每视图取前 9 槽的读数溢出相邻表（实测每表前紧邻自身 COL：0x7e1fd0=0x7fb178 / 0x7e1fd8=0x7fb190 / 0x7e1fe0=0x7fb1a8 / 0x7e1ffc=0x7fb210），按 COL 定界后视图 12 与 8 各 1 槽、视图 4 共 6 槽、视图 0 至少 16 槽（0x4c9150 空桩复用 4 次，上界静态未定）
- 复算与控制：_r278/m11_evidence.py 44 项全 PASS / 0 FAIL；分节 m01 16/1、m06 19/2、m07 17/0、m08 9/1、m09 20/0、m10 12/1、m13 15/1、m14 4/0，全部 FAIL 均为主会话自写期望值错误并已订正重跑。正控含四 vptr 立即数、共享 COL/CHD、mdisp 集合、三条标准 IID 逐字节、17 调用点、四表 COL offset；反控含 0x887734 越 raw 返回 None、0x87e000 恰为 raw 末端、视图 0 与视图 4 slot0 不同、第四 IID 不等于 IID_IUnknown
- 自抓缺陷 4 条：① 误称 0xa8e968 零静态写者（实有 2 条）；② 把 call [reg+K] 的 K 当二次 vptr 偏移，真口径实测 K=4 共 0 处、K=8 共 0 处、K=0xc 共 29 处、K=0 共 11143 处；③ 两条栈槽期望漏算 0x410840 push ebp 与 0x410854 add esp,0xc 的时序；④ 每视图 9 槽读数溢出
- 子代理：#1015 hy4flash-free/exec（R278-A-CTOR410800，80 轮配额）实测 13 轮 / 229 s，SELFTEST 19 PASS；#1016 hy4flash-free/exec（R278-B-MULTIVTBL，80 轮配额）18 轮 / 162 s，14 PASS，独立给出 H1 与 CHD mdisp 证据；#1017 hy4flash-free/exec（R278-C-MIXLOAD，80 轮配额）交付 H1 定性与 0x884d90 字段表；#1018 deepseek-v4.1-flash/audit（R278-D-AUDIT，50 轮配额）12 轮 / 382 s，P1..P16 = 15 CONFIRMED / 1 REFUTED，另收窄 atexit 入口为 0x4e7ba0。主会话 _r278/m13_recalc.py 复算全部采纳。并发峰值 3 <= MAX_SUBAGENTS=4
- 门禁现态：R14_COMMON 新增 2.345（8902 B）后 C16 重钉 345: 4451，条目 331，C16_FLOORS_SHA256 665772a8… -> 5935d4b9…，check_disc exit 0（31 项 live check，sections 333，unpinned 2 未变，hollow 0，missing 0）；写入后五项 CR 复测在位 1081 / 337 / 137 / 0 / 2952
- 未取得：① 视图 0 槽数上界；② mdisp 8/12 两空接口的运行期消费者；③ 0x7d5408 返回值语义；④ 0x5301a0 / 0x5304a0 同族函数（EXPANDMD%02d.MIX / CACHEMD.MIX / RA2MD.MIX）落点全局；⑤ MixFileClass 链表根 0xabeff0 的 5 处引用与 0x884d90 的分工
- 下轮待办：R279 gamemd.exe 静态本体取证：(1)【最高】视图 0 的真实槽数上界与 0x4c9150 空桩的 4 次复用点，据此钉死 AbstractTypeClass 的完整接口表；(2) mdisp 8/12 两个空接口（INoticeSink / INoticeSource）在全镜像的调用点，判定它们是否只有 vptr 而无调用；(3) 0x5b3c20 内 0x7d5408 的返回值语义与 MixFileClass 字段布局（含 0xabeff0 链表根与 0x884d90 容器的分工）；(4) 0x5301a0 / 0x5304a0 同族函数各自写入的全局（EXPANDMD%02d.MIX / CACHEMD.MIX / RA2MD.MIX / RA2.MIX）。次优先门禁：C11 十二个永不 FAIL id 现态复测、C7 三死分支找自然真实行。禁投项与元审计红线不变

"""
new=REC.encode('utf-8')+d
nl=new.count(b'\n')
print('after append lines', nl)
if nl>300:
    print('OVER CAP - need archive first')
else:
    open(P,'wb').write(new)
    back=open(P,'rb').read()
    print('written CR', back.count(b'\r'), 'lines', back.count(b'\n'), 'prefix-ok', back.endswith(d))
