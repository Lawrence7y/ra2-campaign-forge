# R278 证据清单（CampaignClass 四视图对象模型 + MIX 登记扫描器）

开工问题：0x410800（CampaignClass 构造器）在 [this+0]/[this+4]/[this+8]/[this+0xc] 连写四个 vtable 地址，
而四者共享同一个 COL 链与同一个 CHD。这到底是"四个多态子对象"，还是"同一子对象的四张视图表"？
能区分两者的观察：(i) 四个 COL 的 offset 字段是否恰为 0/4/8/12；(ii) CHD 的基类数组里 mdisp 是否覆盖 0/4/8/12；
(iii) QueryInterface 是否对不同 IID 返回不同的 this 偏移。

## 结论
四视图对象模型 CONFIRMED。CampaignClass 是一个 0x3a0 字节对象，其 +0/+4/+8/+0xc 各挂一条独立 vptr，
分别对应 mdisp 0 的 AbstractTypeClass/AbstractClass/IPersist*/IUnknown 主视图、mdisp 4 的 IRTTITypeInfo/IUnknown 第二视图、
mdisp 8 的 INoticeSink 第三视图、mdisp 12 的 INoticeSource 第四视图。
派生类 CampaignClass 把这四条链整体换成自己的四张表（同样 0/4/8/12）。

## 复算入口（全部实测，无预估）
- _r278/m01_ctor410800.py  -> 0x410800 指令表 + this 相对写集合 + 四表 RTTI + 九个 BCD + 17 个调用点
- _r278/m06_verifyA.py     -> 对执行卡 A 的 19 项复算（含 2 项卡面未覆盖的口径）
- _r278/m07_fix.py         -> 栈槽 E 空间重算 + 二次 vptr 加载普查（订正 m05 的口径混同）
- _r278/m08_qi.py          -> 0x410260 QueryInterface 逐指令 + 四个 IID 的 GUID 实测
- _r278/m09_decisive.py    -> 20 项 PASS / 0 FAIL，本轮决定性证据集
- _r278/m10_fields.py      -> 字段图 + 派生四表 + INI 读写缓冲尺寸
- _r278/m11_evidence.py    -> 44 项 PASS / 0 FAIL，收口证据集（正控 M1..M8 + 反控 N1..N5）
- _r278/m13_recalc.py      -> 审计 P6 收窄与执行卡 C 关键断言复算
- _r278/m14_m14_layout.py  -> vtable 布局逐 dword 映射，撤回"每视图前 9 槽"的错误口径

## 主结果
M1 0x410800 无条件写四 vptr：0x410822 [this]=0x7e2000、0x410829 +4=0x7e1fe4、0x410830 +8=0x7e1fdc、0x410837 +0xc=0x7e1fd4；
   并 0x410817 byte[this+0x24]=0、0x41081a byte[this+0x3d]=0、0x41081e byte[this+0x64]=0。
M2 四表 COL 位于 0x7fb210/0x7fb1a8/0x7fb190/0x7fb178，offset=0/4/8/12，pTD 同为 0x817808(.?AVAbstractTypeClass@@)，
   pCHD 同为 0x7fb200，numBase=9，pBCA=0x7fb1d8，mdisp 集合 {0,4,8,12}；INoticeSink@mdisp8(BCD 0x7fb038)、INoticeSource@mdisp12(BCD 0x7fb020)。
M3 视图 4 的入口是三个 stdcall 栈调整 thunk：0x4105e0 sub [esp+4],4 / jmp 0x410260；0x4105f0 / 0x410600 同形指向 0x410300 / 0x410310。
   视图 8 slot0=0x410580(xor al,al; ret 8)、视图 12 slot0=0x410590(ret 4)。
M4 QueryInterface 0x410260 逐指令：ret 0xc；4 次 repe cmpsd(ecx=4) 比较 16 字节 IID，edi 依次 0x7f7c90/0x7f7c80/0x7f7c70/0x7e9ae0；
   实测 GUID 为 {00000000-0000-0000-C000-000000000046} / {00000109-...-C000-000000000046} /
   {0000010C-...-C000-000000000046} / {170DAC82-12E4-11D2-8175-006008055BB5}；
   前三个命中把 arg1 原样写回，第四个命中写 arg1+4（0x4102d8 lea ecx,[ebx+4]）；
   全不中 0x4102e6 返回 0x80004002，出参为空 0x410269 返回 0x80004003，命中后 0x4102f2 call [eax+4] 作 AddRef。
M5 名称字段与尺寸：0x817828="%08X"、0x817830="D:\ra2mdpost\AbsType.cpp"；构造期 0x7c91d0 拷 0x18 到 E-0x34，
   再 rep movsd(6)+movsb=25 字节写 [this+0x24,this+0x3d)；rep movsd(0xc)+movsb=49 字节写 [this+0x64,this+0x95)；
   [this+0x60]=0x887734（BSS）。INI 读 0x410b90 用 0x817854="Name"->[this+0x64]、0x81784c="UIName"->[this+0x3d]（后者由 byte[this+0x3d] 门控）；
   保存侧 0x410a94 push 0x31、0x410aee push 0x20 给出两缓冲尺寸。
M6 注册表 0xa8e968 = DynamicVectorClass<AbstractTypeClass*>：全镜像对它的目标写恰 2 条，0x4e7b7d 写 0x7ea524(ctor)、
   0x4e7ba8 写 0x7ea544(atexit 函数 0x4e7ba0 内)；0x4108f5..0x410945 是入表，0x410c58..0x410c9a 是删除型析构的摘除。
M7 派生替换：0x46ce97 push 0x3a0 分配，0x46ceb5 call 0x410800，0x46cec6..0x46ceda 把 0x7e4a28/0x7e4a0c/0x7e4a04/0x7e49fc
   写回同一四槽；四表 COL offset 同样 0/4/8/12，类名同为 .?AVCampaignClass@@，pCHD 同为 0x7fc910。0x410800 调用点共 17 个。
M8 vtable 布局订正：每张视图表前紧邻自己的 COL 指针（0x7e1fd0/0x7e1fd8/0x7e1fe0/0x7e1ffc）。
   view12 与 view8 各仅 1 个槽；view4 = 3 个 thunk + 3 个槽(0x410210/0x410220/0x410230)；view0 至少 16 槽，上界静态未定。
M9 MIX 登记扫描器 0x530000（唯一调用者 0x52c307）：FindFirstFileA(0x826620="ECACHE*.MIX") 与 (0x826614="ELOCAL*.MIX")，
   test dword [esp+0x10],0x116 属性过滤，0x53003b push 0x28 分配 + 0x530055 call 0x5b3c20 构造 MixFileClass(0x7edf50，
   内含 FileStraw 0x7e4d90 与 0x7d5408)，插到 0x884d90 = DynamicVectorClass<MixFileClass*>（初值 0x7e1a44 由 0x40d340 写，
   atexit 0x40d380 改 0x7e1a64；字段 +4 指针 / +8 容量 / +0x10 计数 / +0x14 增长步长 0xa / +0xc +0xd 两标志字节）。
   全函数无任何写盘 API ⇒ 不是解包器。

## 自抓缺陷（本轮主动撤回/订正 4 条）
1. m04 断言"0xa8e968 零静态写者"错误 —— 0x4e7b7d 与 0x4e7ba8 两条写者存在（m05 订正）。
2. m05 把 call [reg+K] 的 K 当作"二次 vptr 偏移"统计，混同了虚表槽号与对象偏移 —— m07 用 mov R1,[R2+K] 紧跟 call [R1(+M)]
   的真口径重算：K=4 共 0 处、K=8 共 0 处、K=0xc 共 29 处、K=0 共 11143 处。
3. m06 的两条期望值错（漏算 0x410840 push ebp 与 0x410854 add esp,0xc 的时序），m07 用正确 delta 重算全 PASS。
4. m14 原先按"每视图前 9 槽"读数，实际溢出到相邻表 —— 已撤回并按 COL 指针重定界。

## 跨家族审计（#1018 deepseek-v4.1-flash，P1..P16）
CONFIRMED 15 条，REFUTED 1 条：审计指出私有 IID {170DAC82-...} 返回的是 this+4（mdisp=4 的 IRTTITypeInfo 视图），
不是 +0xc 视图。主会话 _r278/m13_recalc.py 复算：0x4102d8 确为 lea ecx,[ebx+4]，CHD 中 mdisp=4 的接口为
.?AUIRTTITypeInfo@@ 与 .?AUIUnknown@@ ⇒ 审计收窄成立，已采纳并据此改写 M4。
审计另给一条口径收窄：atexit 注册的函数入口是 0x4e7ba0，0x4e7ba8 是函数体内第 3 条指令（复算成立）。
