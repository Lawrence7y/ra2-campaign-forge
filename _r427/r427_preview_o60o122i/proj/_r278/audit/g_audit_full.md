## R278-G-AUDIT 只读复核报告（deepseek / audit）

判据统一说明：COL 判据 = u32(T-4) 落在 .rdata/.data 且 u32(C+0xc) 指向 .?A 开头 TypeDescriptor 名字串（名字在 TD+0x08）。n = 从 T 起连续落在 .text 的 dword 个数。

### P1 — CONFIRMED
- 0x7fb210 off=0 → 0x7e2000 (n=27)；0x7fb1a8 off=4 → 0x7e1fe4 (n=6)；0x7fb190 off=8 → 0x7e1fdc (n=1)；0x7fb178 off=12 → 0x7e1fd4 (n=1)。
- 四个 COL 的 u32(C+0xc) 均指向 .?AVAbstractTypeClass@@；恰 4 个，无第 5 个。
- 复算：u32(0x7e1fe4)=0x4105e0 / u32(0x7e1fdc)=0x410580 / u32(0x7e1fd4)=0x410590。

### P2 — CONFIRMED
- 0x7fb118 off=0 → 0x7e1f50 (n=24)；0x7fb008 off=4 → 0x7e1f34 (n=6)；0x7faff0 off=8 → 0x7e1f2c (n=1)；0x7fafd8 off=12 → 0x7e1f24 (n=1)。TD 均 .?AVAbstractClass@@。
- 补充硬边界证据：0x7e1f50+96=0x7e1fb0，u32(0x7e1fb0)=0x7fb160，其 TD=.?AVINoticeSource@@ off=0。故 24 也是物理边界，不是靠口径截断。

### P3 — CONFIRMED（字节部分）；但对 CampaignClass 的追问，答案是「无物理边界」
- u32(0x7e206c)=0x7fb260，TD=.?AVBSurface@@ off=0；u32(0x7e2070)=0x411650 = BSurface view0 slot0。AbstractTypeClass 的 27 = (0x7e206c-0x7e2000)/4，硬边界成立。
- CampaignClass 0x7e4a28 的第 27 槽之后是 0x7e4a94=0x0、0x7e4a98=0x0、0x7e4a9c=0x404e0000（浮点 3.2），不是 COL、不是 .text。即 CampaignClass 的 27 无物理边界，只能靠与另外 12 个同构类一致（且 12 个里只有 AITrigger/Campaign/ScriptType/Side/TagType/TaskForce/Tiberium/TriggerType/WarheadType/WeaponType 共 10 个是 0x0，AbstractTypeClass 与 HouseTypeClass、TeamTypeClass 后面直接是下一个 COL）。
- 上界来源普查（954 类 offset 0 表）：下一 dword 为 COL 719 个、0x0 186 个、其他 46 个、.rdata 指针 5 个。CampaignClass 属 186 那组。

### P4 — CONFIRMED（13 / 25 均复算一致）
- 形态 (0,27)(4,6)(8,1)(12,1) 恰 13 个：AITriggerTypeClass、AbstractTypeClass、CampaignClass、HouseTypeClass、ScriptTypeClass、SideClass、TagTypeClass、TaskForceClass、TeamTypeClass、TiberiumClass、TriggerTypeClass、WarheadTypeClass、WeaponTypeClass。
- 形态 (0,24)(4,6)(8,1)(12,1) 恰 25 个：AbstractClass、AirstrikeClass、AlphaShapeClass、BombClass、CaptureManagerClass、CellClass、DiskLaserClass、EMPulseClass、FactoryClass、LightSourceClass、NeuronClass、ParasiteClass、RadSiteClass、ScriptClass、SlaveManagerClass、SpawnManagerClass、SuperClass、TActionClass、TEventClass、TagClass、TeamClass、TemporalClass、TriggerClass、TubeClass、WaypointPathClass。
- 全镜像 COL 引用 1220 个、去重 TD 954 个；!=(4 个 COL) 的类有 CDFileClass/CCFileClass(1)、LogicClass(1)、MouseClass(2)、各类 VectorClass/DynamicVectorClass(1) 等。

### P5 — CONFIRMED
- AbstractTypeClass 0x7e1fe4 与 CampaignClass 的视图4 均为 0x4105e0/0x4105f0/0x410600/0x410210/0x410220/0x410230。
- 13 类里视图4 只有 2 个变体：12 类同参考组；HouseTypeClass = 0x5139e0/0x5139f0/0x513a00 + 同后三。后三位 (0x410210/0x410220/0x410230) 13 类全同。
- 口径提醒：视图4 的 n 全镜像是 {0,5,6,50}，「6 槽」只对这批类成立。

### P6 — CONFIRMED
- 13 类视图8 slot0 取值集合 = {0x410580}，bytes 32 c0 c2 08 00 = xor al,al; ret 8（0x410580 处 8 字节 32c0c20800909090）。
- 13 类视图12 slot0 取值集合 = {0x410590}，bytes c2 04 00 = ret 4。两表 n 均为 1。

### P7 — CONFIRMED（死存储成立，但「三个构造器同组」的表述不准确）
- 0x410170：写 [eax+8]=0x7e1fbc @0x410174、[eax+0xc]=0x7e1fb4 @0x41017b；覆盖 @0x4101a5 / 0x4101ac。窗口内 call/jmp 数 = 0。
- 0x4101c0：@0x4101c2 / 0x4101c9 → @0x4101dd / 0x4101e4。窗口内 call/jmp = 0。
- 0x6e8000：@0x6e8008 / 0x6e800f → @0x6e804c / 0x6e8053。0x6e804c..0x6e80ab 共 0x60 字节内无一字节 0xe8/0xe9/0xff，call/jmp = 0。
- 但 0x6e8000 不是 AbstractClass 家族的同级构造器：0x6e807e..0x6e8092 又把 +0/+4/+8/+0xc 覆盖成 0x7f4680/0x7f4664/0x7f465c/0x7f4654，连 0x7e1f2c/0x7e1f24 也成了死存储。它是有内联基类构造的派生构造器，非 CampaignClass。

### P8 — CONFIRMED
- 0x7e1fbc：COL=0x7fafc0，TD=.?AVINoticeSink@@ off=0，n=1，slot0=0x4c9150（bytes 33 c0 c3 = xor eax,eax; ret）。
- 0x7e1fb4：COL=0x7fb160，TD=.?AVINoticeSource@@ off=0，n=1，slot0=0x4c9150。
- 0x7e1f2c：COL=0x7faff0，TD=.?AVAbstractClass@@ off=8，n=1，slot0=0x410580。
- 0x7e1f24：COL=0x7fafd8，off=12，n=1，slot0=0x410590。
- 即对象 +8/+0xc 实际挂的是 AbstractClass 视图8/12 的 1 槽表，与 INotice 的 1 槽表（0x4c9150）不是同一张，结论成立。

### P9 — CONFIRMED（27 项逐个相等，总数相等；但「合计」口径需更正）
- 实测总数 18937，前五 0x00=819 / 0x04=659 / 0x08=1714 / 0x0c=1527 / 0x10=1328，与卡面完全一致；卡面列的 27 项逐项无一处不符。
- 口径问题：卡面 27 项求和只有 11359，与 18937 差 7578，来自它未列出的 314 个 disp 组（最大到 0x87c488，0x6c=65、0x70=101、0x74=131、0x78=235、0x7c=167、0x80=197、0x84=1130、0x88=148、0x1b8=272、0x1e8=264、0x2e4=53、0x3c8=157、0x3f8=148、0x480=309、0x544=73、0x558=58 等）。
- 另一口径问题：18937 只统计 [reg]