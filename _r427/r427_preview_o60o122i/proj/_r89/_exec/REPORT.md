# R89-EXEC-1 独立复算报告

镜像 ra2bench/gamemd.exe；符号表 out/reverse/symbols.json；规则 B 指令起始地址集合大小 320932。

## 四个数

| 项 | 实测值 |
| --- | --- |
| 有 vtable_va 的类 | 954 |
| vfuncs 长度 >= 19 的类 | 137 |
| 上述类中 dword[V+0x48] 在代码指针集合内 | 71 / 137；不在集合内 66 |
| 全部类槽 0x48 桶计数 | 不同值 701 个；前 5： 0x4104c0 x56, 0x3f91df46 x41, 0x404e0000 x21, 0x410580 x21, 0x5f65a0 x19 |

未落在代码指针集合的 66 个（十六进制槽值 + 类名）：

- 0x7aa6a0 ?$CComObject@VCChatEventSink@@@ATL
- 0x5f65a0 AircraftClass
- 0x7ba8c0 BSurface
- 0x5f65a0 BuildingLightClass
- 0x5f65a0 BulletClass
- 0x7aa6a0 CChatEventSink
- 0x557fd0 CheckListClass
- 0x557fd0 ColorListClass
- 0x4e1960 ControlClass
- 0x7ba8c0 DSurface
- 0x4e1960 Dial8Class
- 0x4e1960 DropListClass
- 0x4e1960 EditClass
- 0x5f65a0 FootClass
- 0x5d6450 FreeForAll
- 0x4e1960 GadgetClass
- 0x4e1960 GaugeClass
- 0x516320 HoverLocomotionClass
- 0x7b1740 IPXInterfaceClass
- 0x540d80 IPXManagerClass
- 0x5f65a0 InfantryClass
- 0x5f65a0 IsometricTileClass
- 0x54b4d0 JumpjetLocomotionClass
- 0x557fd0 ListClass
- 0x55ac40 LocomotionClass
- 0x5d6450 MPCooperative
- 0x5b0120 MechLocomotionClass
- 0x5d6450 Megawealth
- 0x5f65a0 MissionClass
- 0x5bda80 MouseClass
- 0x5d6450 MultiplayerBattle
- 0x5d6450 MultiplayerGameMode
- 0x5d6450 MultiplayerManBattle
- 0x5d6450 MultiplayerSiege
- 0x5f65a0 ObjectClass
- 0x5f65a0 OverlayClass
- 0x5f65a0 ParticleClass
- 0x5f65a0 ParticleSystemClass
- 0x4e1960 RTacticalClass@RadarClass
- 0x5f65a0 RadioClass
- 0x6633c0 RocketLocomotionClass
- 0x4e1960 SBGadgetClass@SidebarClass
- 0x4e1960 SelectClass@StripClass@SidebarClass
- 0x4e1960 ShapeButtonClass
- 0x69f510 ShipLocomotionClass
- 0x4e1960 SliderClass
- 0x5f65a0 SmudgeClass
- 0x4e1960 StaticButtonClass
- 0x4e1960 TacticalClass@DisplayClass
- 0x5f65a0 TechnoClass
- 0x718230 TeleportLocomotionClass
- 0x5f65a0 TerrainClass
- 0x4e1960 TextButtonClass
- 0x4e1960 TextLabelClass
- 0x4e1960 ToggleClass
- 0x4e1960 TriColorGaugeClass
- 0x728c00 TunnelLocomotionClass
- 0x7b4140 UDPInterfaceClass
- 0x5d6450 UnholyAlliance
- 0x5f65a0 UnitClass
- 0x5f65a0 VeinholeMonsterClass
- 0x5f65a0 VoxelAnimClass
- 0x75ada0 WalkLocomotionClass
- 0x5f65a0 WaveClass
- 0x7b1740 WinsockInterfaceClass
- 0x7ba8c0 XSurface

## 三条控制

1. 正控：固定种子 20261117 从长度 >= 19 的类中随机取 20 个，改读槽 0x44；命中 12 / 20。该结果证明相邻槽判据同样成立，并非只在 0x48 上凑数。明细见 JSON。
2. 反控：固定种子 20261117 在 .rdata 内取 200 个随机 4 字节对齐地址；其 dword 落在代码指针集合 21 / 200 = 0.1050，这是随机基线。
3. 越界控制：vfuncs 长度 < 19 的类共 817 个，读槽 0x48 已越过其声明槽数；其中落在代码指针集合 203 / 817 = 0.2485。此数据不与第 3 个数混算。

## 结论

槽 0x48 在声明有该槽的类上不是一致的代码指针：仅 71 / 137 命中，另有 66 个落在代码指针集合之外。

## 自测

自测项数 3，FAIL 数 0。
