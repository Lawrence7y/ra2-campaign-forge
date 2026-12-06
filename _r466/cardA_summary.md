# S466-R466-A cardA 可复算摘要

## 1. 环境与方法
- EXE: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- LEN=4825360 (0x49A110), SHA256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- ImageBase=0x400000; .text VA=[0x401000,0x7E1000) raw=0x1000 size=0x3E0000
- 单条 python3 完成检索/统计/sha256/反汇编/反控；未对整段 .text 开 detail=True；仅对两个目标点各自 ±0x80 单独 detail=True。
- VA->off = VA-0x400000，并以段表 VA->raw 交叉核验（两点 v2o==v2ope）。

## 2. 逐点结果
### 0x7D48B1
- call 裸字节16: `e8 6a c1 ff ff 83 c4 0c ff 76 50 53 e8 d0 02 00`; opcode=0xE8 rel32=0xFFFFC16A(-16022) target=0x7D0A20(match=True)
- 五字节锚 `e86ac1ffff` 全镜像命中=1, VA=['0x7d48b1']
- 反控 exact=1 shift+1=1 shift+2=2 deadbeef=0
- pre 对齐=True 起始=0x7D4831；三 push(count=5) 分类=['MEM', 'REG', 'REG']
- 三 push 明细:
  - 0x7D48A9: push push dword ptr [0x87cba0] | CLASS=MEM | VAL=dword ptr [0x87cba0] | last_def=not found in pre-window | 
  - 0x7D48AF: push push edi | CLASS=REG | VAL=edi | last_def=0x7D4888: mov edi, 0x87cb20 | 
  - 0x7D48B0: push push eax | CLASS=REG | VAL=eax | last_def=not found in pre-window | 
- add esp=['0x7D48B6: add esp, 0xc']
- 内存写回 pre-tail16=['0x7D48A0: mov dword ptr [esi + 0x50], eax'] ; post-head14=['0x7D48DB: mov dword ptr [eax + 8], ecx']
- R461 双写回 sub[esi+4],edi & add[esi],edi = False ; R463 双调用(±0x200 E8->0x7D0A20) count=1 locs=['0x7d48b1']
- 最近函数入口(prologue)=0x7D482C

### 0x7D5EDC
- call 裸字节16: `e8 3f ab ff ff 83 c4 0c 57 ff 15 f0 12 7e 00 8b`; opcode=0xE8 rel32=0xFFFFAB3F(-21697) target=0x7D0A20(match=True)
- 五字节锚 `e83fabffff` 全镜像命中=1, VA=['0x7d5edc']
- 反控 exact=1 shift+1=1 shift+2=1 deadbeef=0
- pre 对齐=True 起始=0x7D5E5C；三 push(count=15) 分类=['REG', 'REG', 'REG']
- 三 push 明细:
  - 0x7D5ED9: push push ebp | CLASS=REG | VAL=ebp | last_def=0x7D5EC6: mov ebp, eax | 
  - 0x7D5EDA: push push edi | CLASS=REG | VAL=edi | last_def=0x7D5EAD: mov edi, eax | 
  - 0x7D5EDB: push push esi | CLASS=REG | VAL=esi | last_def=0x7D5ED5: xor esi, esi | 
- add esp=['0x7D5EE1: add esp, 0xc']
- 内存写回 pre-tail16=[] ; post-head14=[]
- R461 双写回 sub[esi+4],edi & add[esi],edi = False ; R463 双调用(±0x200 E8->0x7D0A20) count=1 locs=['0x7d5edc']
- 最近函数入口(prologue)=未找到(0x200 窗口内，未扩窗)

## 3. 逐项对照表
| metric | 0x7D48B1 | 0x7D5EDC |
|---|---|---|
| push | ('MEM', 'REG', 'REG') | ('REG', 'REG', 'REG') |
| pushn | 5 | 15 |
| esp | ('0x7D48B6: add esp, 0xc',) | ('0x7D5EE1: add esp, 0xc',) |
| mw_pre | ('0x7D48A0: mov dword ptr [esi + 0x50], eax',) | () |
| mw_post | ('0x7D48DB: mov dword ptr [eax + 8], ecx',) | () |
| r461 | False | False |
| r463 | 1 | 1 |
| pro | 8210476 | None |
| aligned | True | True |
| start | 8210481 | 8216156 |

- DETERMINATE=True；SAME_PUSH=False；SAME_ESP=False；SAME_R461=True；SAME_MEMWRITE=False
- **结论: H2**（H1=同一形态；H2=异型；H3=静态边界不可定性）
- 可复算依据：两点 E8 rel32 自洽且五字节锚各唯一命中；反控 shift/deadbeef 排除错锚；三 push 源与最后定义、add esp、紧邻内存写回、最近函数入口均按上表逐项比对；与 R461 双写回、R463 双调用模板均不匹配。
- 边界声明：数据等价不得升格为函数指针语义；运行期 memcpy 参数值一律标注【不可判定】。

## 4. 轮次与后台
- 卡面自报 80 轮；re-tool 权威轮次未提供（由主会话记录）。本执行体实际 Bash 调用 3 次（首次取证主命令 + 修正摘要变量绑定后完整重跑 + 收口校验），无单点试探命令。
- 未标记 OVERTIME。本卡未启动任何后台进程；收口时无孤儿进程。
