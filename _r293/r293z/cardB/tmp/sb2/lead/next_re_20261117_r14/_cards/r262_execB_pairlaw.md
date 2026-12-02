# R262 执行卡 B：VectorClass 与 DynamicVectorClass 的 7 槽虚表配对律 + 4 张孤儿表的身份

机器 t628 本机静态只读。只允许写这两个文件：
- /home/t628/projects/ra2-campaign-forge/_r262_r17/B_pairlaw.json
- /home/t628/projects/ra2-campaign-forge/_r262_r17/B_pairlaw.txt

## 背景（已成立，不必重测）
- 虚表记录在 _r255_r17/m7.json，字段 V（表 VA）、voff、slots、md、bcdnames（bcdnames[0] 是该表所属类名）。
- 类符号表在 out/reverse/symbols.json 的 classes 下，每项含 vtable_va、vfuncs（按槽位顺序的函数地址列表）。
- R261 曾断言：395 张 VectorClass 表按 k0..k6 分布的 distinct 目标里 k1 与 k6 各只有 200 个，
  其余 195 张与 DynamicVectorClass 版共享（该表述含混，本轮要求用配对律精确表述）。

## 本轮要回答的问题
1. VectorClass 与 DynamicVectorClass 的 7 槽表如何一一配对，配对后哪些槽位的目标函数相同、哪些不同？
   判别观察：把模板实参（类名的尖括号内部分）相同的一对表逐槽取 4 字节指针比较，
   若差异槽位集合在所有对上完全一致，则配对律成立且可写成定式。
2. 没有配对对手的 7 槽 VectorClass 表有几张、其模板实参是什么、它们是否另有非 Virtual 的 RTTI 证据
   （例如 symbols.json 里存在同名类且 vtable_va 等于该表）。

## 必须一次命令完成的取证（脚本 _r262_r17/b_pairlaw.py，只读，不走 objdump）
1. 从 m7.json 取 slots == 7 的全部表。按 bcdnames[0] 前缀分三类：.?AV?$VectorClass@、.?AV?$DynamicVectorClass@、
   其他。其中其他类要求列出类名前缀计数（其余 7 槽表是什么类，例如 TypeList）。
2. 用正则从类名提取模板实参串（.?AV?$VectorClass@<ARG>@@ 里的 ARG）。同名实参的 Vector 与 Dynamic 表配对。
3. 每对取两表 7 个槽的 4 字节 DWORD（用 pefile 直接读文件，注意 .rdata 的 VA 到文件偏移换算），
   计算「不同槽位集合」，输出该集合的分布（期望某个唯一集合占绝大多数；若出现多个集合要全部列出并给出实例）。
4. 输出没有配对对手的 VectorClass 表清单（表 VA、模板实参、是否在 symbols.json 里有同名类、其 slots、
   该表 k1 与 k6 的目标地址）。
5. 负控一：把配对的实参串随机两两错配（同数量、固定 seed 20261130），重算「不同槽位集合」分布，
   期望不再收敛到单一集合（打印实测分布）。
6. 负控二：随机取 190 对「Vector 表 + 另一随机 Vector 表」，按同样方法算不同槽位集合分布（打印）。
7. 结构补充：对配对律成立的集合，把每对的「相同槽位」逐一给出目标函数地址的去重计数，
   并验证「相同槽位的目标地址在两表里是同一个 4 字节值」这句话在多少对上成立（要求 100%）。

自测（全部打印，任一失败 exit 1）：
- 正控：7 槽表总数、Vector 数、Dynamic 数三个数打印出来且相加等于总数减「其他」数。
- 正控：0x7e180c 是一张 VectorClass<TechnoClass*> 表且 slots == 7（这是 R258 用过的表）。
- 正控：pefile 换算的 0x7e180c 处 4 字节在 .rdata 区间内且非 0。
- 反控：读自己脚本的输出 json 之前先断言 json 尚未存在（避免读到旧结果）。

## 输出
- B_pairlaw.json：{"selftest":..., "class_counts":{...}, "pairs":{...}, "diff_set_histogram":{...},
  "unpaired_vector":[...], "neg_control_shuffle":{...}, "neg_control_random_pair":{...}, "same_slot_identity":{...}}
- B_pairlaw.txt：不超过 100 行，纯数字与清单。
- 末尾一行 VERDICT: 配对律是否成立、差异槽位集合是什么、孤儿 Vector 表数量。

## 纪律
- 不启动 gamemd.exe，不做动态取证。
- 所有数字实测，禁止预估。
- 卡面与输出不得出现反引号。
