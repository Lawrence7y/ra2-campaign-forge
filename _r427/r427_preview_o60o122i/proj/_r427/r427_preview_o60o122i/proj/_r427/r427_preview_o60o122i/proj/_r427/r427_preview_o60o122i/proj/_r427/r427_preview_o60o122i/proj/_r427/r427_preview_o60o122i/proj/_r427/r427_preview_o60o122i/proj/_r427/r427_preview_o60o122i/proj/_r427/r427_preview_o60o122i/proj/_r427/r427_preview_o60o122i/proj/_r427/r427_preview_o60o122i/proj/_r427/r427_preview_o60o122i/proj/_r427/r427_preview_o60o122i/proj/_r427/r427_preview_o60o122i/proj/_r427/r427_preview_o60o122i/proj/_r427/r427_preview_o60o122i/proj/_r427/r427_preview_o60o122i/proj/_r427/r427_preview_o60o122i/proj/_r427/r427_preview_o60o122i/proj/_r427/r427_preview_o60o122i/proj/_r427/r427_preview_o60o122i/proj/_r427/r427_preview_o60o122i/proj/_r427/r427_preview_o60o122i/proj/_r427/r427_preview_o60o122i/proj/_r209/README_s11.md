# R209 第十一段交付清单（2026-11-29）

## 取证脚本（全部带正反控，数字均实测）
- n1_recon.py / n2_probe.py：409 表 slot0 互异性与 24 张族外表归属
- n3_tl.py / n4_tlsem.py / n6_fields.py / n9_slot1.py / n10_tail.py / n11_ext.py / n14_tlvc.py / n19_tl14.py：
  线性 vs CFG 覆盖定体、七槽真值、14 组 TL/VC 配对差异（pos + LCS 双口径）
- n15_dvc.py / n18_layout.py：三模板 +0x10/+0x14 字段归属与构造器写集
- n15_text.py / n17_chain.py / n5_share.py：三模板槽址共享拓扑
- n12_verify_exec.py：exec #646 结论独立复算
- n20_jumptable.py / n21_run.py / n22_callers.py / n23_class.py / n24_arrrefs.py：
  0x67b8xx 三宿主身份、.data 6914 项入口序列、调用点上下文

## 判据套件
- m69_suite.py 61 断言（16 反控）/ m70_suite.py 45（10 反控）/ m71_suite.py 27（9 反控）= 133 / 35 / 0 FAIL

## 落盘脚本
- w14_docs.py（四件套）/ w15_fi_v616.py（FACT_INDEX V616）/ w16_repin.py（指针与门禁常量）

## 子代理
- exec #646（hy4 / 19 回合 / 3.50 min / 无 OVERTIME / succeeded）
- audit #647（deepseek / 29 回合 / 5.40 min / 无 OVERTIME / succeeded）TRUE 6 / PARTIAL 1 / FALSE 0
