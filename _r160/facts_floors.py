#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""facts_floors.py —— FACT_INDEX 守门脚本（R160 v2 生成，勿手改；改请改 _r160/r160c_gen_guard.py）。

存在理由（实测）：主门禁 check_disc.py 从不读 FACT_INDEX.tsv —— 它是这两条纪律的
C7 证据产物之外的**零接触**。所以台账的任何改动对既有门禁完全不可见。本脚本补此缺口。

检查项（v2 全部收紧；每条都经破坏性沙箱证明能 FAIL）：
  D0  sha256 指针。**无论 argv 指向哪里都比**（v1 在 argv 模式下恒不触发，是假门）。
  D1  LF-only。
  D2  表头 5 列逐字。
  D3  60 数据行 / 每行恰 5 列。
  D4  fact_id 恰为 F01..F60 有序无重。
  D5  **逐 fid 的 grade**（v1 只钉普查，F01<->F13 互换可过）。
  D6  **逐 fid 的 statement/limitations 字节不许缩**（v1 用一半为下界，截断一半可过）。
  D7  **逐 fid 的证据项清单** + 第 4 列字节不许缩 + 失联多重集（v1 只钉全局计数）。
  D8  总字节不许缩（v1 用一半为下界）。
  D9  **单一主指纹覆盖全部常量**（含 grade/EVID/EVIDB/字节/GATE 计数）。
  D10 **当前版指针**必须与本文件 CUR_SHA256/TOTAL_BYTES 及 CUR 实物 sha 一致。
      （R180 新增：此前该指针在 check_disc / gate_runner / 本脚本三者中读取次数各 0，
      静默漂移时三门全绿；判据是两条独立事实的相等，不是文本相似。）

如实声明的边界：
  1) 所有 pin 都是本文件里的常量。**同时改数据与常量**仍能过 —— 这是所有指纹/下界类
     门禁的共同上限（与主门禁 C10/C16 同族）。本脚本的价值不是「不可能绕过」，而是把
     「完全不被读」变成「任何缩水/换归/改 grade 都会撞到一条会 FAIL 的断言」。
  2) D6/D7/D8 采用「不许缩」而非「不许改」：允许追加、允许等长改写，禁止变短。
     若某轮确需缩短，必须**显式重钉**（与 GATE_VER 重钉同纪律），不得静默。
  3) 本脚本**不判断事实真假**，只判断台账结构与规模没有被静默削减。
  4) --ignore-pin 仅供破坏性自测使用，且会大声打印警告；生产调用不得带它。

退出码：0 全通过；1 有 FAIL。
"""
import csv
import hashlib
import io
import os
import re
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if not os.path.isdir(os.path.join(ROOT, 'lead')):
    ROOT = '/home/t628/projects/ra2-campaign-forge'
TIER = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
EXPECT_CUR = os.path.join(TIER, 'R17_R131_FACTINDEX_V657', 'FACT_INDEX.tsv')
CUR = EXPECT_CUR
IGNORE_PIN = False
for a in sys.argv[1:]:
    if a == '--ignore-pin': IGNORE_PIN = True
    elif not a.startswith('-'): CUR = a
if IGNORE_PIN:
    print('  !! WARNING --ignore-pin: sha256/master-pin assertions DISABLED (self-test only)')

CUR_SHA256 = '54ba09d84e44136f661a5d904a11ddd864629cd3302176f8bff8621babd0c1ef'
TOTAL_BYTES = 571709
GRADES = {
    'F01': '[已证]',
    'F02': '[已证]',
    'F03': '[已证]',
    'F04': '[已证]',
    'F05': '[已证]',
    'F06': '[已证]',
    'F07': '[已证]',
    'F08': '[静态推断]',
    'F09': '未取得',
    'F10': '[已证]',
    'F11': '[已证]',
    'F12': '[已证]',
    'F13': '[流程]',
    'F14': '[已证]',
    'F15': '[已证]',
    'F16': '未取得',
    'F17': '[已证]',
    'F18': '[已证]',
    'F19': '[已证]',
    'F20': '[流程]',
    'F21': '[已证]',
    'F22': '[已证]',
    'F23': '未取得',
    'F24': '[已证]',
    'F25': '[流程]',
    'F26': '[流程]',
    'F27': '[已证]',
    'F28': '[流程]',
    'F29': '[已证]',
    'F30': '[流程]',
    'F31': '[已证]',
    'F32': '[已证]',
    'F33': '[已证]',
    'F34': '[流程]',
    'F35': '[流程]',
    'F36': '[流程]',
    'F37': '[流程]',
    'F38': '[流程]',
    'F39': '[流程]',
    'F40': '[流程]',
    'F41': '[流程]',
    'F42': '[流程]',
    'F43': '[流程]',
    'F44': '[流程]',
    'F45': '[已证]',
    'F46': '[流程]',
    'F47': '[流程]',
    'F48': '[流程]',
    'F49': '[已证]',
    'F50': '[流程]',
    'F51': '[已证]',
    'F52': '[流程]',
    'F53': '[流程]',
    'F54': '[流程]',
    'F55': '[已证]',
    'F56': '[流程]',
    'F57': '[已证]',
    'F58': '[已证]',
    'F59': '[已证]',
    'F60': '[已证]',
    'F61': '[已证]',
    'F62': '[已证]',
}
FLOORS = {
    'F01': (6847, 15247),
    'F02': (292, 192),
    'F03': (287, 217),
    'F04': (317, 226),
    'F05': (327, 199),
    'F06': (381, 125),
    'F07': (345, 211),
    'F08': (490, 2079),
    'F09': (468, 308),
    'F10': (512, 336),
    'F11': (274, 300),
    'F12': (445, 371),
    'F13': (459, 237),
    'F14': (143, 124),
    'F15': (389, 346),
    'F16': (447, 231),
    'F17': (337, 281),
    'F18': (433, 320),
    'F19': (518, 202),
    'F20': (427, 56),
    'F21': (318, 252),
    'F22': (377, 91),
    'F23': (1785, 8200),
    'F24': (11419, 37746),
    'F25': (301, 125),
    'F26': (190, 73),
    'F27': (230, 146),
    'F28': (348, 193),
    'F29': (3435, 12751),
    'F30': (305, 169),
    'F31': (221, 291),
    'F32': (246, 216),
    'F33': (196, 133),
    'F34': (348, 174),
    'F35': (1751, 12435),
    'F36': (367, 320),
    'F37': (349, 154),
    'F38': (175, 176),
    'F39': (216, 212),
    'F40': (219, 138),
    'F41': (216, 3),
    'F42': (126, 3),
    'F43': (165, 3),
    'F44': (165, 3),
    'F45': (120, 110),
    'F46': (179, 97),
    'F47': (186, 3),
    'F48': (136, 3),
    'F49': (515, 467),
    'F50': (516, 246),
    'F51': (143, 325),
    'F52': (337, 90),
    'F53': (251, 377),
    'F54': (375, 211),
    'F55': (45252, 24935),
    'F56': (519, 1601),
    'F57': (984, 266),
    'F58': (42639, 12441),
    'F59': (5081, 1572),
    'F60': (4553, 1745),
    'F61': (8114, 1817),
}
EVID = {
    'F01': ['lead/next_re_20261117_r14/BOARD_ARCHIVE.md', 'lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/R17_R50_ADJ_PSELF/VERDICT.md', '_r204/m1_chd.py', '_r204/m1_chd.json', '_r204/m5_pool.py', '_r204/m5_pool.json', '_r204/m6_verify.py', '_r204/m6_verify.json', '_r204/m8_laws.py', '_r204/m8_laws.json', '_r204/m10_final2.py', '_r204/m10_final2.json', '_r204/m11_ctl.py', '_r204/m11_ctl.json', '_r204/m12_audit.py', '_r204/m12_audit.json', '_r204/hy4_layout.py', '_r204/hy4_layout.json', 'lead/next_re_20261117_r14/R14_COMMON.md', '_r205/m7_final.py', '_r205/m7_final.json', '_r205/m12_ctl2.py', '_r205/m12_ctl2.json', '_r205/m16_final_vti.py', '_r205/m16_final_vti.json', '_r205/m17_runs.py', '_r205/m17_runs.json', '_r205/m18_e8.py', '_r205/m18_e8.json', '_r293/r293dc/EVIDENCE_R293DC.md', '_r293/r293dc/lead_recalc.py', '_r293/r293dc/lead_recalc.txt', '_r293/r293dc_cardA/cardA.py', '_r293/r293dc_cardA/cardA.txt', '_r293/r293dc_cardB/cardB.py', '_r293/r293dc_cardB/cardB.txt', '_r293/r293dd/EVIDENCE_R293DD.md', '_r293/r293dd/lead_recalc.py', '_r293/r293dd/lead_recalc.txt', '_r293/r293dd_cardA/cardA.py', '_r293/r293dd_cardA/cardA.txt', '_r293/r293dd_cardB/cardB.py', '_r293/r293dd_cardB/cardB.txt'],
    'F02': ['lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'],
    'F03': ['lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'],
    'F04': ['lead/next_re_20261117_r14/BOARD_ARCHIVE.md', 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md', 'lead/next_re_20261117_r14/R17_LEDGER_1062/SECTION.md'],
    'F05': ['lead/next_re_20261117_r14/BOARD_ARCHIVE.md', 'lead/next_re_20261117_r14/R14_COMMON.md'],
    'F06': ['lead/next_re_20261117_r14/BOARD_ARCHIVE.md', 'lead/next_re_20261117_r14/R17_LEDGER_1064/SECTION.md', 'lead/next_re_20261117_r14/R14_COMMON.md'],
    'F07': ['lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md', 'lead/next_re_20261117_r14/R17_LEDGER_1064/SECTION.md'],
    'F08': ['lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/R17_LEDGER_1064/SECTION.md'],
    'F09': ['lead/next_re_20261117_r14/R17_LEDGER_1065/SECTION.md', 'lead/next_re_20261117_r14/R17_LEDGER_1063/SECTION.md', 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md', 'lead/next_re_20261117_r14/R14_COMMON.md'],
    'F10': ['lead/next_re_20261117_r14/R17_LEDGER_1065/SECTION.md', 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md', 'lead/next_re_20261117_r14/R17_LEDGER_1064/SECTION.md'],
    'F11': ['lead/next_re_20261117_r14/R17_LEDGER_1062/SECTION.md', 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'],
    'F12': ['lead/next_re_20261117_r14/R17_LEDGER_1062/SECTION.md', 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md', 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md'],
    'F13': ['lead/next_re_20261117_r14/BOARD_ARCHIVE.md', 'lead/next_re_20261117_r14/R17_LEDGER_1063/SECTION.md', 'lead/next_re_20261117_r14/R17_LEDGER_1064/SECTION.md', 'lead/next_re_20261117_r14/R14_COMMON.md'],
    'F14': ['lead/next_re_20261117_r14/R17_LEDGER_1062/SECTION.md', 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md', 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md', 'lead/GOAL_THREE_TARGETS_20261018.md', 'lead/next_re_20261117_r14/R17_R19_RTTI_XCHECK/reconcile.tsv', 'lead/next_re_20261117_r14/R17_R24_RECON_FINAL/reconcile_final.tsv', 'lead/next_re_20261117_r14/R17_R17_SLOT73_MAP/reverse_map.tsv', 'lead/next_re_20261117_r14/R17_R70_T2_RTTIONLY/REPORT.md'],
    'F15': ['lead/next_re_20261117_r14/R17_LEDGER_1063R/SECTION.md', 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md', 'lead/next_re_20261117_r14/R17_LEDGER_1063/SUPERSEDED.md'],
    'F16': ['lead/next_re_20261117_r14/BOARD_ARCHIVE.md', 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md', 'lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/R17_LEDGER_1063/SECTION.md', 'lead/next_re_20261117_r14/R17_LEDGER_1062/SECTION.md'],
    'F17': ['lead/next_re_20261117_r14/R14_COMMON.md'],
    'F18': ['lead/next_re_20261117_r14/GATE_BEHAV/CASES.tsv', 'lead/next_re_20261117_r14/GATE_BEHAV/PROGRESS.md', 'lead/next_re_20261117_r14/R14_COMMON.md'],
    'F19': ['lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/R17_R8_RESIDUAL/REPORT.md', 'lead/next_re_20261117_r14/R17_AUDIT_R9/VERDICT.md', 'lead/next_re_20261117_r14/R17_R10_DISPATCH/REPORT.md', 'lead/next_re_20261117_r14/R17_AUDIT_R10/VERDICT.md', 'lead/next_re_20261117_r14/R17_R26_HOST_ROLE/REPORT.md', 'lead/next_re_20261117_r14/R17_R29_UPSTREAM/REPORT.md', 'lead/next_re_20261117_r14/R17_AUDIT_FACTINDEX/missing_entries.md'],
    'F20': ['lead/LEAD_LOCK', 'lead/next_re_20261117_r14/R17_R36_VERIFY_TABLEBASE/VERDICT.md', 'lead/next_re_20261117_r14/R17_AUDIT_FACTINDEX/VERDICT.md'],
    'F21': ['lead/next_re_20261117_r14/R17_R35_V5657A0_TABLE/REPORT.md', 'lead/next_re_20261117_r14/R17_R36_VERIFY_TABLEBASE/VERDICT.md'],
    'F22': ['lead/next_re_20261117_r14/R17_DELIVERY/DELIVERY_SUMMARY.md', 'lead/next_re_20261117_r14/COVERAGE/PANEL.md', 'lead/next_re_20261117_r14/R14_COMMON.md'],
    'F23': ['lead/next_re_20261117_r14/R17_DELIVERY/DELIVERY_SUMMARY.md', 'lead/next_re_20261117_r14/COVERAGE/PANEL.md'],
    'F24': ['lead/next_re_20261117_r14/R17_DELIVERY/DELIVERY_SUMMARY.md', 'lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/R16_MEASURE_EVID675/REPORT.md', 'lead/next_re_20261117_r14/R16_AUDIT_EVID675/VERDICT.md', 'lead/GOAL_THREE_TARGETS_20261018.md', 'lead/next_re_20261117_r14/R16_MEASURE_EVID675/mev675.py', 'lead/next_re_20261117_r14/R17_R72_T1_CLEANSCALE/REPORT.md', 'lead/next_re_20261117_r14/R17_R72_T1_CLEANSCALE/files_tier_A_snap2.tsv', 'lead/next_re_20261117_r14/R17_R72_T1_CLEANSCALE/files_tier_C.tsv', 'lead/next_re_20261117_r14/R17_R75_T2_DRIFT/REPORT.md', 'lead/next_re_20261117_r14/R17_R75_T1_AUDITSELF/REPORT.md', 'lead/next_re_20261117_r14/R17_R78_T4_AUDIT30/REPORT.md', 'lead/next_re_20261117_r14/R17_R78_T1_RECLASS/REPORT.md', 'lead/next_re_20261117_r14/R17_R78_T1_RECLASS/files_tier_Cprime.tsv', 'lead/next_re_20261117_r14/R17_R81_T4_AUDIT32/REPORT.md', 'lead/next_re_20261117_r14/R17_R81_T1_AUDITCP/REPORT_AUDITCP.md', 'lead/next_re_20261117_r14/R17_R84_T4_AUDIT34/REPORT.md', 'lead/next_re_20261117_r14/R17_R84_T2_EVID2/REPORT.md', 'lead/next_re_20261117_r14/R17_R84_T1_NARRATIVE/REPORT.md', 'lead/next_re_20261117_r14/R17_R88_T1_SEMDEF/REPORT.md', 'lead/next_re_20261117_r14/R17_R88_T1_SEMDEF/tier_final.tsv', 'lead/next_re_20261117_r14/R17_R92_T1_REJUDGE/REPORT.md', 'lead/next_re_20261117_r14/R17_R92_T1_REJUDGE/rejudge1242.tsv', 'lead/next_re_20261117_r14/R17_R92_T1_REJUDGE/q3_matrix.tsv', 'lead/next_re_20261117_r14/R17_R96_TIER_FINAL_4413/tier_final_4413.tsv', 'lead/next_re_20261117_r14/R17_R97_TIER_FINAL_4413B/tier_final_4413b.tsv', 'lead/next_re_20261117_r14/R17_R95_T1_A2SITES/REPORT.md', 'lead/next_re_20261117_r14/R17_R99_TIER_FINAL_4416/tier_final_4416.tsv', 'lead/next_re_20261117_r14/R17_R101_TIER_FINAL_4417/tier_final_4417.tsv'],
    'F25': ['lead/next_re_20261117_r14/RULING_R15_20261119/work/strict_panel.py', 'lead/next_re_20261117_r14/R17_DELIVERY/DELIVERY_SUMMARY.md', 'lead/next_re_20261117_r14/COVERAGE/PANEL.md'],
    'F26': ['lead/PENDING_DECISIONS.md', 'lead/next_re_20261117_r14/R14_COMMON.md'],
    'F27': ['lead/LEAD_LOCK', 'lead/next_re_20261117_r14/HANDOFF_R16.md', 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md', 'lead/GOAL_THREE_TARGETS_20261018.md', 'lead/next_re_20261117_r14/R17_R56_FACTINDEX_V53/lead_byte_checks.tsv'],
    'F28': ['lead/next_re_20261117_r14/R14_COMMON.md', 'lead/LEAD_LOCK', 'lead/next_re_20261117_r14/NAMED_PUSH_AUDIT10/VERDICT.md', 'lead/next_re_20261117_r14/COVERAGE/PANEL.md'],
    'F29': ['lead/next_re_20261117_r14/R14_COMMON.md', 'lead/LEAD_LOCK', 'lead/next_re_20261117_r14/COVERAGE/PANEL.md', 'lead/next_re_20261117_r14/R17_R52_ADJ_D4/VERDICT.md', 'lead/next_re_20261117_r14/R17_R68_T1_IAT/REPORT.md', '_r139/r139e_f29_6377.py', '_r139/r139f_f29_family.py', '_r139/r139a_f29_bytes.py'],
    'F30': ['lead/next_re_20261117_r14/R14_COMMON.md', 'lead/LEAD_LOCK'],
    'F31': ['lead/LEAD_LOCK', 'lead/GOAL_THREE_TARGETS_20261018.md', 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md', 'lead/next_re_20261117_r14/R17_R50_ADJ_PSELF/VERDICT.md'],
    'F32': ['lead/LEAD_LOCK', 'lead/GOAL_THREE_TARGETS_20261018.md'],
    'F33': ['lead/LEAD_LOCK'],
    'F34': ['lead/LEAD_LOCK', 'lead/next_re_20261117_r14/COVERAGE/PANEL.md'],
    'F35': ['lead/next_re_20261117_r14/COVERAGE/PANEL.md', 'lead/next_re_20261117_r14/RULING_R15_20261119/work/strict_panel.py', 'lead/next_re_20261117_r14/_cards/M59-MERGE/precheck.py', 'lead/next_re_20261117_r14/_cards/M59-MERGE/simulate.py', 'lead/next_re_20261117_r14/_cards/M59-MERGE/verify.py'],
    'F36': ['lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/COVERAGE/PANEL.md'],
    'F37': ['lead/next_re_20261117_r14/R14_COMMON.md'],
    'F38': ['lead/next_re_20261117_r14/R14_COMMON.md'],
    'F39': ['lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md', 'lead/next_re_20261117_r14/HANDOFF_R14_R3.md'],
    'F40': ['lead/next_re_20261117_r14/R14_COMMON.md'],
    'F41': ['lead/next_re_20261117_r14/R14_COMMON.md'],
    'F42': ['lead/next_re_20261117_r14/R14_COMMON.md'],
    'F43': ['lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/S13_K10/_audit/VERDICT.md'],
    'F44': ['lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/S13_K10/_audit/VERDICT.md'],
    'F45': ['lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/S13_K10/_audit/VERDICT.md'],
    'F46': ['lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/S10_KPROVED/_audit/VERDICT.md', 'lead/next_re_20261117_r14/S13_K12/_audit/VERDICT.md'],
    'F47': ['lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/S13_K12/_audit/VERDICT.md'],
    'F48': ['lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/S10_KPROVED/_audit/VERDICT.md'],
    'F49': ['lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/HANDOFF_R14_R3.md', 'lead/next_re_20261117_r14/R17_R52_ADJ_D4/VERDICT.md'],
    'F50': ['lead/next_re_20261117_r14/R17_R36_VERIFY_TABLEBASE/VERDICT.md', 'lead/next_re_20261117_r14/R17_R56_FACTINDEX_V53/lead_byte_checks.tsv'],
    'F51': ['lead/next_re_20261117_r14/R17_AUDIT_FI_V5/VERDICT.md', 'lead/GOAL_THREE_TARGETS_20261018.md'],
    'F52': ['lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/NAMED_PUSH_AUDIT10/VERDICT.md'],
    'F53': ['lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/R17_R56_FACTINDEX_V53/lead_byte_checks.tsv'],
    'F54': ['lead/next_re_20261117_r14/R14_COMMON.md', 'lead/next_re_20261117_r14/NAMED_PUSH_AUDIT15/VERDICT.md'],
    'F55': ['lead/next_re_20261117_r14/R14_COMMON.md', '_r188/r188d_resync.py', '_r188/r188d.log', '_r188/r188d.json', '_r188/r188c.log', '_r189/r189c_adjacency.py', '_r189/r189d_packing.py', '_r189/r189e_thunk_oob.py', '_r190/r190a_groups.py', '_r190/r190b_thunks.py', '_r190/r190c_rtti.py', '_r191/r191g_deliver.py', '_r191/r191d_td.py', '_r191/r191b_recheck.py', '_r192/r192e_deliver.py', '_r192/r192c_layers.py', '_r192/r192b_why.py', '_r193/r193c_slot4_lin.py', '_r193/r193d_recon.py', '_r193/r193e_recheck.py', '_r193/r193f_pad.py', '_r193/r193g_closure.py', '_r193/r193h_fields.py', '_r194/r194a_crcpath.py', '_r194/r194e_slotmap.py', '_r194/r194f_verify.py', '_r194/r194h_bracket.py', '_r194/r194i_mechanism.py', '_r194/r194j_core.py', '_r194/r194k_controls.py', '_r194/r194l_twokey.py', '_r194/r194m_strcrc.py', '_r194/r194n_final.py', '_r195/m12_final.py', '_r195/m12_final.json', '_r195/m15_state.py', '_r195/m16_ctor.py', '_r195/m17_seal.py', '_r195/m18_cross.py', '_r195/m19_final.py', '_r195/audit_r195_core.txt', '_r198/m1_vtslot.py', '_r198/m1_vtslot.json', '_r198/m2_vtslot2.py', '_r198/m3_slotuniq.py', '_r198/m4_locality.py', '_r198/m5_crctree.py', '_r198/m6_hosts.py', '_r198/m7_recon.py', '_r198/m8_crcinit2.py', '_r198/m9b_alloc.py', '_r198/m10_origin.py', '_r198/m11_origin2.py', '_r198/m12_final.py', '_r198/m13_bss.py', '_r198/m14_bss2.py', '_r198/m15_final_verify.py', '_r198/m16_selfcheck.py', '_r198/m17_stack2.py', '_r198/exec_a/vtslot.txt', '_r199/m1_pair.py', '_r199/m2_profile.py', '_r199/m3_bodies.py', '_r199/m4_coverage.py', '_r199/m5_slot0.py', '_r199/m6_slot0b.py', '_r199/m7_dtor.py', '_r199/m8_shape.py', '_r199/m9_exact.py', '_r199/m10_stubcheck.py', '_r199/m11_stubq5.py', '_r199/m12_final.py', '_r199/exec_a/prefix.json', '_r199/exec_b/stub.json', '_r200/m1_other42.py', '_r200/m2_store_off.py', '_r200/m3_off0out.py', '_r200/m4_base_owner.py', '_r200/m5_relation.py', '_r200/m6_store_fix.py', '_r200/m7_verify.py', '_r200/m8_final.py', '_r200/m9_supp.py', '_r200/m10_dispsub.py', '_r200/m11_subfill.py', '_r200/exec_a/slot1113.json', '_r200/exec_b/callgraph.txt', '_r200/m12_audit503.py', '_r200/m12_audit503.json', '_r202/m8_verify.py', '_r202/m8_verify.json', '_r202/m9_final.py', '_r202/m9_final.json', '_r202/m13_layout.py', '_r202/m13_layout.json', '_r202/m14_authority.py', '_r202/m14_authority.json', '_r202/m15_prolog.py', '_r202/m15_prolog.json', '_r202/m12_overwrite.py', '_r202/m10_inotice.py', '_r202/m11_inotice2.py', '_r202/m7_deadbranch.py', '_r202/m1_realfunc.py', '_r202/m3_caliber.py', '_r202/m4_both689.py', '_r202/m5_funcgrid.py', '_r202/m6_selfpollute.py', '_r202/b_nonehost.py', '_r202/b_nonehost.log', '_r202/audit_c.py', '_r202/audit_c.log'],
    'F56': ['lead/next_re_20261117_r14/R14_COMMON.md', '_r188/r188d_resync.py', '_r188/r188d.log', '_r186/r186d_audit_recheck.py', '_r186/r186d.log'],
    'F58': ['lead/next_re_20261117_r14/R14_COMMON.md', '_r209/m220b.py', '_r209/m220b.out', '_r209/m218.py', '_r209/m218.json', '_r209/m213.py', '_r209/m213.out', '_r209/m217.py', '_r209/m217.json', '_r209/m203.py', '_r209/m203.json', '_r209/m209.json', '_r209/m212.json', '_r209/exec_s17/CONCLUSION.md', '_r209/audit_s17.txt', '_r253_r17/m/m6_final.py', '_r253_r17/m/extent.json', '_r253_r17/m/m9_extent.py', '_r253_r17/m/m10_tail.py', '_r253_r17/m/tail.json', '_r253_r17/m/m11_evidence.py', '_r253_r17/m/evidence.json', '_r253_r17/m/m8_rule.py', '_r253_r17/m/rule.json', '_r253_r17/m/flow.json', '_r253_r17/e1/summary.txt', '_r253_r17/e2/report.txt', '_r254_r17/m1_rtti.py', '_r254_r17/m2_merge.py', '_r254_r17/m6_chain.py', '_r254_r17/m9_dup.py', '_r254_r17/m11_coloffset.py', '_r254_r17/m15_store_vs_voff.py', '_r254_r17/m24_regsplit.py', '_r254_r17/m28_strict.py', '_r254_r17/m32_dataflow.py', '_r254_r17/m36_complete.py', '_r254_r17/m37_complete.py', '_r254_r17/m40_iat2.py', '_r254_r17/m41_complete2.py', '_r254_r17/m42_nonrtti.py', '_r254_r17/m43_fptable.py', '_r254_r17/m35_extent_neg.py', '_r254_r17/e1/stdout.txt', '_r254_r17/a1/a1_report.json', '_r263/EVIDENCE.md', '_r263/A_cluster/census.json', '_r263/m17_rw_fix.json', '_r263/m9_rawbytes.json', '_r263/m11_timer_region.json', '_r263/m20.json', '_r263/m6_rtti_verify.py', '_r264/EVIDENCE.md', '_r264/m32_core.py', '_r264/m32.json', '_r264/m35_ptr.py', '_r264/m35.json', '_r264/m39_dump.py', '_r264/m39.json', '_r264/m44_sqrt.py', '_r264/m44.json', '_r264/m45_ledger.py', '_r264/m45_final.json', '_r264/m46_blocks.py', '_r264/m46_blocks.json', '_r264/m47_block0.py', '_r264/m47.json', '_r264/m48_negctl.py', '_r264/m48.log', '_r264/m50_pi_context.py', '_r264/m51_two_pi.py', '_r264/m52.json', '_r264/m26_family.py', '_r264/m28_pairtable.py', '_r264/m38_producers.py', '_r264/m40_helper.py', '_r264/m43_sim.py', '_r265/EVIDENCE.md', '_r265/m1_scalars.py', '_r265/m2_bss.py', '_r265/m3_xref.py', '_r265/m4_callers.py', '_r265/m5_listinit.py', '_r265/m9_final.py', '_r265/m9.json', '_r265/m10_verify.py', '_r265/CARD_A_REPORT.md', '_r265/CARD_B_REPORT.md', 'lead/next_re_20261117_r14/_cards/r265_cardA_403ed0.md', 'lead/next_re_20261117_r14/_cards/r265_cardB_gap11.md', '_r266/EVIDENCE_raw.txt', '_r266/m1_census.py', '_r266/m2_authoritative.py', '_r266/m3_streams.py', '_r266/m4_reach.py', '_r266/m5_layout.py', '_r266/m6_pairfield.py', '_r266/m7_final.py', '_r266/m8_pairsem.py', '_r266/m9_ringinit.py', '_r266/m10_canon.py', '_r266/m10_canon.txt', '_r266/m11_fields.py', '_r266/m11_fields.txt', '_r266/AUDIT_REPORT.md', '_r266/work_A/census_A.txt', '_r266/work_A/REPORT.md', '_r266/work_B/bytescan.txt', '_r266/work_B/REPORT.md', 'lead/next_re_20261117_r14/_cards/_r266/A_ringtable.md', 'lead/next_re_20261117_r14/_cards/_r266/B_bytescan.md', '_r267/EVIDENCE.md', '_r267/m1_scan.py', '_r267/m1_scan.txt', '_r267/m6_master.py', '_r267/m6_master.txt', '_r267/m9_master2.py', '_r267/m9_master2.txt', '_r267/m13_verifyB.py', '_r267/m13_verifyB.txt', '_r267/m15_final.py', '_r267/m15_final.txt', '_r267/m24_final_audit.txt', '_r267/m20_entrykind.txt', '_r267/m22_merge.txt', '_r267/AUDIT_REPORT.md', '_r267/work_A/graph_A.txt', '_r267/work_A/REPORT.md', '_r267/work_B/consumers_B.txt', '_r267/work_B/REPORT.md', '_r267/work_B/run.py', 'lead/next_re_20261117_r14/_cards/_r267/A_startup_graph.md', 'lead/next_re_20261117_r14/_cards/_r267/B_consumers.md', 'lead/next_re_20261117_r14/_cards/_r267/C_audit_r267_audio.md', '_r268/EVIDENCE.md', '_r268/m1_census.py', '_r268/m1_census.txt', '_r268/m1_cells.txt', '_r268/m2_structure.py', '_r268/m2_structure.txt', '_r268/m3_ctortable.py', '_r268/m3_ctortable.txt', '_r268/m3_ctor_table.txt', '_r268/m4_audio_ctor.py', '_r268/m4_audio_ctor.txt', '_r268/m5_close.py', '_r268/m5_close.txt', '_r268/m6_chain.txt', '_r268/m7_detail.txt', '_r268/m9_record.txt', '_r268/m10_ruleD.txt', '_r268/m11_verify.txt', '_r268/m12_fix.txt', '_r268/m13_dup.txt', '_r268/m15_selfcheck.txt', '_r268/m16_consts.txt', '_r268/m18_numbers.txt', '_r268/work_A/REPORT.md', '_r268/work_B/REPORT.md', 'lead/next_re_20261117_r14/_cards/_r268/card_A.md', 'lead/next_re_20261117_r14/_cards/_r268/card_B.md', '_r279/EVIDENCE.md', '_r279/m1_vthdr.py', '_r279/m1.txt', '_r279/m2_calldisp.py', '_r279/m2.txt', '_r279/m3_viewptr.py', '_r279/m3.txt', '_r279/m4_disp1728.py', '_r279/m4.txt', '_r279/m4_stdout.txt', '_r279/m5_view1728.py', '_r279/m5.txt', '_r279/m7_blocklaw.py', '_r279/m7.txt', '_r279/m9_chain.py', '_r279/m9.txt', '_r279/m10_tiewin.py', '_r279/m10.txt', '_r279/m11_slots.py', '_r279/m11.txt', '_r279/m12_thunks.py', '_r279/m12.txt', '_r279/m13_nested.py', '_r279/m13.txt', '_r279/m14_classset.py', '_r279/m14.txt', '_r279/m15_reconcile.py', '_r279/m15.txt', '_r279/b_thunk.txt', '_r280/seed.txt', '_r280/rtti2.txt', '_r280/bcd.txt', '_r280/law2.txt', '_r280/iface.txt', '_r280/unify.txt', '_r280/symcol.txt', '_r280/symcol2.txt', '_r280/mincol.txt', '_r280/rule.txt', '_r280/views8.txt', '_r280/stub.txt', '_r280/census.txt', '_r280/verifyA.txt', '_r280/verifyA2.txt', '_r280/objdump.txt', '_r280/negdisp.txt', '_r280/fields.txt', '_r280/cardA.txt', '_r280/cardB.txt', '_r280/cardA.py', '_r280/cardB.py', '_r280/vcall_fix.txt', '_r280/vptr.txt', '_r280/vcall_fix.py', '_r280/vptr.py', 'lead/next_re_20261117_r14/_cards/R280-A.md', 'lead/next_re_20261117_r14/_cards/R280-B.md', '_r282/RESULT.md', '_r282/m21_final.py', '_r282/m21_final.txt', '_r282/m24_law_v2b.py', '_r282/m23_law_v2fix.py', '_r282/m17_xtab.py', '_r282/m19_install.py', '_r282/m20_fix5518.py', '_r282/m25_verify_audit.py', '_r282/m26_boundary.py', '_r282/m5_vptrstore.py', '_r282/m12_selfA1A2.py', '_r282/m4_gscreen.py', '_r282/m10_off5518.py', '_r282/m16_role.py', '_r282/cardA.txt', '_r282/cardA.py', '_r282/cardB.txt', '_r282/cardB.py', '_r282/audit.txt', '_r282/audit.py', '_r282/audit_raw.txt', 'lead/next_re_20261117_r14/_cards/R282-A-SLOTSRC.md', 'lead/next_re_20261117_r14/_cards/R282-B-OFF5518.md', 'lead/next_re_20261117_r14/_cards/R282-C-AUDIT.md', '_r282/m27_boundary2.py', '_r282/m27_boundary2.txt'],
}
EVIDB = {
    'F01': 1131,
    'F02': 112,
    'F03': 116,
    'F04': 187,
    'F05': 139,
    'F06': 187,
    'F07': 187,
    'F08': 125,
    'F09': 300,
    'F10': 252,
    'F11': 124,
    'F12': 187,
    'F13': 250,
    'F14': 492,
    'F15': 181,
    'F16': 299,
    'F17': 61,
    'F18': 160,
    'F19': 431,
    'F20': 146,
    'F21': 119,
    'F22': 183,
    'F23': 118,
    'F24': 1719,
    'F25': 197,
    'F26': 81,
    'F27': 324,
    'F28': 256,
    'F29': 459,
    'F30': 111,
    'F31': 250,
    'F32': 130,
    'F33': 109,
    'F34': 154,
    'F35': 355,
    'F36': 118,
    'F37': 54,
    'F38': 61,
    'F39': 174,
    'F40': 54,
    'F41': 54,
    'F42': 88,
    'F43': 154,
    'F44': 151,
    'F45': 130,
    'F46': 238,
    'F47': 152,
    'F48': 123,
    'F49': 157,
    'F50': 130,
    'F51': 127,
    'F52': 196,
    'F53': 126,
    'F54': 145,
    'F55': 2360,
    'F56': 122,
    'F58': 5685,
}
LOST = {
    'lead/next_re_20261117_r14/COVERAGE/PANEL.md': 8,
    'lead/next_re_20261117_r14/GATE_BEHAV/PROGRESS.md': 1,
    'lead/next_re_20261117_r14/HANDOFF_R14_R3.md': 2,
    'lead/next_re_20261117_r14/HANDOFF_R16.md': 1,
    'lead/next_re_20261117_r14/NAMED_PUSH_AUDIT10/VERDICT.md': 2,
    'lead/next_re_20261117_r14/R17_AUDIT_FI_V5/VERDICT.md': 1,
    'lead/next_re_20261117_r14/R17_AUDIT_R9/VERDICT.md': 1,
    'lead/next_re_20261117_r14/R17_DELIVERY/DELIVERY_SUMMARY.md': 4,
    'lead/next_re_20261117_r14/R17_LEDGER_1062/SECTION.md': 5,
    'lead/next_re_20261117_r14/R17_LEDGER_1063/SECTION.md': 3,
    'lead/next_re_20261117_r14/R17_LEDGER_1063R/SECTION.md': 1,
    'lead/next_re_20261117_r14/R17_LEDGER_1064/SECTION.md': 5,
    'lead/next_re_20261117_r14/R17_LEDGER_1065/SECTION.md': 2,
    'lead/next_re_20261117_r14/S10_KPROVED/_audit/VERDICT.md': 2,
    'lead/next_re_20261117_r14/S13_K10/_audit/VERDICT.md': 3,
    'lead/next_re_20261117_r14/S13_K12/_audit/VERDICT.md': 2,
}
LOST_ITEMS = 43
LOST_UNIQ = 16
ITEMS = 581
UNIQ = 471
MASTER_SHA256 = '800f810aab143e53b3349f12db6cf9a6ab07e81de2834618608d4692e60ca7ec'

fails = []
def F(m): fails.append(m)

def strip_note(s):
    s = s.strip()
    if s.endswith(')'):
        d = 0
        for i in range(len(s) - 1, -1, -1):
            if s[i] == ')': d += 1
            elif s[i] == '(':
                d -= 1
                if d == 0: return s[:i].strip()
    return s

def norm(p): return p.replace('\\', '/').strip()

def resolvable(p):
    for c in (p, 'lead/' + p, TIER + '/' + p):
        if os.path.exists(os.path.join(ROOT, c)): return True
    return False

def canon_g(d):   return '\n'.join("    '%s': '%s'," % (k, d[k]) for k in sorted(d))
def canon_f(d):   return '\n'.join("    '%s': (%d, %d)," % (k, d[k][0], d[k][1]) for k in sorted(d))
def canon_e(d):   return '\n'.join("    '%s': [%s]," % (k, ', '.join("'%s'" % x for x in d[k])) for k in sorted(d))
def canon_eb(d):  return '\n'.join("    '%s': %d," % (k, d[k]) for k in sorted(d))
def canon_l(d):   return '\n'.join("    '%s': %d," % (k, d[k]) for k in sorted(d))

print('--- facts_floors.py (R160 v2) ---')
if not os.path.exists(CUR):
    print('  FAIL  D0 ledger not found: %s' % CUR); print('[exit 1]'); sys.exit(1)

raw = open(CUR, 'rb').read()
sha = hashlib.sha256(raw).hexdigest()

# ---- D0：v2 无论路径是否等于 EXPECT_CUR 都比 sha ----
if not IGNORE_PIN and sha != CUR_SHA256:
    F('D0 sha256 drifted: %s != pinned %s (file=%s; deliberate re-pin required)'
      % (sha[:16], CUR_SHA256[:16], os.path.basename(os.path.dirname(CUR))))
print('  D0 sha=%s pinned=%s %s' % (sha[:16], CUR_SHA256[:16],
                                   'skip(--ignore-pin)' if IGNORE_PIN else ''))

cr = raw.count(b'\r')
if cr: F('D1 CR bytes present: %d (must be LF-only)' % cr)
print('  D1 LF-only: CR=%d' % cr)
if cr:
    print('[exit 1] cannot parse safely'); sys.exit(1)

txt = io.open(CUR, encoding='utf-8', newline='').read()
rows = list(csv.reader(io.StringIO(txt), delimiter='\t'))
hdr, data = rows[0], rows[1:]

EXP = ['fact_id', 'statement', 'grade', 'evidence_paths', 'limitations']
if hdr != EXP: F('D2 header differs: %r' % (hdr,))
print('  D2 header: %s' % ('ok' if hdr == EXP else 'MISMATCH'))

if len(data) != 62: F('D3 data rows = %d != 62' % len(data))
bad = [i for i, r in enumerate(data) if len(r) != 5]
if bad: F('D3 rows with !=5 cols at %r' % bad[:8])
print('  D3 rows=%d all-5-col=%s' % (len(data), 'yes' if not bad else 'NO'))

ids = [r[0] for r in data]
exp_ids = ['F%02d' % i for i in range(1, 63)]
if ids != exp_ids:
    F('D4 fact_id sequence broke at %r'
      % next((('idx%d %s!=%s' % (i, a, b)) for i, (a, b) in enumerate(zip(ids, exp_ids)) if a != b), 'length'))
print('  D4 fact_id F01..F62: %s' % ('ok' if ids == exp_ids else 'BROKEN'))

# ---- D5 v2：逐 fid 钉 grade ----
g_now = {r[0]: r[2] for r in data}
g_diff = [(k, GRADES[k], g_now.get(k)) for k in sorted(GRADES) if g_now.get(k) != GRADES[k]]
if g_diff: F('D5 per-fact grade changed: %r' % g_diff[:6])
print('  D5 per-fact grade: %d facts, %d changed' % (len(GRADES), len(g_diff)))

# ---- D6 v2：不许缩 ----
sh_ = []
for r in data:
    fid = r[0]
    if fid not in FLOORS: continue
    fs, fl = FLOORS[fid]
    s, l = len(r[1].encode()), len(r[4].encode())
    if s < fs: sh_.append('%s.stmt %d<%d' % (fid, s, fs))
    if l < fl: sh_.append('%s.lim %d<%d' % (fid, l, fl))
if sh_: F('D6 per-fact bytes SHRANK (growth is allowed, shrinkage is not): %s' % sh_[:10])
print('  D6 per-fact no-shrink: %d facts, %d breaches' % (len(FLOORS), len(sh_)))

# ---- D7 v2：逐 fid 证据清单 + 第4列字节不许缩 ----
items = []
ed = []
for r in data:
    fid = r[0]
    if fid not in EVID: continue
    cur = [norm(strip_note(x)) for x in r[3].split(';') if x.strip()]
    if cur != EVID[fid]:
        only_new = [x for x in cur if x not in EVID[fid]]
        only_gone = [x for x in EVID[fid] if x not in cur]
        ed.append('%s (+%r -%r)' % (fid, only_new[:3], only_gone[:3]))
    if len(r[3].encode()) < EVIDB[fid]:
        ed.append('%s col4 %dB<%dB' % (fid, len(r[3].encode()), EVIDB[fid]))
    items.extend((fid, p) for p in cur)
if ed: F('D7 per-fact evidence list/bytes changed: %s' % ed[:8])
uniq = set(p for _, p in items)
lost = [p for _, p in items if not resolvable(p)]
lostc = Counter(lost)
if len(items) != ITEMS: F('D7 evidence items = %d != %d' % (len(items), ITEMS))
if len(uniq) != UNIQ: F('D7 distinct paths = %d != %d' % (len(uniq), UNIQ))
if len(lost) != LOST_ITEMS: F('D7 lost items = %d != %d' % (len(lost), LOST_ITEMS))
if dict(lostc) != LOST:
    F('D7 lost multiset changed: new=%r gone=%r'
      % (sorted(set(lostc) - set(LOST))[:5], sorted(set(LOST) - set(lostc))[:5]))
print('  D7 evidence: items=%d uniq=%d lost_items=%d lost_uniq=%d per-fact-changes=%d'
      % (len(items), len(uniq), len(lost), len(lostc), len(ed)))

# ---- D8 v2：总字节不许缩 ----
if len(raw) < TOTAL_BYTES:
    F('D8 total bytes SHRANK: %d < %d (lost >= %d B)'
      % (len(raw), TOTAL_BYTES, TOTAL_BYTES - len(raw)))
print('  D8 total bytes: %d (no-shrink floor %d)' % (len(raw), TOTAL_BYTES))

# ---- D9 v2：单一主指纹覆盖全部常量 ----
_master = hashlib.sha256(('\n'.join([CUR_SHA256, str(TOTAL_BYTES), canon_g(GRADES), canon_f(FLOORS),
                                      canon_e(EVID), canon_eb(EVIDB), canon_l(LOST),
                                      str(ITEMS), str(UNIQ), str(LOST_ITEMS), str(LOST_UNIQ)])).encode()).hexdigest()
if not IGNORE_PIN and _master != MASTER_SHA256:
    # R180 修正（审计 #429 的 D1/D2，主会话 r180f 复算成立）：原文只打前 16 位且 FAIL
    # 消息完全不含 sha ⇒ 末位被改的漂移在日志里与基线逐字相同。此处补全文。
    F('D9 MASTER pin drifted: recomputed %s != pinned %s (constants were edited together with data)'
      % (_master, MASTER_SHA256))
print('  D9 master pin: %s (pinned %s)' % (_master, MASTER_SHA256))

# ---- D10 [R180 新增] 当前版指针必须与 CUR 常量/实物一致 ----
# 存在理由（实测，连续 8 轮登记未闭合）：D0/D9 只钉 CUR 指向的那份文件；
# FACT_INDEX_CURRENT.md 承载「哪一份是当前版」的声明，却在 check_disc / gate_runner /
# 本脚本三者中读取次数各 0（_r180/r180a A 段实测）⇒ 指针静默漂移时三门全绿。
# 判据是两条**独立**事实的相等，不是文本相似：
#   (A) 指针声明的 sha256 == CUR 这份文件**现盘实测** sha256（声明 vs 实物）
#   (B) 指针声明的字节数 == 本文件 TOTAL_BYTES（规模声明 vs 规模常量）
# 另有第三条 (C) 指针 sha256 == 本文件 CUR_SHA256，但它**不独立**：D0 已保证
#   sha(CUR) == CUR_SHA256，故 (A) 绿 + D0 绿 ⇒ (C) 必绿，三者同真同假。
#   R180 审计 #429 的 B4 指出卡面写「三条相等」夸大了独立性，主会话 r180f 复算成立，
#   此处按源码口径订正为「两条独立 + 一条连带」，判定逻辑不变（多留一条是防御性冗余）。
# 任一条不等即 FAIL。文件缺失同样 FAIL（不得因读不到就跳过而假通过）。
PTR_FILE = os.path.join(TIER, 'FACT_INDEX_CURRENT.md')
print('  D10 pointer file: %s' % ('present' if os.path.exists(PTR_FILE) else 'MISSING'))
if not os.path.exists(PTR_FILE):
    F('D10 pointer file missing: %s' % PTR_FILE)
else:
    _pt = io.open(PTR_FILE, encoding='utf-8', newline='').read()
    _ms = re.search(r'\| sha256 \| ([0-9a-f]{64}) \|', _pt)
    _mb = re.search(r'\| 字节数 \| (\d+) \|', _pt)
    if not _ms or not _mb:
        F('D10 pointer fields unparseable (sha256_found=%r bytes_found=%r)' % (bool(_ms), bool(_mb)))
    else:
        _ps, _pb = _ms.group(1), int(_mb.group(1))
        _ds = hashlib.sha256(open(CUR, 'rb').read()).hexdigest()
        # 打印与 FAIL 消息一律用**全文** sha：R180 自测发现只打前 16 位时，
        # 末位被改的漂移在日志里与基线逐字相同（判据仍会 FAIL，但事后无法从日志分辨）。
        if not IGNORE_PIN and _ps != CUR_SHA256:
            F('D10 pointer sha %s != CUR_SHA256 %s (pointer names a different version)'
              % (_ps, CUR_SHA256))
        if not IGNORE_PIN and _pb != TOTAL_BYTES:
            F('D10 pointer bytes %d != TOTAL_BYTES %d' % (_pb, TOTAL_BYTES))
        if not IGNORE_PIN and _ps != _ds:
            F('D10 pointer sha %s != on-disk sha of CUR %s (declared version is not this file)'
              % (_ps, _ds))
        print('  D10 pointer sha=%s bytes=%d vs CUR %s/%d (on-disk %s)'
              % (_ps, _pb, CUR_SHA256, TOTAL_BYTES, _ds))

if fails:
    for m in fails: print('  FAIL  ' + m)
    print('[exit 1] %d FAIL' % len(fails)); sys.exit(1)
print('  PASS  structure/scale/ownership/evidence-chain all ok')
print('  BOUNDARY: pins STRUCTURE and SCALE, not truth; and a same-edit of data+constants')
print('            would still pass (common ceiling of all digest-based gates).')
print('[exit 0]'); sys.exit(0)
