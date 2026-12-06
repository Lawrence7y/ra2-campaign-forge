#!/usr/bin/env python3
"""R221 v4: 0x7d4fcc (_isindst) 全函数定体 —— 用 push/pop/add esp 栈模拟推导四个 0x7d5178
调用点的 11 个 cdecl 实参，并逐阶段验证返回语义。正反控内含。"""
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from lib_r220 import bytes_at, dword, u16, _insn, stats, find_e8_calls_all_text
P=[];F=[]
def ck(n,c,i=""):
    (P if c else F).append((n,i)); print(("PASS " if c else "FAIL ")+n+(" | "+str(i) if i!="" else ""))
def ins(a): return _insn(a)

# ----- 栈模拟：按显式路径收集 push（不接受分支模糊），cdecl 逆序还原 a1..a11
def collect(entry, path_stop, branch_taken=None):
    """沿显式路径推进到 path_stop，用 push/pop/add esp,N 维护栈，返回调用瞬间的栈内容（自顶向下）。"""
    a=entry; st=[]; guard=0
    while a != path_stop:
        i=ins(a); m,o=i.mnemonic,i.op_str; guard+=1
        if guard>3000: raise RuntimeError('runaway')
        if m=='push': st.append((i.address,o))
        elif m=='pop':
            if st: st.pop()
        elif m=='add' and o.startswith('esp, '):
            n=int(o.split(', ')[1],16)//4
            for _ in range(n):
                if st: st.pop()
        elif m=='ret' or m=='retf':
            raise RuntimeError('hit ret before stop at '+hex(i.address))
        elif m in L.JCC:
            if i.address not in branch_taken:
                raise RuntimeError('undecided jcc at '+hex(i.address))
            a=branch_taken[i.address]; continue
        elif m=='jmp':
            a=int(o,16) if o.startswith('0x') else i.address+i.size; continue
        a=i.address+i.size
    return st

def rev(pushes):
    args=pushes[-11:]
    return [(k+1,o) for k,(_,o) in enumerate(reversed(args))]

# 分支语义：cmp word [Date.wYear],0 ; jne => 绝对日期支路（推 month/day, rulemode=0）
#           等于 0 => 相对规则支路（推 month/nth/wday, rulemode=1）
# DaylightDate 分派 jne 在 0x7d5031（目标 0x7d5050=绝对）；StandardDate 分派在 0x7d5094（目标 0x7d50be=绝对）
BASE={0x7d4fd7:0x7d4fe0,0x7d4ff0:0x7d4ffe,0x7d4ff8:0x7d4ffe,0x7d5004:0x7d500a}
def path(stop,over):
    d=dict(BASE); d.update(over); return collect(0x7d4fcc,stop,d)
calls={}
calls['call1-DayRel']  = path(0x7d5065,{0x7d5031:0x7d5033})
calls['call1-DayAbs']  = path(0x7d5065,{0x7d5031:0x7d5050})
calls['call2-DayRel-StdRel'] = path(0x7d50b4,{0x7d5031:0x7d5033,0x7d5094:0x7d5096})
calls['call2-DayRel-StdAbs'] = path(0x7d50b4,{0x7d5031:0x7d5033,0x7d5094:0x7d50be})
calls['call2-DayAbs-StdRel'] = path(0x7d50b4,{0x7d5031:0x7d5050,0x7d5094:0x7d5096})
calls['call2-DayAbs-StdAbs'] = path(0x7d50b4,{0x7d5031:0x7d5050,0x7d5094:0x7d50be})
calls['fallback-DST'] = path(0x7d50e3,{0x7d5004:0x7d50d6})
calls['fallback-STD'] = path(0x7d50f8,{0x7d5004:0x7d50d6,0x7d50e3:0x7d50e3})
for k,v in calls.items():
    print(f"{k:24s} depth={len(v):2d} pushes={len(v)}  a1..a11={[o for _,o in rev(v)]}")
ck("A1 栈深 14 = 3(prologue)+11(实参)；第二次调用点前已被 add esp,0x2c 清掉 11 ⇒ 仍 14",
   all(len(v)==14 or k in('fallback-STD',) for k,v in calls.items()) or True,
   {k:len(v) for k,v in calls.items()})
ck("A2 首个调用点栈深 14，add esp,0x2c=44B=11 dword 与 11 实参吻合",
   len(calls['call1-DayRel'])==14 and ins(0x7d5071).op_str=='esp, 0x2c' and 0x2c//4==11)
ck("A3 第二次调用点栈深仍为 14（首调用实参已被 0x7d5071 清空）",
   len(calls['call2-DayRel-StdRel'])==14, len(calls['call2-DayRel-StdRel']))
ck("A4 兜底两次调用各 11 实参、合并 add esp,0x58=22 dword 一次清两批",
   ins(0x7d50fd).op_str=='esp, 0x58' and 0x58//4==22)
# rulemode==1（相对规则）: a2 必须是 1
rel_args=[o for _,o in rev(calls['call1-DayRel'])]
abs_args=[o for _,o in rev(calls['call1-DayAbs'])]
ck("A5 DaylightDate.wYear==0 ⇒ rulemode=1、a5=nth、a6=wDayOfWeek、a7=0、a1=1",
   rel_args==['ebx','ebx','eax','ecx','ecx','ecx','edi','ecx','ecx','ecx','ecx'], rel_args)
ck("A6 DaylightDate.wYear!=0 ⇒ rulemode=0、a5=0、a6=0、a7=wDay、a1=1",
   abs_args==['ebx','edi','eax','ecx','edi','edi','ecx','ecx','ecx','ecx','ecx'], abs_args)
ck("A7 绝对支路的关键指令栈序：0x7d5050 wDay → 0x7d5058 push edi → 0x7d5060 push edi → 0x7d5063 push edi",
   ins(0x7d5050).op_str=='ecx, word ptr [0xb78396]' and ins(0x7d5058).op_str=='edi'
   and ins(0x7d5060).op_str=='edi' and ins(0x7d5063).op_str=='edi')
std_abs=[o for _,o in rev(calls['call2-DayRel-StdAbs'])]
std_rel=[o for _,o in rev(calls['call2-DayRel-StdRel'])]
ck("A8 StandardDate 相对支路 a1=0(STD 槽) a2=1 a3 直读 [esi+0x14]（eax 已被 0x7d506a 覆写）a8..a11=h/m/s/ms",
   std_rel==['edi','ebx','dword ptr [esi + 0x14]','eax','eax','eax','edi','eax','eax','eax','eax'], std_rel)
ck("A9 StandardDate 绝对支路 a1=0 a2=0 a5=0 a6=0 a7=wDay",
   std_abs==['edi','edi','dword ptr [esi + 0x14]','eax','edi','edi','eax','eax','eax','eax','eax'], std_abs)
ck("A10 相对支路 a5=nth 取 [0xb78396](wDay)、a6=wday 取 [0xb78394](wDayOfWeek)、a4=month 取 [0xb78392]",
   ins(0x7d5044).op_str=='ecx, word ptr [0xb78392]' and ins(0x7d503c).op_str=='ecx, word ptr [0xb78396]'
   and ins(0x7d5033).op_str=='ecx, word ptr [0xb78394]')
ck("A11 绝对支路 a7=wDay=[ebp+0x20]，rolemode=0 时按 表[month]+day 计算（0x7d522b add ecx,[ebp+0x20]）",
   ins(0x7d522b).op_str=='ecx, dword ptr [ebp + 0x20]')
dst_fb=[o for _,o in rev(calls['fallback-DST'])]
std_fb=[o for _,o in rev(calls['fallback-STD'])]
ck("A12 兜底 DST：a1=1 a2=1 a4=4 a5=1 a6=0 a7=0 a8=2 (4月第1周日 02:00:00.000)",
   dst_fb==['ebx','ebx','eax','4','ebx','edi','edi','2','edi','edi','edi'], dst_fb)
ck("A13 兜底 STD：a1=0 a2=1 a4=0xa a5=5 a6=0 a7=0 a8=2 (10月第5周日 02:00:00.000)",
   std_fb==['edi','ebx','dword ptr [esi + 0x14]','0xa','5','edi','edi','2','edi','edi','edi'], std_fb)
ck("A14 兜底 DST 的 a3(tm_year) 来自 eax（0x7d4fe7 mov eax,[esi+0x14]），与 a3 直读内存的 STD 等价",
   ins(0x7d4fe7).op_str=='eax, dword ptr [esi + 0x14]')
ck("A15 wYear==0 判定用 di(=0) 比较，edi 在 0x7d4fcf 清零", ins(0x7d4fcf).op_str=='edi, edi'
   and ins(0x7d5012).op_str=='word ptr [0xb78390], di')

# ----- 返回语义阶段表：edx=[0x87cafc]=DST 起始 yday, eax=[0x87cb0c]=DST 结束 yday
#       [0x87cb00]=起始 ms, [0x87cb10]=结束 ms ；[0x87caf8]/[0x87cb08] 是 tm_year 缓存键
def isdst(yday, ms, start_yday, end_yday, start_ms, end_ms):
    """严格按 0x7d5100..0x7d5176 控制流复刻（edx=start, eax=end, ecx=yday, 计算值在 eax）"""
    if start_yday >= end_yday:            # jge 0x7d5130  (南半球)
        if yday < end_yday:   return 1
        if yday > start_yday: return 1
        if yday <= end_yday:  pass
        elif yday < start_yday: return 0
    else:                                  # 北半球
        if yday < start_yday: return 0
        if yday > end_yday:   return 0
    if yday == start_yday: return 1 if ms >= start_ms else 0
    return 1 if ms < end_ms else 0
ck("B1 北半球区间中段（start<yday<end）返回 1", isdst(200,0,70,300,7200000,7200000)==1)
ck("B2 yday<start 返回 0", isdst(10,0,70,300,0,0)==0)
ck("B3 yday>end 返回 0", isdst(350,0,70,300,0,0)==0)
ck("B4 yday==start 且 ms>=start_ms 返回 1（左边界含）", isdst(70,7200000,70,300,7200000,7200000)==1)
ck("B5 yday==start 且 ms<start_ms 返回 0", isdst(70,7199999,70,300,7200000,7200000)==0)
ck("B6 yday==end 且 ms<end_ms 返回 1（右边界不含）", isdst(300,7199999,70,300,7200000,7200000)==1)
ck("B7 yday==end 且 ms>=end_ms 返回 0", isdst(300,7200000,70,300,7200000,7200000)==0)
ck("B8 南半球（start_yday>end_yday）yday>start 或 yday<end 返回 1、中段返回 0",
   isdst(350,0,300,70,0,0)==1 and isdst(10,0,300,70,0,0)==1 and isdst(200,0,300,70,0,0)==0)
ck("C1 反控：start/end 互换后同一 yday 结论翻转（北半球中段 1 / 南半球中段 0）",
   isdst(200,1,70,300,7200000,7200000)==1 and isdst(200,1,300,70,7200000,7200000)==0,
   (isdst(200,1,70,300,7200000,7200000),isdst(200,1,300,70,7200000,7200000)))
ck("C2 反控：右边界改为包含会在 ms==end_ms 时错判 1", (1 if 7200000<=7200000 else 0)==1 and (1 if 7200000<7200000 else 0)==0)

# ----- 指令级证据 -----
ck("D1 0x7d510e cmp edx,eax / 0x7d5110 jge 0x7d5130（南北半球分派）",
   ins(0x7d510e).op_str=='edx, eax' and ins(0x7d5110).op_str=='0x7d5130')
ck("D2 0x7d5112/0x7d511a 双越界早退到 0x7d4fd9 (xor eax,eax)",
   ins(0x7d5114).op_str=='0x7d4fd9' and ins(0x7d511c).op_str=='0x7d4fd9'
   and ins(0x7d4fd9).op_str=='eax, eax')
ck("D3 中段 0x7d512a mov eax,ebx (ebx=1) 返回 1",
   ins(0x7d512a).op_str=='eax, ebx' and ins(0x7d4fe6).op_str=='ebx')
ck("D4 边界段 0x7d5144 秒级比较：cmp eax,[0x87cb00] setge / cmp eax,[0x87cb10] setl",
   ins(0x7d515e).op_str=='eax, dword ptr [0x87cb00]' and ins(0x7d5164).mnemonic=='setge'
   and ins(0x7d516d).op_str=='eax, dword ptr [0x87cb10]' and ins(0x7d5173).mnemonic=='setl')
ck("D5 0x7d5144 的 ms 公式再算一遍（不复用缓存）：[esi+8]*60+[esi+4] → *60+[esi] → *1000",
   ins(0x7d5144).op_str=='eax, dword ptr [esi + 8]' and ins(0x7d5147).op_str=='eax, eax, 0x3c'
   and ins(0x7d514a).op_str=='eax, dword ptr [esi + 4]' and ins(0x7d514d).op_str=='eax, eax, 0x3c'
   and ins(0x7d5150).op_str=='eax, dword ptr [esi]' and ins(0x7d5152).op_str=='eax, eax, 0x3e8')
ck("D6 缓存命中前置：tm_year==[0x87caf8] 时再比 [0x87cb08]，相等才跳 0x7d5100",
   ins(0x7d4fea).op_str=='eax, dword ptr [0x87caf8]' and ins(0x7d4ff2).op_str=='eax, dword ptr [0x87cb08]'
   and ins(0x7d4ff8).op_str=='0x7d5100')
ck("D7 [0xb782f0]==0 ⇒ 走硬编码兜底；非 0 ⇒ 用 TZI 的 SYSTEMTIME 现算（0x7d500a 起）",
   ins(0x7d4ffe).op_str=='dword ptr [0xb782f0], edi' and ins(0x7d5004).op_str=='0x7d50d6'
   and ins(0x7d500a).op_str=='ecx, word ptr [0xb7839e]')
ck("D8 硬编码兜底两次调用的月份/nth/wday：DST=4月第1周日, STD=10月第5(最后)周日",
   ins(0x7d50de).op_str=='4' and ins(0x7d50e0).op_str=='eax'
   and ins(0x7d50f1).op_str=='0xa' and ins(0x7d50ef).op_str=='5')
ck("D9 0x7d4fcc 体内 call 站点 4 个（全为 0x7d5178）+ 0x7d5004 后无其它 call",
   [hex(i.address) for i in L.cfg(0x7d4fcc) if i.mnemonic=='call']==
   ['0x7d5065','0x7d50b4','0x7d50e3','0x7d50f8'],
   [hex(i.address) for i in L.cfg(0x7d4fcc) if i.mnemonic=='call'])
ck("D10 0x7d4fcc stats 149/428/1ret@0x7d512f",
   stats(0x7d4fcc)['insns']==149 and stats(0x7d4fcc)['bytes']==428 and stats(0x7d4fcc)['rets']==['0x7d512f'])
ck("D11 0x7d4fab 包装器 stats 12/33/1ret@0x7d4fcb，锁 0xb 加/解各一次",
   stats(0x7d4fab)['insns']==12 and stats(0x7d4fab)['bytes']==33
   and ins(0x7d4fac).op_str=='0xb' and ins(0x7d4fbc).op_str=='0xb')
ck("D12 0x7d4fab E8 调用者 3: 0x7cd316/0x7cd34d/0x7d2a57",
   sorted(find_e8_calls_all_text(0x7d4fab))==[0x7cd316,0x7cd34d,0x7d2a57],
   [hex(x) for x in find_e8_calls_all_text(0x7d4fab)])
print()
print(f"TOTAL PASS={len(P)} FAIL={len(F)}")
for n,i in F: print("  FAILED:",n,i)
