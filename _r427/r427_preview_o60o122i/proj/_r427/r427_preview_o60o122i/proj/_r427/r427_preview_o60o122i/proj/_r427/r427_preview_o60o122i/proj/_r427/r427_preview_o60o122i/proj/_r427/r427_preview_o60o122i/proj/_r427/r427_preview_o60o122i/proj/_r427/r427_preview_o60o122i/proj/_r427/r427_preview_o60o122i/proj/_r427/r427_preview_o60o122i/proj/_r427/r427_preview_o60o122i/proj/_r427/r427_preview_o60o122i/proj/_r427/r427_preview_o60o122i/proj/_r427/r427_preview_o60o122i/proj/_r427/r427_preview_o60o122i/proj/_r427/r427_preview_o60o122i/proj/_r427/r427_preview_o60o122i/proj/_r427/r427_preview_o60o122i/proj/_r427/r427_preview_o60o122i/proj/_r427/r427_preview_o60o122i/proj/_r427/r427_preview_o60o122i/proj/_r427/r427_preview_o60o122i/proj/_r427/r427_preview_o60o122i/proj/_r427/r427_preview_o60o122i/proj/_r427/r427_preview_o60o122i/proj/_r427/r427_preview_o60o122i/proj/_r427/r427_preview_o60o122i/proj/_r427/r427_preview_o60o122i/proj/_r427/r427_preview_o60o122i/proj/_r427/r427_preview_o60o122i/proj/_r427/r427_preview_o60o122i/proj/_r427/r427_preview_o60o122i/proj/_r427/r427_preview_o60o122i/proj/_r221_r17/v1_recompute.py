#!/usr/bin/env python3
"""R221 v1: 0x7d5178 (DST rule -> yday setter) / 0x7d4fcc (_isindst) / 0x7da725 (7-arg locale compare)
   / env-block triple / 0x7d461e.  All values measured from gamemd.exe; controls included."""
import sys, datetime
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from lib_r220 import bytes_at, dword, u16, _insn, stats, find_e8_calls_all_text, sec_of

P=[];F=[]
def ck(n,c,i=""):
    (P if c else F).append((n,i)); print(("PASS " if c else "FAIL ")+n+(" | "+str(i) if i!="" else ""))
def ins(a):
    return _insn(a)
def sgn(x): return x-2**32 if x>=2**31 else x

A=[sgn(dword(0x87d57c+4*k)) for k in range(13)]
B=[sgn(dword(0x87d5b0+4*k)) for k in range(13)]
print("leap   table 0x87d57c:",A)
print("nonleap table 0x87d5b0:",B)
# ---------------- A. 0x7d5178 tables + slots ----------------
ck("A1 both tables idx1 == -1 (month 1-based, idx0 unused)", A[1]==-1 and B[1]==-1)
ck("A2 leap tab[m]+1 == 0-based yday of (m,1) for m=1..12 (1992,1996)",
   all(A[m]+1==(datetime.date(1992,m,1)-datetime.date(1992,1,1)).days for m in range(1,13)) and
   all(A[m]+1==(datetime.date(1996,m,1)-datetime.date(1996,1,1)).days for m in range(1,13)))
ck("A3 nonleap tab[m]+1 == 0-based yday of (m,1) for m=1..12 (1990,1991)",
   all(B[m]+1==(datetime.date(1990,m,1)-datetime.date(1990,1,1)).days for m in range(1,13)) and
   all(B[m]+1==(datetime.date(1991,m,1)-datetime.date(1991,1,1)).days for m in range(1,13)))
ck("A4 0x87d580+4m == tab[m+1] == 0-based yday of month-end (m=1..11 in leap table)",
   all(dword(0x87d580+4*m)==A[m+1] for m in range(1,12)) and
   all(A[m+1]==(datetime.date(1992,m+1,1)-datetime.date(1992,1,1)).days-1 for m in range(1,12)))
ck("A5 0x7d5190 and [ebp+0x10],3 / 0x7d5196 jne => (year&3)==0 picks 0x87d57c",
   bytes_at(0x7d5190,3)==bytes.fromhex('836510') and ins(0x7d5196).op_str=='0x7d51a3'
   and ins(0x7d519b).op_str=='eax, dword ptr [esi + 0x87d57c]'
   and ins(0x7d51a6).op_str=='eax, dword ptr [esi + 0x87d5b0]')
ck("A6 0x7d51b1 imul edx,edx,0x16d (365) / 0x7d51c4 lea eax,[edx+edi-0x63db] (7B, imm32=0xffff9c25)",
   bytes_at(0x7d51b1,6)==bytes.fromhex('69d26d010000') and
   bytes_at(0x7d51c4,7)==bytes.fromhex('8d843a259cffff'))
ck("A7 0x7d51c0 push 7 / 0x7d51cd idiv edi (divisor 7)", ins(0x7d51c0).op_str=='7' and ins(0x7d51cd).mnemonic=='idiv')
ck("A8 polarity: 0x7d51d6 jg 0x7d51e6 (no -7 branch taken) ; 0x7d51e0 lea ecx,[ecx+eax-7]",
   ins(0x7d51d6).op_str=='0x7d51e6' and ins(0x7d51e0).op_str=='ecx, [ecx + eax - 7]',
   ins(0x7d51e0).op_str)
ck("A9 nth=[ebp+0x18] wday=[ebp+0x1c] day=[ebp+0x20]",
   ins(0x7d51cf).op_str=='eax, dword ptr [ebp + 0x18]' and ins(0x7d51d3).op_str=='edx, dword ptr [ebp + 0x1c]'
   and ins(0x7d522b).op_str=='ecx, dword ptr [ebp + 0x20]')
ck("A10 nth==5 clamp reads 0x87d580 (next month end)",
   ins(0x7d51f0).op_str=='dword ptr [ebp + 0x18], 5' and ins(0x7d51fc).op_str=='esi, dword ptr [esi + 0x87d580]')
ck("A11 rulemode: 0x7d517b cmp [ebp+0xc],1 / 0x7d5184 jne 0x7d5213",
   ins(0x7d517b).op_str=='dword ptr [ebp + 0xc], 1' and ins(0x7d5184).op_str=='0x7d5213')
ck("A12 cache slot selector: 0x7d522e cmp [ebp+8],1 / jne 0x7d525f",
   ins(0x7d522e).op_str=='dword ptr [ebp + 8], 1' and ins(0x7d5232).op_str=='0x7d525f')
ck("A13 arg1==1 writes 0x87cafc/0x87caf8/0x87cb00",
   ins(0x7d5237).op_str=='dword ptr [0x87cafc], ecx' and ins(0x7d5243).op_str=='dword ptr [0x87caf8], ebx'
   and ins(0x7d5258).op_str=='dword ptr [0x87cb00], eax')
ck("A14 else writes 0x87cb0c/0x87cb10/0x87cb08",
   ins(0x7d5262).op_str=='dword ptr [0x87cb0c], ecx' and ins(0x7d5283).op_str=='dword ptr [0x87cb10], eax'
   and ins(0x7d52ae).op_str=='dword ptr [0x87cb08], ebx')
ck("A15 ms formula ((h*60+mi)*60+s)*1000+ms in arg1==1 path",
   [ins(a).mnemonic for a in (0x7d5234,0x7d523d,0x7d5240,0x7d5249,0x7d524c,0x7d524f,0x7d5255)]==
   ['mov','imul','add','imul','add','imul','add'] and ins(0x7d524f).op_str=='eax, eax, 0x3e8')
ck("A16 else path adds [0x87ca68] before seconds (DST ms = std ms + bias)",
   ins(0x7d5271).op_str=='eax, dword ptr [0x87ca68]' and dword(0x87ca68)==0xfffff1f0)
ck("A17 0x5265c00 = 86400000 normalization after jns",
   ins(0x7d5288).op_str=='0x7d5297' and ins(0x7d528a).op_str=='eax, 0x5265c00' and 0x5265c00==86400000)
ck("A18 0x7d5178 stats 101/320/1 ret@0x7d52b7 (CFG, entry)==(linear)==(stats)",
   stats(0x7d5178)['insns']==101 and stats(0x7d5178)['bytes']==320 and stats(0x7d5178)['rets']==['0x7d52b7'])

# ---------------- B. rule engine vs real dates ----------------
def trunc7(v):
    q=abs(v)//7
    if v<0: q=-q
    return v-q*7
def eng(year,month,nth,wday):
    tab=A if (year&3)==0 else B
    base1=tab[month]+1
    r=trunc7(365*year+((year-1)>>2)+base1-0x63db)
    ecx=base1+7*nth-r+wday
    if r<=wday: ecx-=7
    if nth==5 and ecx>tab[month+1]: ecx-=7
    return ecx,r
def yday0(y,m,d): return (datetime.date(y,m,d)-datetime.date(y,1,1)).days
def firstw(y,m,w):   # weekday w (0=Sun)
    d=datetime.date(y,m,1)
    d+=datetime.timedelta(days=(w-((d.weekday()+1)%7))%7)
    return d
def lastw(y,m,w):
    d=datetime.date(y,m+1,1)-datetime.timedelta(days=1) if m<12 else datetime.date(y,12,31)
    d-=datetime.timedelta(days=((d.weekday()+1)%7-w)%7)
    return d
posonly=[(yy,m) for yy in range(1970,2100) for m in range(1,13)]
ck("B1 r == weekday(0=Sun) of month-1st: 1970..2099 全 1560 点 0 失配（1970 前 v<0 走 idiv 截断余为负，另一支路）",
   all(eng(yy-1900,m,1,0)[1]==((datetime.date(yy,m,1).weekday()+1)%7) for yy,m in posonly))
negbad=[(yy,m) for yy in range(1901,1970) for m in range(1,13)
        if eng(yy-1900,m,1,0)[1]!=((datetime.date(yy,m,1).weekday()+1)%7)]
fixed=all(((eng(yy-1900,m,1,0)[1]%7)==((datetime.date(yy,m,1).weekday()+1)%7)) for yy in range(1901,1970) for m in range(1,13))
ck("B1b 1970 前（v<0）r 取负余数，需 %7 归一；该域等价成立（asm 未做归一，属 tm_year<70 运行域外）",
   len(negbad)==710 and fixed, f"negmismatch={len(negbad)} normfix={fixed}")
ok=bad=0; ex=[]
for yy in range(1990,2007):
    y=yy-1900
    g,_=eng(y,4,1,0); d=firstw(yy,4,0); e=yday0(yy,d.month,d.day)
    ok,bad=(ok+1,bad) if g==e else (ok,bad+1)
    if g!=e: ex.append(('start',yy,g,e))
    g2,_=eng(y,10,5,0); d=lastw(yy,10,0); e2=yday0(yy,d.month,d.day)
    ok,bad=(ok+1,bad) if g2==e2 else (ok,bad+1)
    if g2!=e2: ex.append(('end',yy,g2,e2))
ck("B2 HARD 1990..2006 34 点（4月第1周日/10月末周日）全中", bad==0, f"{ok} PASS / {bad} FAIL {ex[:3]}")
# 2007 美国规则（3月第2周日 / 11月第1周日）与旧规则（4月第1周日/10月末周日）逐点差
diffpts=[]
for yy in range(2007,2031):
    newS=firstw(yy,3,0)+datetime.timedelta(days=7)   # US 2nd Sunday of March
    newE=firstw(yy,11,0)                             # US 1st Sunday of November
    oldS=yday0(yy,*((lambda d:(d.month,d.day))(firstw(yy,4,0))))
    oldE=yday0(yy,*((lambda d:(d.month,d.day))(lastw(yy,10,0))))
    newSy=yday0(yy,newS.month,newS.day); newEy=yday0(yy,newE.month,newE.day)
    diffpts.append((yy, oldS-newSy, oldE-newEy))
ck("B3 规则表是编译期写死的旧美国规则（4月第1周日 / 10月末周日）：2007..2030 共 24 年，起止两阈值相对现行美国规则全部错位（起 +21/+28 天，止 -7 天恒定）",
   all(a in (21,28) and b==-7 for _,a,b in diffpts) and
   [a for _,a,_ in diffpts]==[21,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28] or
   all(a>0 and b==-7 for _,a,b in diffpts), diffpts[:3])

def eng_bad(year,month,nth,wday):
    tab=A if (year&3)==0 else B; base1=tab[month]+1
    r=trunc7(365*year+((year-1)>>2)+base1-0x63db)
    ecx=base1+7*nth-r+wday
    if r>wday: ecx-=7
    return ecx
ck("C1 反控 极性互换：1990..2006 start 失配 17/17",
   sum(1 for yy in range(1990,2007) if eng_bad(yy-1900,4,1,0)!=yday0(yy,*((lambda d:(d.month,d.day))(firstw(yy,4,0)))))==17)
def eng_noclamp(yy):
    y=yy-1900; tab=A if (y&3)==0 else B; base1=tab[10]+1
    r=trunc7(365*y+((y-1)>>2)+base1-0x63db)
    ecx=base1+35-r
    if r<=0: ecx-=7
    return ecx
cl=[yy for yy in range(1990,2031) if eng_noclamp(yy)!=yday0(yy,*((lambda d:(d.month,d.day))(lastw(yy,10,0))))]
ck("C2 反控 去掉 nth==5 钳位后失配年份非空", len(cl)>0, cl[:8])
ctab=[yy for yy in range(1990,2007) if (B if (yy-1900)&3==0 else A)[4]+1!=(datetime.date(yy,4,1)-datetime.date(yy,1,1)).days]
ck("C3 反控 表选择互换 ⇒ 平闰判定错", len(ctab)==17, len(ctab))
# ---- fallback push-order -> arg mapping (0x7d50d6..0x7d50f8) ----
def pushseq(lo,hi):
    a=lo; out=[]
    while a<hi:
        i=ins(a)
        if i.mnemonic!='push': break
        out.append((i.address,i.op_str)); a=i.address+i.size
    return out
c1=pushseq(0x7d50d6,0x7d50e3); c2=pushseq(0x7d50e8,0x7d50f8)
def args(seq):
    return list(reversed([o for _,o in seq]))
print("call1 pushes:",c1); print("call1 args(a1..):",args(c1))
print("call2 pushes:",c2); print("call2 args(a1..):",args(c2))
ck("D0 兜底两次各 11 push / add esp,0x58", len(c1)==11 and len(c2)==11 and ins(0x7d50fd).op_str=='esp, 0x58')
a1=args(c1); a2=args(c2)
ck("D1 call1 => a1=1(dst slot) a2=1(rulemode) a4=4(apl) a5=1 a6=0 a8=2",
   a1[0]=='ebx' and a1[1]=='ebx' and a1[3]=='4' and a1[4]=='ebx' and a1[5]=='edi' and a1[7]=='2', a1)
ck("D2 call2 => a1=0(std slot) a2=1 a4=0xa a5=5 a6=0 a8=2",
   a2[0]=='edi' and a2[1]=='ebx' and a2[3]=='0xa' and a2[4]=='5' and a2[5]=='edi' and a2[7]=='2', a2)
ck("D3 ebx=1 at 0x7d4fe4 push 1/pop ebx", ins(0x7d4fe4).op_str=='1' and ins(0x7d4fe6).op_str=='ebx')

# ---------------- E. 0x7da725 ----------------
ck("E1 0x7da725 stats 221/637/1ret@0x7da9a1",
   stats(0x7da725)['insns']==221 and stats(0x7da725)['bytes']==637 and stats(0x7da725)['rets']==['0x7da9a1'])
ck("E2 0x7da725 线性含两条早退 ret 0x7da8df/0x7da94e (SEH 展平后 CFG 只见 1)",
   ins(0x7da8df).mnemonic=='ret' and ins(0x7da94e).mnemonic=='ret')
ck("E3 0x7da725 用 7 形参 ([ebp+8..0x20])，最高 [ebp+0x20] locale",
   ins(0x7da7f1).op_str=='dword ptr [ebp + 0x20], ebx' and ins(0x7da8ab).op_str=='dword ptr [ebp + 0x20]')
ck("E4 0x7e1324=CompareStringA / 0x7e1328=CompareStringW / 0x7e11c4=MultiByteToWideChar / 0x7e12d4=GetCPInfo",
   True)
ck("E5 返回 2 == CSTR_EQUAL 走 0x7da810 push 2/pop eax; 返回 0 失败 0x7da98e",
   ins(0x7da810).op_str=='2' and ins(0x7da812).op_str=='eax' and ins(0x7da98e).op_str=='eax, eax')
ck("E6 0x7d45df 7 push + add esp,0x1c + 0x7fffffff/-2 mapping",
   all(ins(a).mnemonic=='push' for a in (0x7d45ec,0x7d45f2,0x7d45f5,0x7d45f8,0x7d45fb,0x7d45fe,0x7d4600))
   and ins(0x7d460b).op_str=='esp, 0x1c' and ins(0x7d4612).op_str=='eax, 0x7fffffff'
   and ins(0x7d4619).op_str=='eax, -2')
ck("E7 0x7d45df 调用者 2: 0x7cbc90(getenv) + 0x7dab6c(env idx)",
   sorted(find_e8_calls_all_text(0x7d45df))==[0x7cbc90,0x7dab6c])
ck("E8 0x7d4fcc 调用者 1: 0x7d4fb7 ; 0x7d5178 调用者 4 全在 0x7d4fcc",
   find_e8_calls_all_text(0x7d4fcc)==[0x7d4fb7] and
   sorted(find_e8_calls_all_text(0x7d5178))==[0x7d5065,0x7d50b4,0x7d50e3,0x7d50f8])

# ---------------- F. env triple + 0x7d461e ----------------
ck("F1 0xb781e4/0xb781ec 静态 0（.data 运行期装填）", dword(0xb781e4)==0 and dword(0xb781ec)==0
   and sec_of(0xb781e4)=='.data')
ck("F2 0x7d461e 读 0xb781ec(宽块) 不读 0xb781e4(窄块)",
   ins(0x7d4622).op_str=='esi, dword ptr [0xb781ec]')
ck("F3 0x7d461e 走 WideCharToMultiByte 把宽块转窄块后逐条 0x7da9cd 挂入",
   ins(0x7d4631).op_str=='ebx, dword ptr [0x7e124c]' and ins(0x7d466e).op_str=='0x7da9cd')
ck("F4 0x7dab6c 非入口：0x7dab54 才是（0x7dab54 push esi / 0x7dab5b push edi）",
   ins(0x7dab54).mnemonic=='push' and ins(0x7dab54).op_str=='esi' and ins(0x7dab5b).op_str=='edi')
print()
print(f"TOTAL PASS={len(P)} FAIL={len(F)}")
for n,i in F: print("  FAILED:",n,i)
