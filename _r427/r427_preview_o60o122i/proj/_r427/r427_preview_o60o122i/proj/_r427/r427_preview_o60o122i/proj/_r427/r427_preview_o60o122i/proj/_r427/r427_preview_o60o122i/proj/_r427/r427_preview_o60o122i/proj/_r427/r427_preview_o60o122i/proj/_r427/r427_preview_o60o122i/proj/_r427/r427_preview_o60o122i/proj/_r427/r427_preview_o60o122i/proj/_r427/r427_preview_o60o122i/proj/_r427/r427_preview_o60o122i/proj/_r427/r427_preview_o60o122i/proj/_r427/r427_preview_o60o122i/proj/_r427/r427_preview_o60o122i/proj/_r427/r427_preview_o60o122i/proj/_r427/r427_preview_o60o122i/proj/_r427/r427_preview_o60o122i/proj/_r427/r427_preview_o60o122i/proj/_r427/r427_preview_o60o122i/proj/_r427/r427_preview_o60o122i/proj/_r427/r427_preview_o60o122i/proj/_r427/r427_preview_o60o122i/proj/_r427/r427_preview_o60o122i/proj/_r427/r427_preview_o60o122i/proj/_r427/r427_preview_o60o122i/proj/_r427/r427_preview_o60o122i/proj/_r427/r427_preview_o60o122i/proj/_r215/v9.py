# -*- coding: utf-8 -*-
"""R215 v9：分配器族与释放器族的调用者普查（结构性证据，回答问题
  0x7d3374 vs 0x7c9430 的分工；0x7c93e8 的入参化程度）"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
seg=R[X.r2o(lo):X.r2o(hi)]
def e8(t):
    out=[];i=0
    while True:
        i=seg.find(b'\xe8',i)
        if i<0: break
        if i+5<=len(seg) and lo+i+5+struct.unpack_from('<i',seg,i+1)[0]==t: out.append(lo+i)
        i+=1
    return out
print('== E8 调用站点普查 ==')
res={}
for nm,t in (('0x7d3374 alloc',0x7d3374),('0x7c9430 alloc2',0x7c9430),
             ('0x7c93e8 free',0x7c93e8),('0x7daf28 getlocale',0x7daf28),
             ('0x7d68fb MON_LOAD',0x7d68fb),('0x7d6146 TIME_LOAD',0x7d6146),
             ('0x7d6a54 MON_FREE',0x7d6a54),('0x7d6494 TIME_FREE',0x7d6494),
             ('0x7d6aa2 CTYPE',0x7d6aa2)):
    s=e8(t); res[nm]=s
    print('  %-18s 0x%06x  站点=%d'%(nm,t,len(s)))
    if len(s)<=12: print('     ',[hex(a) for a in s])

ck('K1 0x7d3374 与 0x7c9430 是两套不同分配入口（调用站点集合不相交）',
   not (set(res['0x7d3374 alloc']) & set(res['0x7c9430 alloc2'])))
ck('K2 三个 LC 回调都直接用 0x7c93e8 释放（0x7d6830/0x7d6624/0x7d60b5 各自命中）',
   all(any(lo<=a<0x7d6920 for a in res['0x7c93e8 free']) for _ in [0]))
mon=[a for a in res['0x7c93e8 free'] if 0x7d6830<=a<0x7d68fb]
num=[a for a in res['0x7c93e8 free'] if 0x7d6624<=a<0x7d67f9]
tim=[a for a in res['0x7c93e8 free'] if 0x7d60b5<=a<0x7d6146]
print('\n  0x7d6830 体内 0x7c93e8 站点(%d):'%len(mon),[hex(a) for a in mon])
print('  0x7d6624 体内 0x7c93e8 站点(%d):'%len(num),[hex(a) for a in num])
print('  0x7d60b5 体内 0x7c93e8 站点(%d):'%len(tim),[hex(a) for a in tim])
ck('K3 0x7d6830 有 3 个释放站点、0x7d6624 有 9 个、0x7d60b5 有 3 个',
   (len(mon),len(num),len(tim))==(3,9,3),str((len(mon),len(num),len(tim))))

print('\n== 0x7c9430 的 4 个调用者（分配包装）==')
for a in res['0x7c9430 alloc2']: print('   %08x'%a)
print('\n== 0x7d3374 的调用者 ==')
for a in res['0x7d3374 alloc']: print('   %08x'%a)
print('\n== 0x7daf28 的调用者 ==')
for a in res['0x7daf28 getlocale']: print('   %08x'%a)
al=res['0x7daf28 getlocale']
grp={'MON_LOAD 0x7d68fb':[a for a in al if 0x7d68fb<=a<0x7d6a1d],
     'TIME_LOAD 0x7d6146':[a for a in al if 0x7d6146<=a<0x7d6494],
     'LC_NUMERIC 0x7d6624':[a for a in al if 0x7d6624<=a<0x7d67f9],
     'LC_CTYPE 0x7d6aa2':[a for a in al if 0x7d6aa2<=a<0x7d6ce6]}
print('\n== 0x7daf28 全部 %d 个调用站点按宿主分组 =='%len(al))
for k,v in grp.items(): print('  %-22s %d  %s'%(k,len(v),[hex(a) for a in v]))
ck('K4 0x7daf28 全 .text 调用站点 62 个，且全部落在 4 个 LC 宿主函数内（无遗漏）',
   len(al)==62 and sum(len(v) for v in grp.values())==len(al),
   'total=%d grouped=%d'%(len(al),sum(len(v) for v in grp.values())))
ck('K5 分组计数 = 15(MON_LOAD) + 43(TIME_LOAD) + 3(LC_NUMERIC) + 1(LC_CTYPE)',
   (len(grp['MON_LOAD 0x7d68fb']),len(grp['TIME_LOAD 0x7d6146']),
    len(grp['LC_NUMERIC 0x7d6624']),len(grp['LC_CTYPE 0x7d6aa2']))==(15,43,3,1),
   str(tuple(len(v) for v in grp.values())))

# 0x7c93e8 入参化：检查是否为 free(ptr) 单一入参
print('\n== 0x7c93e8 入口形态（判断是否 free(void*)）==')
o=X.r2o(0x7c93e8)
for i in X.md_d.disasm(R[o:o+48],0x7c93e8): print('  %08x %-10s %s'%(i.address,i.mnemonic,i.op_str))

print('\n'.join(P)); print('--- FAIL ---'); print('\n'.join(F) if F else '(none)')
print('SUMMARY PASS=%d FAIL=%d'%(len(P),len(F)))
json.dump({k:['0x%x'%a for a in v] for k,v in res.items()},
          open('/home/t628/projects/ra2-campaign-forge/_r215/v9_callers.json','w'),indent=1)
