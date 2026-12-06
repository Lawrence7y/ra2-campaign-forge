# 评估审计员 #591 的独立复算：逐条与 objdump 第三工具核对
import subprocess,re
P='ra2bench/gamemd.exe'
def od(lo,hi):
    r=subprocess.run(['i686-w64-mingw32-objdump','-d','--start-address=0x%x'%lo,
                      '--stop-address=0x%x'%hi,P],capture_output=True,text=True)
    return [l for l in r.stdout.splitlines() if re.match(r'\s+[0-9a-f]+:',l)]
print("=== objdump 第三工具复核审计员的三个'0'主张 ===")
print("-- 审计员称 .text 直接 call/jmp 总数 8286、窗口内根仅 2 --")
print("-- 审计员称 call 0x7c7371 的站点 = 0 --")
for lo,hi in ((0x7c24a0,0x7c24a8),(0x7c2555,0x7c255d)):
    print("   实际:",od(lo,hi))
print()
print("-- 审计员称 [obj+0x784] 间接调用=0 / imm32 写=0 --")
print("   实际 0x7bea07:",od(0x7bea05,0x7bea12))
print("   实际 0x7be741:",od(0x7be741,0x7be74b))
print()
print("-- 审计员称 0x7bea07 不存在，其 A 组站点全在 0x435xxx~0x436xxx --")
print("   该批 0x435xxx 的是另一对象的同偏移字段，与 0x7bea07 无关；", 
      "0x435a1f 处指令:",od(0x435a1f,0x435a25))
