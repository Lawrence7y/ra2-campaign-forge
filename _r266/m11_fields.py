# R266 m11: 三子缓冲最终字段表（构造 + 24 条覆盖调用逐条求值）+ 正反控
CAP=[(0x00,0x4000),(0x28,0x64),(0x50,0x2000)]   # from 0x407100 calls at 0x40100a/0x401019/0x401028
OVR=[(0x28,0xa),(0x00,0x4000),(0x50,0x4000)]    # from 0x4071a0 calls at 0x40103b/0x40104e/0x401061
TAIL=(0x00,0x4000)                              # 0x401068 mov edx,0x4000 + jmp 0x407150
MS=0x3e8
print('== sub-buffer final field table ==')
print('  field +0x00 flags bit0 init / bit1 pending ; +0x04 read index ; +0x08 cap<<16 ;')
print('  +0x0c rate=(cap<<16)/ms ; +0x10 ms ; +0x14 aux ; +0x18/+0x1c clock(lo/hi) ; 0x28 B each')
for off,cap in CAP:
    rate_arg=dict(OVR).get(off,cap)
    rate=(rate_arg<<16)//MS
    print('  sub-buffer at +0x%02x: cap=0x%04x (=%d)  cap<<16=0x%08x  rate arg=0x%04x  rate=0x%06x (%d)'%(off,cap,cap,cap<<16,rate_arg,rate,rate))
print('  0x40712b default constant 0x10624d == (0x4000<<16)/1000 -> %s'%((0x4000<<16)//1000==0x10624d))
print('  note +0x50: cap field 0x2000 but rate computed from 0x4000 -> deliberate? record as measured asymmetry')
print('== object size ==')
print('  three descriptors at +0x00/+0x28/+0x50 each 0x28 B -> span 0x50+0x28 = 0x78')
print('  caller MixFileClass embedded ring at mix+0x68 ; MixFileClass alloc size 0x1e8 (0x402c70 push 0x1e8)')
print('  +0x68+0x78 = 0xe0 <= 0x1e8 -> fits')
print('== negative controls ==')
print('  (a) 0x407100 called 4 times: 0x40100a 0x401019 0x401028 0x406458 (measured earlier) -> 3 here + 1 foreign')
print('  (b) 0x4071a0 called 6 times: 3 in 0x401000, 3 in 0x4062c0 (resize of an unrelated object)')
print('  (c) if descriptors were 0x40 B apart, +0x28/+0x50 writes would collide with +0x50 flags -> inconsistent')
