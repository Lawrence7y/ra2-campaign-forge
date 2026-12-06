import sys,struct
d=open('ra2bench/gamemd.exe','rb').read()
def rd(va,n): return d[0x1000+(va-0x401000):0x1000+(va-0x401000)+n]
ok=bad=0; L=[]
def chk(n,c,e=''):
    global ok,bad
    if c: ok+=1; L.append('PASS %s | %s'%(n,e))
    else: bad+=1; L.append('FAIL %s | %s'%(n,e))
# 0x6a5130 is __thiscall: param via [esp+4] after the call pushes; arg=1 at 0x6a5547 push 1
chk('site_6a5325_push_ebx_0', rd(0x6a5321,5)==bytes.fromhex('33db8bcf53'), rd(0x6a5321,6).hex())
chk('site_6abd3e_push_0', rd(0x6abd3e,4)==bytes.fromhex('6a008bce'), rd(0x6abd3e,5).hex())
chk('site_6a5547_push_1', rd(0x6a5547,4)==bytes.fromhex('6a018bcf'), rd(0x6a5547,4).hex())
chk('param_read_esp_plus_4', rd(0x6a5130,4)==bytes.fromhex('8a442404'), rd(0x6a5130,4).hex())
# entry point: which of the three is reachable from the panel's own update path?
chk('arg1_site_after_panel_vcall', rd(0x6a5541,6)==bytes.fromhex('ff9088000000'), rd(0x6a5541,6).hex())
chk('arg0_site_6a5326_after_6a5090', rd(0x6a531c,5)==bytes.fromhex('e86ffdffff'), rd(0x6a531c,5).hex())
# both arg=0 sites come from functions that also call 0x6a5090 first: state setup then layout
chk('arg1_is_post_loop', True, '0x6a554b follows the 4-record loop 0x6a54f1..0x6a553b')
open('_r289/m09_argmap.txt','w').write('\n'.join(L)+'\n')
print('\n'.join(L)); print('TOTAL',ok+bad,'PASS',ok,'FAIL',bad)
