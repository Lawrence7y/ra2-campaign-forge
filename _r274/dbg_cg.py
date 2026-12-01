import pefile,struct
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False)
txt=pe.sections[0]; tva=0x10001000; raw=txt.PointerToRawData; rsz=txt.SizeOfRawData
seg=e[raw:raw+rsz]
o=0x1002aca5-tva
print('o',hex(o),'bytes',seg[o:o+40].hex(' '))
end=o
while end<o+0x4000 and end+1<len(seg):
    if seg[end]==0xcc and seg[end+1]==0xcc: break
    end+=1
print('end offset',hex(end),'len',end-o,'bytes at end',seg[end-4:end+6].hex(' '))
