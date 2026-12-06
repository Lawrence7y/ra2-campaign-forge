# S476-R476-A cardA summary (GetLastError IAT slot 0x7E1200)

## Identity (independently recomputed)
- EXE: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- length `4825360` (match=True); SHA-256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (match=True)
- ImageBase `0x400000`; .text VA `0x401000` raw `0x1000` size `0x3E0000`; .rdata VA `0x7E1000` raw `0x3E1000` size `0x31000`

## Slot identity (manual + pefile)
- KERNEL32.dll descriptor index `1` of `16`; OFT `0x793150`, FT `0x3E10D0`
- GetLastError idx `76`, hint `0x11A`, hintname RVA `0x794320`, raw name bytes `1a014765744c6173744572726f7200`
- REAL slot = ImageBase + FT + 4*idx = `0x7E1200` (card match=True); IAT raw dword `0x40F868`
- rejected wrong basis `0xBE10D0 + 4*idx = 0xBE1200`; pefile GetLastError count=1 address=0x7E1200

## Anchor counts
- real `ff1500127e00`: **71** hit(s) 0x407642, 0x40955E, 0x479ADB, 0x479B36, 0x479B7B, 0x479C72, 0x479CB8, 0x479CF8, 0x479D2E, 0x47A160, 0x47A51A, 0x47A53C, 0x47A5E6, 0x47A678, 0x47A784, 0x47A98F, 0x48DDAC, 0x48DDF7, 0x49F5E1, 0x4A817C, 0x4C896C, 0x4CB51D, 0x4CB550, 0x527BD7, 0x53DF5D, 0x64DF22, 0x651764, 0x65CA29, 0x65CC81, 0x65CCC2, 0x65CD86, 0x65CF9A, 0x65CFE3, 0x65D03F, 0x65D0B8, 0x65D102, 0x65D1D7, 0x65D382, 0x65D3C9, 0x663FFA, 0x664674, 0x6BBE6A, 0x6BBF66, 0x77474F, 0x77482F, 0x77492C, 0x7749EC, 0x774AEA, 0x774C1E, 0x774C9A, 0x7750C0, 0x775213, 0x7753E2, 0x7B8598, 0x7CC37A, 0x7CC59A, 0x7CD439, 0x7D08C8, 0x7D0998, 0x7D0ECE, 0x7D0EFB, 0x7D140D, 0x7D2B15, 0x7D3122, 0x7D494C, 0x7D53D1, 0x7D5609, 0x7D76D4, 0x7D9630, 0x7DAD67, 0x7DAF64
- controls: wrong+1=0 wrong+2=0 lastbyte01=0 deadbeef=0 ; positive HeapFree=4

## Per-hit call graph
- hit1 VA `0x407642`: entry=NOT FOUND, first-ret=0x40767D, first-EAX-writeback=stack via push eax @0x407648
- hit2 VA `0x40955E`: entry=NOT FOUND, first-ret=0x40958D, first-EAX-writeback=stack via push eax @0x409564
- hit3 VA `0x479ADB`: entry=NOT FOUND, first-ret=0x479AF2, first-EAX-writeback=stack via push eax @0x479AE1
- hit4 VA `0x479B36`: entry=NOT FOUND, first-ret=0x479B4D, first-EAX-writeback=stack via push eax @0x479B3C
- hit5 VA `0x479B7B`: entry=NOT FOUND, first-ret=0x479B92, first-EAX-writeback=stack via push eax @0x479B81
- hit6 VA `0x479C72`: entry=NOT FOUND, first-ret=0x479D5B, first-EAX-writeback=stack via push eax @0x479C78
- hit7 VA `0x479CB8`: entry=NOT FOUND, first-ret=0x479D5B, first-EAX-writeback=stack via push eax @0x479CBE
- hit8 VA `0x479CF8`: entry=NOT FOUND, first-ret=0x479D5B, first-EAX-writeback=stack via push eax @0x479CFE
- hit9 VA `0x479D2E`: entry=NOT FOUND, first-ret=0x479D5B, first-EAX-writeback=stack via push eax @0x479D34
- hit10 VA `0x47A160`: entry=NOT FOUND, first-ret=0x47A1A8, first-EAX-writeback=stack via push eax @0x47A166
- hit11 VA `0x47A51A`: entry=NOT FOUND, first-ret=0x47A537, first-EAX-writeback=stack via push eax @0x47A520
- hit12 VA `0x47A53C`: entry=NOT FOUND, first-ret=0x47A55B, first-EAX-writeback=stack via push eax @0x47A542
- hit13 VA `0x47A5E6`: entry=NOT FOUND, first-ret=0x47A5FF, first-EAX-writeback=stack via push eax @0x47A5EC
- hit14 VA `0x47A678`: entry=NOT FOUND, first-ret=0x47A691, first-EAX-writeback=stack via push eax @0x47A67E
- hit15 VA `0x47A784`: entry=NOT FOUND, first-ret=0x47A83B, first-EAX-writeback=stack via push eax @0x47A78A
- hit16 VA `0x47A98F`: entry=NOT FOUND, first-ret=0x47A9BE, first-EAX-writeback=stack via push eax @0x47A995
- hit17 VA `0x48DDAC`: entry=NOT FOUND, first-ret=0x48DDF4, first-EAX-writeback=stack via push eax @0x48DDB2
- hit18 VA `0x48DDF7`: entry=NOT FOUND, first-ret=0x48DE64, first-EAX-writeback=stack via push eax @0x48DDFD
- hit19 VA `0x49F5E1`: entry=NOT FOUND, first-ret=0x49F61A, first-EAX-writeback=stack via push eax @0x49F607
- hit20 VA `0x4A817C`: entry=NOT FOUND, first-ret=0x4A8257, first-EAX-writeback=stack via push eax @0x4A8195
- hit21 VA `0x4C896C`: entry=NOT FOUND, first-ret=NOT FOUND, first-EAX-writeback=stack via push eax @0x4C8972
- hit22 VA `0x4CB51D`: entry=NOT FOUND, first-ret=0x4CB538, first-EAX-writeback=stack via push eax @0x4CB523
- hit23 VA `0x4CB550`: entry=NOT FOUND, first-ret=0x4CB57C, first-EAX-writeback=stack via push eax @0x4CB556
- hit24 VA `0x527BD7`: entry=NOT FOUND, first-ret=0x527C0B, first-EAX-writeback=stack via push eax @0x527BFB
- hit25 VA `0x53DF5D`: entry=NOT FOUND, first-ret=0x53DF93, first-EAX-writeback=stack via push eax @0x53DF63
- hit26 VA `0x64DF22`: entry=0x64DEA0, first-ret=0x64DF3D, first-EAX-writeback=stack via push eax @0x64DF28
- hit27 VA `0x651764`: entry=NOT FOUND, first-ret=0x651781, first-EAX-writeback=stack via push eax @0x65176A
- hit28 VA `0x65CA29`: entry=NOT FOUND, first-ret=0x65CA66, first-EAX-writeback=stack via push eax @0x65CA2F
- hit29 VA `0x65CC81`: entry=NOT FOUND, first-ret=0x65CC98, first-EAX-writeback=stack via push eax @0x65CC87
- hit30 VA `0x65CCC2`: entry=NOT FOUND, first-ret=0x65CCD7, first-EAX-writeback=stack via push eax @0x65CCC8
- hit31 VA `0x65CD86`: entry=NOT FOUND, first-ret=0x65CDCB, first-EAX-writeback=stack via push eax @0x65CD8C
- hit32 VA `0x65CF9A`: entry=NOT FOUND, first-ret=0x65D024, first-EAX-writeback=stack via push eax @0x65CFA0
- hit33 VA `0x65CFE3`: entry=NOT FOUND, first-ret=0x65D024, first-EAX-writeback=stack via push eax @0x65CFE9
- hit34 VA `0x65D03F`: entry=NOT FOUND, first-ret=0x65D054, first-EAX-writeback=stack via push eax @0x65D045
- hit35 VA `0x65D0B8`: entry=NOT FOUND, first-ret=0x65D0C8, first-EAX-writeback=stack via push eax @0x65D0BE
- hit36 VA `0x65D102`: entry=NOT FOUND, first-ret=0x65D11B, first-EAX-writeback=stack via push eax @0x65D108
- hit37 VA `0x65D1D7`: entry=NOT FOUND, first-ret=0x65D1E7, first-EAX-writeback=stack via push eax @0x65D1DD
- hit38 VA `0x65D382`: entry=NOT FOUND, first-ret=0x65D392, first-EAX-writeback=stack via push eax @0x65D388
- hit39 VA `0x65D3C9`: entry=NOT FOUND, first-ret=0x65D419, first-EAX-writeback=stack via push eax @0x65D3CF
- hit40 VA `0x663FFA`: entry=NOT FOUND, first-ret=0x66401C, first-EAX-writeback=stack via push eax @0x664000
- hit41 VA `0x664674`: entry=NOT FOUND, first-ret=0x66468F, first-EAX-writeback=stack via push eax @0x66467A
- hit42 VA `0x6BBE6A`: entry=NOT FOUND, first-ret=0x6BBED3, first-EAX-writeback=mov @0x6BBE84 : mov esi, eax (dest=esi)
- hit43 VA `0x6BBF66`: entry=NOT FOUND, first-ret=NOT FOUND, first-EAX-writeback=stack via push eax @0x6BBFD9
- hit44 VA `0x77474F`: entry=NOT FOUND, first-ret=0x7747B2, first-EAX-writeback=stack via push eax @0x774755
- hit45 VA `0x77482F`: entry=NOT FOUND, first-ret=0x774899, first-EAX-writeback=stack via push eax @0x774835
- hit46 VA `0x77492C`: entry=NOT FOUND, first-ret=0x774940, first-EAX-writeback=stack via push eax @0x774932
- hit47 VA `0x7749EC`: entry=NOT FOUND, first-ret=0x774A02, first-EAX-writeback=stack via push eax @0x774A26
- hit48 VA `0x774AEA`: entry=NOT FOUND, first-ret=0x774B0D, first-EAX-writeback=sub @0x774B46 : sub ebx, eax (dest=ebx)
- hit49 VA `0x774C1E`: entry=NOT FOUND, first-ret=0x774C64, first-EAX-writeback=sub @0x774C49 : sub esi, eax (dest=esi)
- hit50 VA `0x774C9A`: entry=NOT FOUND, first-ret=0x774CAD, first-EAX-writeback=mov @0x774CEC : mov dword ptr [esp + 0x14], eax (dest=[esp+0x14])
- hit51 VA `0x7750C0`: entry=NOT FOUND, first-ret=0x7750DF, first-EAX-writeback=mov @0x77514D : mov ecx, eax (dest=ecx)
- hit52 VA `0x775213`: entry=NOT FOUND, first-ret=0x775437, first-EAX-writeback=sub @0x775266 : sub esi, eax (dest=esi)
- hit53 VA `0x7753E2`: entry=NOT FOUND, first-ret=0x775437, first-EAX-writeback=mov @0x77541D : mov dword ptr [esp + 0x10], eax (dest=[esp+0x10])
- hit54 VA `0x7B8598`: entry=NOT FOUND, first-ret=0x7B8605, first-EAX-writeback=stack via push eax @0x7B859E
- hit55 VA `0x7CC37A`: entry=0x7CC309, first-ret=0x7CC408, first-EAX-writeback=stack via push eax @0x7CC3C5
- hit56 VA `0x7CC59A`: entry=0x7CC4A4, first-ret=0x7CC652, first-EAX-writeback=stack via push eax @0x7CC5B1
- hit57 VA `0x7CD439`: entry=0x7CD2CB, first-ret=0x7CD451, first-EAX-writeback=stack via push eax @0x7CD447
- hit58 VA `0x7D08C8`: entry=0x7D0844, first-ret=0x7D0A1C, first-EAX-writeback=stack via push eax @0x7D08F2
- hit59 VA `0x7D0998`: entry=0x7D0844, first-ret=0x7D0A1C, first-EAX-writeback=add @0x7D0A6B : add ecx, eax (dest=ecx)
- hit60 VA `0x7D0ECE`: entry=0x7D0DBA, first-ret=0x7D0F44, first-EAX-writeback=mov @0x7D0ED4 : mov dword ptr [ebp + 8], eax (dest=[ebp+0x8])
- hit61 VA `0x7D0EFB`: entry=0x7D0DBA, first-ret=0x7D0F44, first-EAX-writeback=mov @0x7D0F01 : mov dword ptr [ebp + 8], eax (dest=[ebp+0x8])
- hit62 VA `0x7D140D`: entry=0x7D1311, first-ret=0x7D1471, first-EAX-writeback=mov @0x7D1419 : mov edi, eax (dest=edi)
- hit63 VA `0x7D2B15`: entry=0x7D29B2, first-ret=0x7D2B53, first-EAX-writeback=mov @0x7D2B1B : mov edi, eax (dest=edi)
- hit64 VA `0x7D3122`: entry=0x7D2FC8, first-ret=0x7D3163, first-EAX-writeback=mov @0x7D3128 : mov esi, eax (dest=esi)
- hit65 VA `0x7D494C`: entry=0x7D482C, first-ret=0x7D4974, first-EAX-writeback=mov @0x7D4952 : mov esi, eax (dest=esi)
- hit66 VA `0x7D53D1`: entry=0x7D5178, first-ret=0x7D53E1, first-EAX-writeback=stack via push eax @0x7D53D7
- hit67 VA `0x7D5609`: entry=0x7D544A, first-ret=0x7D5718, first-EAX-writeback=stack via push eax @0x7D560F
- hit68 VA `0x7D76D4`: entry=0x7D7491, first-ret=0x7D770F, first-EAX-writeback=stack via push eax @0x7D76E2
- hit69 VA `0x7D9630`: entry=0x7D9601, first-ret=0x7D96A7, first-EAX-writeback=stack via push eax @0x7D9636
- hit70 VA `0x7DAD67`: entry=0x7DAC6C, first-ret=0x7DAD90, first-EAX-writeback=mov @0x7DAD6D : mov edi, eax (dest=edi)
- hit71 VA `0x7DAF64`: entry=0x7DAF28, first-ret=0x7DAFD4, first-EAX-writeback=mov @0x7DAF7D : mov esi, eax (dest=esi)
- E8 rel32 total=77929 over 62 chunks (<=64KB); inbound xrefs to entries: 0x64DEA0:2, 0x7CC309:1, 0x7CC4A4:1, 0x7CD2CB:2, 0x7D0844:2, 0x7D0DBA:2, 0x7D1311:49, 0x7D29B2:1, 0x7D2FC8:4, 0x7D482C:0, 0x7D5178:4, 0x7D544A:4, 0x7D7491:0, 0x7D9601:0, 0x7DAC6C:2, 0x7DAF28:62

## Verdict
- **H2** — multiple distinct function entries AND distinct first EAX write-back classes
- statically undecidable: runtime GetLastError numeric value; runtime object-identity of write-back domains; runtime IAT rebinding/hooks; optimizer-generated prologues.

## Round accounting
- card-self-reported rounds: see dispatch record; re-tool authoritative rounds: not available to this executor.
- background processes started by this card: none (foreground `timeout` run only); orphan processes at close: none.
