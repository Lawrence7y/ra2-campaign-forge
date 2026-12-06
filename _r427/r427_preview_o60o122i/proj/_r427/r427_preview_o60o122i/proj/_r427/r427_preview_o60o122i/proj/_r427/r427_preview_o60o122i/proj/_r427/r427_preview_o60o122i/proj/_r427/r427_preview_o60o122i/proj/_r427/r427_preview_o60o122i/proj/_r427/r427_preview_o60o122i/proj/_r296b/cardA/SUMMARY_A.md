Card A provenance summary

TSV row count 1392706 sha256 match: True; PE sha256 match: True; image base match: True

Site 0x7c9473 compares esi; nearest definer 0x7c946f: mov esi, dword ptr [esp + 8], row distance 1, rows between 0, source kind stack slot
Site 0x7c9473 writes to esi inside the 64-row window: 6
Site 0x7c9473 compare raw 3b3584c58700; first conditional jump ja 0x7c949d at 0x7c947a

Site 0x7d0f9a compares esi; nearest definer 0x7d0f60: mov esi, dword ptr [ebp + 0xc], row distance 20, rows between 19, source kind stack slot
Site 0x7d0f9a writes to esi inside the 64-row window: 2
Site 0x7d0f9a compare raw 3b3584c58700; first conditional jump ja 0x7d0fe4 at 0x7d0fa0

Site 0x7d339b compares ebx; nearest definer 0x7d3383: mov ebx, esi, row distance 11, rows between 10, source kind register
Site 0x7d339b writes to ebx inside the 64-row window: 6
Site 0x7d339b compare raw 3b1d84c58700; first conditional jump ja 0x7d33c0 at 0x7d33a1

Positive control: PASS
TSV negative control (fabricated 0x7c9474 zero hits): PASS
PE negative control (misaligned reads differ from aligned compares): PASS
Verdict: H1 (distinct defining expressions)

