R300a Card A summary

Verdict: H1

Distinguishing observation: PE vtable 16-byte blocks differ at 0x7e5b88 and 0x7e5ba0, their first four decoded dword slots differ, and the two matched writer bodies carry different immediate constants. This rejects the shared-dump H2 reading.

Function-body comparison
Entry 0x00499cc0: rows=12, contiguous=no, end_ret_4=yes, bytes=8a442404568bf1a801c706885b7e00740956e866ee320083c4048bc65ec20400.
  row addr=0x00499cc0 bytes=8a442404 mov al, byte ptr [esp + 4].
  row addr=0x00499cc4 bytes=56 push esi.
  row addr=0x00499cc5 bytes=8bf1 mov esi, ecx.
  row addr=0x00499cc7 bytes=a801 test al, 1.
  row addr=0x00499cc9 bytes=c706885b7e00 mov dword ptr [esi], 0x7e5b88.
  row addr=0x00499ccf bytes=7409 je 0x499cda.
  row addr=0x00499cd1 bytes=56 push esi.
  row addr=0x00499cd2 bytes=e866ee3200 call 0x7c8b3d.
  row addr=0x00499cd7 bytes=83c404 add esp, 4.
  row addr=0x00499cda bytes=8bc6 mov eax, esi.
  row addr=0x00499cdc bytes=5e pop esi.
  row addr=0x00499cdd bytes=c20400 ret 4.
Entry 0x00499da0: rows=12, contiguous=no, end_ret_4=yes, bytes=8a442404568bf1a801c706a05b7e00740956e886ed320083c4048bc65ec20400.
  row addr=0x00499da0 bytes=8a442404 mov al, byte ptr [esp + 4].
  row addr=0x00499da4 bytes=56 push esi.
  row addr=0x00499da5 bytes=8bf1 mov esi, ecx.
  row addr=0x00499da7 bytes=a801 test al, 1.
  row addr=0x00499da9 bytes=c706a05b7e00 mov dword ptr [esi], 0x7e5ba0.
  row addr=0x00499daf bytes=7409 je 0x499dba.
  row addr=0x00499db1 bytes=56 push esi.
  row addr=0x00499db2 bytes=e886ed3200 call 0x7c8b3d.
  row addr=0x00499db7 bytes=83c404 add esp, 4.
  row addr=0x00499dba bytes=8bc6 mov eax, esi.
  row addr=0x00499dbc bytes=5e pop esi.
  row addr=0x00499dbd bytes=c20400 ret 4.
Body bytes differ: yes. Shape except vtable token same: no.

Immediate-reference counts
Operand token 0x007e5b88: total=58, call_jmp_rows=0, counts=mov=58.
Operand token 0x007e5ba0: total=52, call_jmp_rows=0, counts=mov=52.
Direct call/jmp references to entries: 0x00499cc0=0, 0x00499da0=0.

PE anchors
0x00499cc9 section=.text file_offset=0x99cc9 bytes=c706885b7e00740956e866ee320083c4.
0x00499cca section=.text file_offset=0x99cca bytes=06885b7e00740956e866ee320083c404.
0x00499da9 section=.text file_offset=0x99da9 bytes=c706a05b7e00740956e886ed320083c4.
0x00499daa section=.text file_offset=0x99daa bytes=06a05b7e00740956e886ed320083c404.
0x007e5b88 section=.rdata file_offset=0x3e5b88 bytes=c09c490050914c0050914c0050914c00.
0x007e5b89 section=.rdata file_offset=0x3e5b89 bytes=9c490050914c0050914c0050914c0050.
0x007e5ba0 section=.rdata file_offset=0x3e5ba0 bytes=a09d490050914c0050914c0000000000.
0x007e5ba1 section=.rdata file_offset=0x3e5ba1 bytes=9d490050914c0050914c000000000000.

Vtable slot dumps
0x007e5b88 words=0x00499cc0, 0x004c9150, 0x004c9150, 0x004c9150.
0x007e5ba0 words=0x00499da0, 0x004c9150, 0x004c9150, 0x00000000.

Controls
Positive body_0x499cc0_ends_ret_4: yes.
Positive body_0x499da0_ends_ret_4: yes.
Positive pe_sha256_matches_expected: yes.
Positive pe_writer_0x499cc9_matches_tsv: no.
Positive pe_writer_0x499da9_matches_tsv: no.
Positive tsv_rows_match_expected: yes.
Positive tsv_sha256_matches_expected: yes.
Positive writer_row_0x499cc9_exact: yes.
Positive writer_row_0x499da9_exact: yes.
Negative pe_0x499cc9_plus1_differs: yes.
Negative pe_0x499da9_plus1_differs: yes.
Negative pe_0x7e5b88_plus1_differs: yes.
Negative pe_0x7e5ba0_plus1_differs: yes.
Negative vtable_16_byte_blocks_differ: yes.

Hashes and counts
TSV sha256 expected=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e actual=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e.
TSV rows expected=1392706 actual=1392706 malformed=0.
PE sha256 expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 actual=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
Result text body sha256=abe7a5139bb5769b7662afded3e9764047f89c599491fb51c53136d099444425.
Result file sha256=9641224cd5e7e967e53ac007145f81183ecda0f8af6de9c82080cf72de7299e9.

Turn budget: requested=80, actual=19.

Scope: static TSV and bounded PE bytes only. No runtime object identity, allocation result, or dynamic landing point is inferred.
