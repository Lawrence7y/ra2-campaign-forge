S361 R361 Card A summary

Verdict: H2
Reason: all five vfunc words match, but metadata is shifted or partial
Conventional layout confirmed for this concrete class: False
Requested turns: 80; actual turns: not_available_in_executor_context

Chosen record

| field | value |
| --- | --- |
| key | ?$BlitPlainXlat@E |
| key exists | True |
| name | ?$BlitPlainXlat@E |
| kind | V |
| col_va | 007FEFB8 |
| type_descriptor_va | 0081ED28 |
| vtable_va | 007E5B70 |
| vfuncs | 00499CE0, 004913F0, 00491460, 00491430, 00491490 |
| vtable section | .rdata |
| vtable file offset | 0x003E5B70 |

Hashes

| input | sha256 | expected match |
| --- | --- | --- |
| symbols | 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 | True |
| tsv | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e | True |
| pe | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | True |
| prior | 840916800f57bc94a5fceb9a2bbeb832ec095302d973d056913a832db33c7693 | True |

Input counts: symbols classes 988; TSV physical rows 1392706 of expected 1392706; parse failures 0; PE image base 0x00400000.

Sections

| name | VA | RVA | virtual size | raw ptr | raw size |
| --- | --- | --- | --- | --- | --- |
| .text | 0x00401000 | 0x00001000 | 0x003DF38D | 0x00001000 | 0x003E0000 |
| .rdata | 0x007E1000 | 0x003E1000 | 0x00030074 | 0x003E1000 | 0x00031000 |
| .data | 0x00812000 | 0x00412000 | 0x00367BE4 | 0x00412000 | 0x0006C000 |
| .rsrc | 0x00B7A000 | 0x0077A000 | 0x00018128 | 0x0047E000 | 0x00019000 |
| .detour | 0x00B93000 | 0x00793000 | 0x00002718 | 0x00497000 | 0x00003000 |

40-byte PE window

Window from 0x007E5B60 through 0x007E5B87, all in .rdata for this record.
Hex dump: 301549000015490060154900B8EF7F00E09C4900F0134900601449003014490090144900C8F47F00

| address | section | file offset | dword |
| --- | --- | --- | --- |
| 0x007e5b60 | .rdata | 0x003E5B60 | 00491530 |
| 0x007e5b64 | .rdata | 0x003E5B64 | 00491500 |
| 0x007e5b68 | .rdata | 0x003E5B68 | 00491560 |
| 0x007e5b6c | .rdata | 0x003E5B6C | 007FEFB8 |
| 0x007e5b70 | .rdata | 0x003E5B70 | 00499CE0 |
| 0x007e5b74 | .rdata | 0x003E5B74 | 004913F0 |
| 0x007e5b78 | .rdata | 0x003E5B78 | 00491460 |
| 0x007e5b7c | .rdata | 0x003E5B7C | 00491430 |
| 0x007e5b80 | .rdata | 0x003E5B80 | 00491490 |
| 0x007e5b84 | .rdata | 0x003E5B84 | 007FF4C8 |

Offset tests

| offset | col match | type descriptor match | dword |
| --- | --- | --- | --- |
| -16 | False | False | 00491530 |
| -12 | False | False | 00491500 |
| -8 | False | False | 00491560 |
| -4 | True | False | 007FEFB8 |
| 0 | False | False | 00499CE0 |
| 4 | False | False | 004913F0 |

col offsets found: -4
type descriptor offsets found: none

| slot | expected vfunc | actual dword | match |
| --- | --- | --- | --- |
| +0 | 00499CE0 | 00499CE0 | True |
| +4 | 004913F0 | 004913F0 | True |
| +8 | 00491460 | 00491460 | True |
| +12 | 00491430 | 00491430 | True |
| +16 | 00491490 | 00491490 | True |

vtable-8 section and value: .rdata, 00491560
vtable-4 section and value: .rdata, 007FEFB8

Exact operand xrefs

Rule: operand text token equality with the exact target value, 4-byte target width, no runtime inference. Rows with count above 30 are truncated to the first 30.

| target label | target | count | truncated |
| --- | --- | --- | --- |
| vtable_va-8 | 007E5B68 | 0 | False |
| vtable_va-4 | 007E5B6C | 0 | False |
| vtable_va | 007E5B70 | 1 | False |
| unique_vfunc_0 | 00499CE0 | 0 | False |
| unique_vfunc_1 | 004913F0 | 0 | False |
| unique_vfunc_2 | 00491460 | 0 | False |
| unique_vfunc_3 | 00491430 | 0 | False |
| unique_vfunc_4 | 00491490 | 0 | False |
| vtable_va+24_comparison | 007E5B88 | 58 | True |
| fake_vtable_key_va | 007F5B70 | 0 | False |

Controls

| control | result | detail |
| --- | --- | --- |
| fake class absent | True | FAKE_NoSuchBlitPlainXlatClass |
| fake col absent at tested offsets | True | 0080EDC8 |
| fake type descriptor absent at tested offsets | True | 0084E719 |
| fake col absent in all 40-byte dwords | True | 0080EDC8 |
| fake type descriptor absent in all 40-byte dwords | True | 0084E719 |
| fake vtable key absent from symbols vtable values | True | 007F5B70 |
| positive chosen key and .rdata vtable | True | .rdata |
| metadata slots backed | True | -8 and -4 |

Comparison target vtable_va+24 = 007E5B88 has 58 exact operand rows and is present as a symbols vtable value: True. It is used only for comparison, not as the absent fake vtable key.

Interpretation

The five listed function words match exactly. The complete object locator value appears at -4 rather than -8, and the type descriptor value does not appear at the tested offsets. This is shifted or partial metadata, so H2 is selected. The conventional layout is not confirmed for this concrete class.
