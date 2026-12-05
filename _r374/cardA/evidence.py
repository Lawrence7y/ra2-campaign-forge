EVIDENCE = {
 "provenance": {
  "input_r373": "_r373/cardB/result.json",
  "binary_path": "ra2bench/gamemd.exe",
  "binary_sha256": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
  "binary_size": 4825360,
  "image_base": "0x400000",
  "pefile_version": "2024.8.26",
  "capstone_version": "5.0.7",
  "detail_whole_text": false,
  "detail_window_max_bytes": 512,
  "dynamic_execution": false
 },
 "sections": [
  {
   "name": ".text",
   "virtual_address": "0x1000",
   "virtual_size": "0x3DF38D",
   "pointer_to_raw_data": "0x1000",
   "size_of_raw_data": "0x3E0000",
   "characteristics": "0x60000020",
   "va_start": "0x401000",
   "va_end_virtual": "0x7E038D",
   "mapped_end": "0x7E038D",
   "executable": true
  },
  {
   "name": ".rdata",
   "virtual_address": "0x3E1000",
   "virtual_size": "0x30074",
   "pointer_to_raw_data": "0x3E1000",
   "size_of_raw_data": "0x31000",
   "characteristics": "0x40000040",
   "va_start": "0x7E1000",
   "va_end_virtual": "0x811074",
   "mapped_end": "0x811074",
   "executable": false
  },
  {
   "name": ".data",
   "virtual_address": "0x412000",
   "virtual_size": "0x367BE4",
   "pointer_to_raw_data": "0x412000",
   "size_of_raw_data": "0x6C000",
   "characteristics": "0xC0000040",
   "va_start": "0x812000",
   "va_end_virtual": "0xB79BE4",
   "mapped_end": "0x87E000",
   "executable": false
  },
  {
   "name": ".rsrc",
   "virtual_address": "0x77A000",
   "virtual_size": "0x18128",
   "pointer_to_raw_data": "0x47E000",
   "size_of_raw_data": "0x19000",
   "characteristics": "0x40000040",
   "va_start": "0xB7A000",
   "va_end_virtual": "0xB92128",
   "mapped_end": "0xB92128",
   "executable": false
  },
  {
   "name": ".detour",
   "virtual_address": "0x793000",
   "virtual_size": "0x2718",
   "pointer_to_raw_data": "0x497000",
   "size_of_raw_data": "0x3000",
   "characteristics": "0xC0000040",
   "va_start": "0xB93000",
   "va_end_virtual": "0xB95718",
   "mapped_end": "0xB95718",
   "executable": false
  }
 ],
 "r373_class_alias": "R373 literal class \"unknown\" mapped to requested \"unclassified\"",
 "r373_sets": {
  "unclassified_count": 37,
  "unclassified_sites": [
   "0x7C978E",
   "0x48E6D6",
   "0x4D0786",
   "0x4D0810",
   "0x5BDA0E",
   "0x5BF806",
   "0x663840",
   "0x6642CD",
   "0x6AF156",
   "0x6B23E6",
   "0x6B6C46",
   "0x6BA174",
   "0x6BB296",
   "0x6BD841",
   "0x6E4D96",
   "0x6E5B16",
   "0x6E6A70",
   "0x721676",
   "0x725306",
   "0x725386",
   "0x725406",
   "0x725486",
   "0x725506",
   "0x725586",
   "0x725606",
   "0x725686",
   "0x725706",
   "0x725786",
   "0x725806",
   "0x725886",
   "0x797C5E",
   "0x7B009F",
   "0x7B00DF",
   "0x7B0129",
   "0x7B0169",
   "0x7B01A9",
   "0x7B01E9"
  ],
  "register_derived_count": 4,
  "register_derived_sites": [
   "0x41CBBA",
   "0x523C6A",
   "0x5F768A",
   "0x5FE50A"
  ],
  "direct_0x7c970c_count": 1,
  "direct_0x7c970c_sites": [
   "0x7C978E"
  ],
  "total_examined": 41
 },
 "sites": [
  {
   "call_site": "0x7C978E",
   "target": "0x7C970C",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e879ffffff",
   "backward_start": "0x7C958E",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "global_load",
   "evidence": {
    "push_imm": [],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x7C9755",
      "bytes": "8b0dbc8bb700",
      "mnemonic": "mov",
      "operands": "ecx, dword ptr [0xb78bbc]"
     }
    ],
    "api_call_or_other": [
     {
      "address": "0x7C9781",
      "bytes": "e844270000",
      "mnemonic": "call",
      "operands": "0x7cbeca"
     }
    ]
   },
   "last_16_before_call": [
    {
     "address": "0x7C9753",
     "bytes": "eb2c",
     "mnemonic": "jmp",
     "operands": "0x7c9781"
    },
    {
     "address": "0x7C9755",
     "bytes": "8b0dbc8bb700",
     "mnemonic": "mov",
     "operands": "ecx, dword ptr [0xb78bbc]"
    },
    {
     "address": "0x7C975B",
     "bytes": "2b0dc08bb700",
     "mnemonic": "sub",
     "operands": "ecx, dword ptr [0xb78bc0]"
    },
    {
     "address": "0x7C9761",
     "bytes": "a3c08bb700",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb78bc0], eax"
    },
    {
     "address": "0x7C9766",
     "bytes": "c1f902",
     "mnemonic": "sar",
     "operands": "ecx, 2"
    },
    {
     "address": "0x7C9769",
     "bytes": "8d0c88",
     "mnemonic": "lea",
     "operands": "ecx, [eax + ecx*4]"
    },
    {
     "address": "0x7C976C",
     "bytes": "890dbc8bb700",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb78bbc], ecx"
    },
    {
     "address": "0x7C9772",
     "bytes": "8b442408",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [esp + 8]"
    },
    {
     "address": "0x7C9776",
     "bytes": "8901",
     "mnemonic": "mov",
     "operands": "dword ptr [ecx], eax"
    },
    {
     "address": "0x7C9778",
     "bytes": "8305bc8bb70004",
     "mnemonic": "add",
     "operands": "dword ptr [0xb78bbc], 4"
    },
    {
     "address": "0x7C977F",
     "bytes": "8bf0",
     "mnemonic": "mov",
     "operands": "esi, eax"
    },
    {
     "address": "0x7C9781",
     "bytes": "e844270000",
     "mnemonic": "call",
     "operands": "0x7cbeca"
    },
    {
     "address": "0x7C9786",
     "bytes": "8bc6",
     "mnemonic": "mov",
     "operands": "eax, esi"
    },
    {
     "address": "0x7C9788",
     "bytes": "5e",
     "mnemonic": "pop",
     "operands": "esi"
    },
    {
     "address": "0x7C9789",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x7C978A",
     "bytes": "ff742404",
     "mnemonic": "push",
     "operands": "dword ptr [esp + 4]"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x7C978E",
     "bytes": "e879ffffff",
     "mnemonic": "call",
     "operands": "0x7c970c"
    },
    {
     "address": "0x7C9793",
     "bytes": "f7d8",
     "mnemonic": "neg",
     "operands": "eax"
    },
    {
     "address": "0x7C9795",
     "bytes": "1bc0",
     "mnemonic": "sbb",
     "operands": "eax, eax"
    },
    {
     "address": "0x7C9797",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x7C9798",
     "bytes": "f7d8",
     "mnemonic": "neg",
     "operands": "eax"
    },
    {
     "address": "0x7C979A",
     "bytes": "48",
     "mnemonic": "dec",
     "operands": "eax"
    },
    {
     "address": "0x7C979B",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x7C979C",
     "bytes": "6880000000",
     "mnemonic": "push",
     "operands": "0x80"
    }
   ],
   "concrete_values": [],
   "mapping": []
  },
  {
   "call_site": "0x48E6D6",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e8afb03300",
   "backward_start": "0x48E4D6",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x48E6A2",
      "bytes": "68e0e64800",
      "mnemonic": "push",
      "operands": "0x48e6e0"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x48E6BD",
      "bytes": "c705f8ec890018537e00",
      "mnemonic": "mov",
      "operands": "dword ptr [0x89ecf8], 0x7e5318"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x48E699",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x48E69A",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x48E69B",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x48E69C",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x48E69D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x48E69E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x48E69F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x48E6A0",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x48E6A2",
     "bytes": "68e0e64800",
     "mnemonic": "push",
     "operands": "0x48e6e0"
    },
    {
     "address": "0x48E6A7",
     "bytes": "a3fcec8900",
     "mnemonic": "mov",
     "operands": "dword ptr [0x89ecfc], eax"
    },
    {
     "address": "0x48E6AC",
     "bytes": "a300ed8900",
     "mnemonic": "mov",
     "operands": "dword ptr [0x89ed00], eax"
    },
    {
     "address": "0x48E6B1",
     "bytes": "c60504ed890001",
     "mnemonic": "mov",
     "operands": "byte ptr [0x89ed04], 1"
    },
    {
     "address": "0x48E6B8",
     "bytes": "a205ed8900",
     "mnemonic": "mov",
     "operands": "byte ptr [0x89ed05], al"
    },
    {
     "address": "0x48E6BD",
     "bytes": "c705f8ec890018537e00",
     "mnemonic": "mov",
     "operands": "dword ptr [0x89ecf8], 0x7e5318"
    },
    {
     "address": "0x48E6C7",
     "bytes": "c7050ced89000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0x89ed0c], 0xa"
    },
    {
     "address": "0x48E6D1",
     "bytes": "a308ed8900",
     "mnemonic": "mov",
     "operands": "dword ptr [0x89ed08], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x48E6D6",
     "bytes": "e8afb03300",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x48E6DB",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x48E6DC",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x48E6DD",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x48E6DE",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x48E6DF",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x48E6E0",
     "bytes": "8a0d10ed8900",
     "mnemonic": "mov",
     "operands": "cl, byte ptr [0x89ed10]"
    },
    {
     "address": "0x48E6E6",
     "bytes": "b001",
     "mnemonic": "mov",
     "operands": "al, 1"
    }
   ],
   "concrete_values": [
    "0x48E6E0",
    "0x1",
    "0x7E5318",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x48E6E0",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x48E6E0",
      "section": ".text",
      "file_offset": "0x8E6E0",
      "first16": "8a0d10ed8900b00184c8754b8ad1c705",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x88E6E0",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7E5318",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7E5318",
      "section": ".rdata",
      "file_offset": "0x3E5318",
      "first16": "30b1490080ae490000b0490090134900",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBE5318",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x4D0786",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e8ff8f2f00",
   "backward_start": "0x4D0586",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x4D0752",
      "bytes": "6890074d00",
      "mnemonic": "push",
      "operands": "0x4d0790"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x4D076D",
      "bytes": "c705103d8b00f4447e00",
      "mnemonic": "mov",
      "operands": "dword ptr [0x8b3d10], 0x7e44f4"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x4D0749",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x4D074A",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D074B",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D074C",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D074D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D074E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D074F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D0750",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x4D0752",
     "bytes": "6890074d00",
     "mnemonic": "push",
     "operands": "0x4d0790"
    },
    {
     "address": "0x4D0757",
     "bytes": "a3143d8b00",
     "mnemonic": "mov",
     "operands": "dword ptr [0x8b3d14], eax"
    },
    {
     "address": "0x4D075C",
     "bytes": "a3183d8b00",
     "mnemonic": "mov",
     "operands": "dword ptr [0x8b3d18], eax"
    },
    {
     "address": "0x4D0761",
     "bytes": "c6051c3d8b0001",
     "mnemonic": "mov",
     "operands": "byte ptr [0x8b3d1c], 1"
    },
    {
     "address": "0x4D0768",
     "bytes": "a21d3d8b00",
     "mnemonic": "mov",
     "operands": "byte ptr [0x8b3d1d], al"
    },
    {
     "address": "0x4D076D",
     "bytes": "c705103d8b00f4447e00",
     "mnemonic": "mov",
     "operands": "dword ptr [0x8b3d10], 0x7e44f4"
    },
    {
     "address": "0x4D0777",
     "bytes": "c705243d8b000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0x8b3d24], 0xa"
    },
    {
     "address": "0x4D0781",
     "bytes": "a3203d8b00",
     "mnemonic": "mov",
     "operands": "dword ptr [0x8b3d20], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x4D0786",
     "bytes": "e8ff8f2f00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x4D078B",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x4D078C",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x4D078D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D078E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D078F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D0790",
     "bytes": "8a0dd53c8b00",
     "mnemonic": "mov",
     "operands": "cl, byte ptr [0x8b3cd5]"
    },
    {
     "address": "0x4D0796",
     "bytes": "b001",
     "mnemonic": "mov",
     "operands": "al, 1"
    }
   ],
   "concrete_values": [
    "0x4D0790",
    "0x1",
    "0x7E44F4",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x4D0790",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x4D0790",
      "section": ".text",
      "file_offset": "0xD0790",
      "first16": "8a0dd53c8b00b00184c8754b8ad1c705",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x8D0790",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7E44F4",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7E44F4",
      "section": ".rdata",
      "file_offset": "0x3E44F4",
      "first16": "00ab450040a6450080a6450070a04500",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBE44F4",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x4D0810",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e8758f2f00",
   "backward_start": "0x4D0610",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x4D07F2",
      "bytes": "6820084d00",
      "mnemonic": "push",
      "operands": "0x4d0820"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x4D07E7",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x4D07E8",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D07E9",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D07EA",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D07EB",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D07EC",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D07ED",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D07EE",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D07EF",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D07F0",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x4D07F2",
     "bytes": "6820084d00",
     "mnemonic": "push",
     "operands": "0x4d0820"
    },
    {
     "address": "0x4D07F7",
     "bytes": "a3c03c8b00",
     "mnemonic": "mov",
     "operands": "dword ptr [0x8b3cc0], eax"
    },
    {
     "address": "0x4D07FC",
     "bytes": "a3c43c8b00",
     "mnemonic": "mov",
     "operands": "dword ptr [0x8b3cc4], eax"
    },
    {
     "address": "0x4D0801",
     "bytes": "a3c83c8b00",
     "mnemonic": "mov",
     "operands": "dword ptr [0x8b3cc8], eax"
    },
    {
     "address": "0x4D0806",
     "bytes": "a2cc3c8b00",
     "mnemonic": "mov",
     "operands": "byte ptr [0x8b3ccc], al"
    },
    {
     "address": "0x4D080B",
     "bytes": "a3d03c8b00",
     "mnemonic": "mov",
     "operands": "dword ptr [0x8b3cd0], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x4D0810",
     "bytes": "e8758f2f00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x4D0815",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x4D0816",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x4D0817",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D0818",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D0819",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D081A",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x4D081B",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    }
   ],
   "concrete_values": [
    "0x4D0820"
   ],
   "mapping": [
    {
     "value": "0x4D0820",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x4D0820",
      "section": ".text",
      "file_offset": "0xD0820",
      "first16": "8a0dd43c8b00b00184c875338ad10ad0",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x8D0820",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x5BDA0E",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e877bd2000",
   "backward_start": "0x5BD80E",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x5BD9FA",
      "bytes": "6820da5b00",
      "mnemonic": "push",
      "operands": "0x5bda20"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x5BD9F0",
      "bytes": "b9a4f2ab00",
      "mnemonic": "mov",
      "operands": "ecx, 0xabf2a4"
     }
    ],
    "api_call_or_other": [
     {
      "address": "0x5BD9F5",
      "bytes": "e846b21000",
      "mnemonic": "call",
      "operands": "0x6c8c40"
     }
    ]
   },
   "last_16_before_call": [
    {
     "address": "0x5BD9E1",
     "bytes": "a364f2ab00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xabf264], eax"
    },
    {
     "address": "0x5BD9E6",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x5BD9E7",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BD9E8",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BD9E9",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BD9EA",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BD9EB",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BD9EC",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BD9ED",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BD9EE",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BD9EF",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BD9F0",
     "bytes": "b9a4f2ab00",
     "mnemonic": "mov",
     "operands": "ecx, 0xabf2a4"
    },
    {
     "address": "0x5BD9F5",
     "bytes": "e846b21000",
     "mnemonic": "call",
     "operands": "0x6c8c40"
    },
    {
     "address": "0x5BD9FA",
     "bytes": "6820da5b00",
     "mnemonic": "push",
     "operands": "0x5bda20"
    },
    {
     "address": "0x5BD9FF",
     "bytes": "a3a0f2ab00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xabf2a0], eax"
    },
    {
     "address": "0x5BDA04",
     "bytes": "c705a8f2ab0000000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xabf2a8], 0"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x5BDA0E",
     "bytes": "e877bd2000",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x5BDA13",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x5BDA14",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x5BDA15",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BDA16",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BDA17",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BDA18",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BDA19",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    }
   ],
   "concrete_values": [
    "0x5BDA20",
    "0x0"
   ],
   "mapping": [
    {
     "value": "0x5BDA20",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x5BDA20",
      "section": ".text",
      "file_offset": "0x1BDA20",
      "first16": "8a0d50f2ab00b00184c875080ac8880d",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x9BDA20",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x0",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x0",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400000",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x5BF806",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e87f9f2000",
   "backward_start": "0x5BF606",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x5BF7D2",
      "bytes": "6810f85b00",
      "mnemonic": "push",
      "operands": "0x5bf810"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x5BF7ED",
      "bytes": "c70590f3ab00b4e07e00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xabf390], 0x7ee0b4"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x5BF7C9",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x5BF7CA",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BF7CB",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BF7CC",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BF7CD",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BF7CE",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BF7CF",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BF7D0",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x5BF7D2",
     "bytes": "6810f85b00",
     "mnemonic": "push",
     "operands": "0x5bf810"
    },
    {
     "address": "0x5BF7D7",
     "bytes": "a394f3ab00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xabf394], eax"
    },
    {
     "address": "0x5BF7DC",
     "bytes": "a398f3ab00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xabf398], eax"
    },
    {
     "address": "0x5BF7E1",
     "bytes": "c6059cf3ab0001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xabf39c], 1"
    },
    {
     "address": "0x5BF7E8",
     "bytes": "a29df3ab00",
     "mnemonic": "mov",
     "operands": "byte ptr [0xabf39d], al"
    },
    {
     "address": "0x5BF7ED",
     "bytes": "c70590f3ab00b4e07e00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xabf390], 0x7ee0b4"
    },
    {
     "address": "0x5BF7F7",
     "bytes": "c705a4f3ab000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xabf3a4], 0xa"
    },
    {
     "address": "0x5BF801",
     "bytes": "a3a0f3ab00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xabf3a0], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x5BF806",
     "bytes": "e87f9f2000",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x5BF80B",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x5BF80C",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x5BF80D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BF80E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BF80F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5BF810",
     "bytes": "a194f3ab00",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [0xabf394]"
    },
    {
     "address": "0x5BF815",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    }
   ],
   "concrete_values": [
    "0x5BF810",
    "0x1",
    "0x7EE0B4",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x5BF810",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x5BF810",
      "section": ".text",
      "file_offset": "0x1BF810",
      "first16": "a194f3ab005333dbc70590f3ab00d4e0",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x9BF810",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7EE0B4",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7EE0B4",
      "section": ".rdata",
      "file_offset": "0x3EE0B4",
      "first16": "800d5c00d00a5c00500c5c00700a5c00",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBEE0B4",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x663840",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e8455f1600",
   "backward_start": "0x663640",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x663802",
      "bytes": "6850386600",
      "mnemonic": "push",
      "operands": "0x663850"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x66381D",
      "bytes": "c705d052b0002c0c7f00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xb052d0], 0x7f0c2c"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x6637FB",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6637FC",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6637FD",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6637FE",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6637FF",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x663800",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x663802",
     "bytes": "6850386600",
     "mnemonic": "push",
     "operands": "0x663850"
    },
    {
     "address": "0x663807",
     "bytes": "a3d452b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb052d4], eax"
    },
    {
     "address": "0x66380C",
     "bytes": "a3d852b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb052d8], eax"
    },
    {
     "address": "0x663811",
     "bytes": "c605dc52b00001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb052dc], 1"
    },
    {
     "address": "0x663818",
     "bytes": "a2dd52b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb052dd], al"
    },
    {
     "address": "0x66381D",
     "bytes": "c705d052b0002c0c7f00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb052d0], 0x7f0c2c"
    },
    {
     "address": "0x663827",
     "bytes": "c705e452b0000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb052e4], 0xa"
    },
    {
     "address": "0x663831",
     "bytes": "a3e052b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb052e0], eax"
    },
    {
     "address": "0x663836",
     "bytes": "a2e852b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb052e8], al"
    },
    {
     "address": "0x66383B",
     "bytes": "a3ec52b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb052ec], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x663840",
     "bytes": "e8455f1600",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x663845",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x663846",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x663847",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x663848",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x663849",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x66384A",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x66384B",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    }
   ],
   "concrete_values": [
    "0x663850",
    "0x1",
    "0x7F0C2C",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x663850",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x663850",
      "section": ".text",
      "file_offset": "0x263850",
      "first16": "a1e052b0005333db3bc37443a1d452b0",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xA63850",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7F0C2C",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7F0C2C",
      "section": ".rdata",
      "file_offset": "0x3F0C2C",
      "first16": "c04a66001048660090496600b0476600",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBF0C2C",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x6642CD",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e8b8541600",
   "backward_start": "0x6640CD",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x6642C8",
      "bytes": "6880436600",
      "mnemonic": "push",
      "operands": "0x664380"
     }
    ],
    "push_reg": [
     {
      "address": "0x6642A5",
      "bytes": "53",
      "mnemonic": "push",
      "operands": "ebx"
     },
     {
      "address": "0x6642A6",
      "bytes": "56",
      "mnemonic": "push",
      "operands": "esi"
     },
     {
      "address": "0x6642A7",
      "bytes": "57",
      "mnemonic": "push",
      "operands": "edi"
     }
    ],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x6642AA",
      "bytes": "8a0da852b000",
      "mnemonic": "mov",
      "operands": "cl, byte ptr [0xb052a8]"
     },
     {
      "address": "0x6642B6",
      "bytes": "b9c052b000",
      "mnemonic": "mov",
      "operands": "ecx, 0xb052c0"
     }
    ],
    "api_call_or_other": [
     {
      "address": "0x6642C3",
      "bytes": "e8e8a9edff",
      "mnemonic": "call",
      "operands": "0x53ecb0"
     }
    ]
   },
   "last_16_before_call": [
    {
     "address": "0x66429F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6642A0",
     "bytes": "83ec10",
     "mnemonic": "sub",
     "operands": "esp, 0x10"
    },
    {
     "address": "0x6642A3",
     "bytes": "b001",
     "mnemonic": "mov",
     "operands": "al, 1"
    },
    {
     "address": "0x6642A5",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    },
    {
     "address": "0x6642A6",
     "bytes": "56",
     "mnemonic": "push",
     "operands": "esi"
    },
    {
     "address": "0x6642A7",
     "bytes": "57",
     "mnemonic": "push",
     "operands": "edi"
    },
    {
     "address": "0x6642A8",
     "bytes": "8bf9",
     "mnemonic": "mov",
     "operands": "edi, ecx"
    },
    {
     "address": "0x6642AA",
     "bytes": "8a0da852b000",
     "mnemonic": "mov",
     "operands": "cl, byte ptr [0xb052a8]"
    },
    {
     "address": "0x6642B0",
     "bytes": "84c8",
     "mnemonic": "test",
     "operands": "al, cl"
    },
    {
     "address": "0x6642B2",
     "bytes": "7521",
     "mnemonic": "jne",
     "operands": "0x6642d5"
    },
    {
     "address": "0x6642B4",
     "bytes": "8ad1",
     "mnemonic": "mov",
     "operands": "dl, cl"
    },
    {
     "address": "0x6642B6",
     "bytes": "b9c052b000",
     "mnemonic": "mov",
     "operands": "ecx, 0xb052c0"
    },
    {
     "address": "0x6642BB",
     "bytes": "0ad0",
     "mnemonic": "or",
     "operands": "dl, al"
    },
    {
     "address": "0x6642BD",
     "bytes": "8815a852b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb052a8], dl"
    },
    {
     "address": "0x6642C3",
     "bytes": "e8e8a9edff",
     "mnemonic": "call",
     "operands": "0x53ecb0"
    },
    {
     "address": "0x6642C8",
     "bytes": "6880436600",
     "mnemonic": "push",
     "operands": "0x664380"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x6642CD",
     "bytes": "e8b8541600",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x6642D2",
     "bytes": "83c404",
     "mnemonic": "add",
     "operands": "esp, 4"
    },
    {
     "address": "0x6642D5",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x6642D7",
     "bytes": "8d4c240c",
     "mnemonic": "lea",
     "operands": "ecx, [esp + 0xc]"
    },
    {
     "address": "0x6642DB",
     "bytes": "8944240c",
     "mnemonic": "mov",
     "operands": "dword ptr [esp + 0xc], eax"
    },
    {
     "address": "0x6642DF",
     "bytes": "51",
     "mnemonic": "push",
     "operands": "ecx"
    },
    {
     "address": "0x6642E0",
     "bytes": "b9c052b000",
     "mnemonic": "mov",
     "operands": "ecx, 0xb052c0"
    },
    {
     "address": "0x6642E5",
     "bytes": "6689442414",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 0x14], ax"
    }
   ],
   "concrete_values": [
    "0x664380"
   ],
   "mapping": [
    {
     "value": "0x664380",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x664380",
      "section": ".text",
      "file_offset": "0x264380",
      "first16": "c3909090909090909090909090909090",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xA64380",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x6AF156",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e82fa61100",
   "backward_start": "0x6AEF56",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x6AF122",
      "bytes": "6860f16a00",
      "mnemonic": "push",
      "operands": "0x6af160"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x6AF13D",
      "bytes": "c705f0b5b0005c317f00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xb0b5f0], 0x7f315c"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x6AF119",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6AF11A",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6AF11B",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6AF11C",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6AF11D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6AF11E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6AF11F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6AF120",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x6AF122",
     "bytes": "6860f16a00",
     "mnemonic": "push",
     "operands": "0x6af160"
    },
    {
     "address": "0x6AF127",
     "bytes": "a3f4b5b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0b5f4], eax"
    },
    {
     "address": "0x6AF12C",
     "bytes": "a3f8b5b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0b5f8], eax"
    },
    {
     "address": "0x6AF131",
     "bytes": "c605fcb5b00001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0b5fc], 1"
    },
    {
     "address": "0x6AF138",
     "bytes": "a2fdb5b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0b5fd], al"
    },
    {
     "address": "0x6AF13D",
     "bytes": "c705f0b5b0005c317f00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0b5f0], 0x7f315c"
    },
    {
     "address": "0x6AF147",
     "bytes": "c70504b6b0000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0b604], 0xa"
    },
    {
     "address": "0x6AF151",
     "bytes": "a300b6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0b600], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x6AF156",
     "bytes": "e82fa61100",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x6AF15B",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x6AF15C",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x6AF15D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6AF15E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6AF15F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6AF160",
     "bytes": "a1f4b5b000",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [0xb0b5f4]"
    },
    {
     "address": "0x6AF165",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    }
   ],
   "concrete_values": [
    "0x6AF160",
    "0x1",
    "0x7F315C",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x6AF160",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x6AF160",
      "section": ".text",
      "file_offset": "0x2AF160",
      "first16": "a1f4b5b0005333dbc705f0b5b0007c31",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xAAF160",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7F315C",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7F315C",
      "section": ".rdata",
      "file_offset": "0x3F315C",
      "first16": "201a6b00d0166b0050186b0010146b00",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBF315C",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x6B23E6",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e89f731100",
   "backward_start": "0x6B21E6",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x6B23B2",
      "bytes": "68f0236b00",
      "mnemonic": "push",
      "operands": "0x6b23f0"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x6B23CD",
      "bytes": "c70550b6b0007c327f00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xb0b650], 0x7f327c"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x6B23A9",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6B23AA",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6B23AB",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6B23AC",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6B23AD",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6B23AE",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6B23AF",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6B23B0",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x6B23B2",
     "bytes": "68f0236b00",
     "mnemonic": "push",
     "operands": "0x6b23f0"
    },
    {
     "address": "0x6B23B7",
     "bytes": "a354b6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0b654], eax"
    },
    {
     "address": "0x6B23BC",
     "bytes": "a358b6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0b658], eax"
    },
    {
     "address": "0x6B23C1",
     "bytes": "c6055cb6b00001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0b65c], 1"
    },
    {
     "address": "0x6B23C8",
     "bytes": "a25db6b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0b65d], al"
    },
    {
     "address": "0x6B23CD",
     "bytes": "c70550b6b0007c327f00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0b650], 0x7f327c"
    },
    {
     "address": "0x6B23D7",
     "bytes": "c70564b6b0000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0b664], 0xa"
    },
    {
     "address": "0x6B23E1",
     "bytes": "a360b6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0b660], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x6B23E6",
     "bytes": "e89f731100",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x6B23EB",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x6B23EC",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x6B23ED",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6B23EE",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6B23EF",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6B23F0",
     "bytes": "a154b6b000",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [0xb0b654]"
    },
    {
     "address": "0x6B23F5",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    }
   ],
   "concrete_values": [
    "0x6B23F0",
    "0x1",
    "0x7F327C",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x6B23F0",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x6B23F0",
      "section": ".text",
      "file_offset": "0x2B23F0",
      "first16": "a154b6b0005333dbc70550b6b0009c32",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xAB23F0",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7F327C",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7F327C",
      "section": ".rdata",
      "file_offset": "0x3F327C",
      "first16": "f0476b0040446b0050466b00b0436b00",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBF327C",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x6B6C46",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e83f2b1100",
   "backward_start": "0x6B6A46",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x6B6C12",
      "bytes": "68506c6b00",
      "mnemonic": "push",
      "operands": "0x6b6c50"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x6B6C2D",
      "bytes": "c70580b8b000e4357f00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xb0b880], 0x7f35e4"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x6B6C09",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6B6C0A",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6B6C0B",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6B6C0C",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6B6C0D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6B6C0E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6B6C0F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6B6C10",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x6B6C12",
     "bytes": "68506c6b00",
     "mnemonic": "push",
     "operands": "0x6b6c50"
    },
    {
     "address": "0x6B6C17",
     "bytes": "a384b8b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0b884], eax"
    },
    {
     "address": "0x6B6C1C",
     "bytes": "a388b8b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0b888], eax"
    },
    {
     "address": "0x6B6C21",
     "bytes": "c6058cb8b00001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0b88c], 1"
    },
    {
     "address": "0x6B6C28",
     "bytes": "a28db8b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0b88d], al"
    },
    {
     "address": "0x6B6C2D",
     "bytes": "c70580b8b000e4357f00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0b880], 0x7f35e4"
    },
    {
     "address": "0x6B6C37",
     "bytes": "c70594b8b0000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0b894], 0xa"
    },
    {
     "address": "0x6B6C41",
     "bytes": "a390b8b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0b890], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x6B6C46",
     "bytes": "e83f2b1100",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x6B6C4B",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x6B6C4C",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x6B6C4D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6B6C4E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6B6C4F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6B6C50",
     "bytes": "a184b8b000",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [0xb0b884]"
    },
    {
     "address": "0x6B6C55",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    }
   ],
   "concrete_values": [
    "0x6B6C50",
    "0x1",
    "0x7F35E4",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x6B6C50",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x6B6C50",
      "section": ".text",
      "file_offset": "0x2B6C50",
      "first16": "a184b8b0005333dbc70580b8b0000436",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xAB6C50",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7F35E4",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7F35E4",
      "section": ".rdata",
      "file_offset": "0x3F35E4",
      "first16": "30886b00e0846b0060866b00c0816b00",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBF35E4",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x6BA174",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e811f61000",
   "backward_start": "0x6B9F74",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x6BA15C",
      "bytes": "6820a26b00",
      "mnemonic": "push",
      "operands": "0x6ba220"
     }
    ],
    "push_reg": [
     {
      "address": "0x6BA144",
      "bytes": "56",
      "mnemonic": "push",
      "operands": "esi"
     },
     {
      "address": "0x6BA147",
      "bytes": "50",
      "mnemonic": "push",
      "operands": "eax"
     }
    ],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x6BA151",
      "bytes": "a030b9b000",
      "mnemonic": "mov",
      "operands": "al, byte ptr [0xb0b930]"
     }
    ],
    "api_call_or_other": [
     {
      "address": "0x6BA14C",
      "bytes": "e8dfa40f00",
      "mnemonic": "call",
      "operands": "0x7b4630"
     }
    ]
   },
   "last_16_before_call": [
    {
     "address": "0x6BA13E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6BA13F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6BA140",
     "bytes": "8b442404",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [esp + 4]"
    },
    {
     "address": "0x6BA144",
     "bytes": "56",
     "mnemonic": "push",
     "operands": "esi"
    },
    {
     "address": "0x6BA145",
     "bytes": "8bf1",
     "mnemonic": "mov",
     "operands": "esi, ecx"
    },
    {
     "address": "0x6BA147",
     "bytes": "50",
     "mnemonic": "push",
     "operands": "eax"
    },
    {
     "address": "0x6BA148",
     "bytes": "8d4c240c",
     "mnemonic": "lea",
     "operands": "ecx, [esp + 0xc]"
    },
    {
     "address": "0x6BA14C",
     "bytes": "e8dfa40f00",
     "mnemonic": "call",
     "operands": "0x7b4630"
    },
    {
     "address": "0x6BA151",
     "bytes": "a030b9b000",
     "mnemonic": "mov",
     "operands": "al, byte ptr [0xb0b930]"
    },
    {
     "address": "0x6BA156",
     "bytes": "a801",
     "mnemonic": "test",
     "operands": "al, 1"
    },
    {
     "address": "0x6BA158",
     "bytes": "7522",
     "mnemonic": "jne",
     "operands": "0x6ba17c"
    },
    {
     "address": "0x6BA15A",
     "bytes": "8ad0",
     "mnemonic": "mov",
     "operands": "dl, al"
    },
    {
     "address": "0x6BA15C",
     "bytes": "6820a26b00",
     "mnemonic": "push",
     "operands": "0x6ba220"
    },
    {
     "address": "0x6BA161",
     "bytes": "80ca01",
     "mnemonic": "or",
     "operands": "dl, 1"
    },
    {
     "address": "0x6BA164",
     "bytes": "c70548b9b00000000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0b948], 0"
    },
    {
     "address": "0x6BA16E",
     "bytes": "881530b9b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0b930], dl"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x6BA174",
     "bytes": "e811f61000",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x6BA179",
     "bytes": "83c404",
     "mnemonic": "add",
     "operands": "esp, 4"
    },
    {
     "address": "0x6BA17C",
     "bytes": "c70548b9b00000000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0b948], 0"
    },
    {
     "address": "0x6BA186",
     "bytes": "8b4604",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [esi + 4]"
    },
    {
     "address": "0x6BA189",
     "bytes": "85c0",
     "mnemonic": "test",
     "operands": "eax, eax"
    },
    {
     "address": "0x6BA18B",
     "bytes": "7437",
     "mnemonic": "je",
     "operands": "0x6ba1c4"
    },
    {
     "address": "0x6BA18D",
     "bytes": "8d4c2408",
     "mnemonic": "lea",
     "operands": "ecx, [esp + 8]"
    },
    {
     "address": "0x6BA191",
     "bytes": "ff5618",
     "mnemonic": "call",
     "operands": "dword ptr [esi + 0x18]"
    }
   ],
   "concrete_values": [
    "0x6BA220",
    "0x0"
   ],
   "mapping": [
    {
     "value": "0x6BA220",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x6BA220",
      "section": ".text",
      "file_offset": "0x2BA220",
      "first16": "c3909090909090909090909090909090",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xABA220",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x0",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x0",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400000",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x6BB296",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e8efe41000",
   "backward_start": "0x6BB096",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x6BB262",
      "bytes": "68a0b26b00",
      "mnemonic": "push",
      "operands": "0x6bb2a0"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x6BB27D",
      "bytes": "c70588bcb00028377f00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xb0bc88], 0x7f3728"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x6BB259",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x6BB25A",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6BB25B",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6BB25C",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6BB25D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6BB25E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6BB25F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6BB260",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x6BB262",
     "bytes": "68a0b26b00",
     "mnemonic": "push",
     "operands": "0x6bb2a0"
    },
    {
     "address": "0x6BB267",
     "bytes": "a38cbcb000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0bc8c], eax"
    },
    {
     "address": "0x6BB26C",
     "bytes": "a390bcb000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0bc90], eax"
    },
    {
     "address": "0x6BB271",
     "bytes": "c60594bcb00001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0bc94], 1"
    },
    {
     "address": "0x6BB278",
     "bytes": "a295bcb000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0bc95], al"
    },
    {
     "address": "0x6BB27D",
     "bytes": "c70588bcb00028377f00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0bc88], 0x7f3728"
    },
    {
     "address": "0x6BB287",
     "bytes": "c7059cbcb0000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0bc9c], 0xa"
    },
    {
     "address": "0x6BB291",
     "bytes": "a398bcb000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0bc98], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x6BB296",
     "bytes": "e8efe41000",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x6BB29B",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x6BB29C",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x6BB29D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6BB29E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6BB29F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6BB2A0",
     "bytes": "a18cbcb000",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [0xb0bc8c]"
    },
    {
     "address": "0x6BB2A5",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    }
   ],
   "concrete_values": [
    "0x6BB2A0",
    "0x1",
    "0x7F3728",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x6BB2A0",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x6BB2A0",
      "section": ".text",
      "file_offset": "0x2BB2A0",
      "first16": "a18cbcb0005333dbc70588bcb0004837",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xABB2A0",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7F3728",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7F3728",
      "section": ".rdata",
      "file_offset": "0x3F3728",
      "first16": "d0646c00d0616c0050636c0050ed6b00",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBF3728",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x6BD841",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e844bf1000",
   "backward_start": "0x6BD641",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x6BD805",
      "bytes": "6a28",
      "mnemonic": "push",
      "operands": "0x28"
     },
     {
      "address": "0x6BD813",
      "bytes": "6880698800",
      "mnemonic": "push",
      "operands": "0x886980"
     },
     {
      "address": "0x6BD818",
      "bytes": "684c0d8400",
      "mnemonic": "push",
      "operands": "0x840d4c"
     },
     {
      "address": "0x6BD83C",
      "bytes": "68c0e16b00",
      "mnemonic": "push",
      "operands": "0x6be1c0"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [],
    "api_call_or_other": [
     {
      "address": "0x6BD807",
      "bytes": "e80bb61000",
      "mnemonic": "call",
      "operands": "0x7c8e17"
     },
     {
      "address": "0x6BD81F",
      "bytes": "e8fc63efff",
      "mnemonic": "call",
      "operands": "0x5b3c20"
     },
     {
      "address": "0x6BD837",
      "bytes": "e874b8dbff",
      "mnemonic": "call",
      "operands": "0x4790b0"
     }
    ]
   },
   "last_16_before_call": [
    {
     "address": "0x6BD7FB",
     "bytes": "c705044e880000000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0x884e04], 0"
    },
    {
     "address": "0x6BD805",
     "bytes": "6a28",
     "mnemonic": "push",
     "operands": "0x28"
    },
    {
     "address": "0x6BD807",
     "bytes": "e80bb61000",
     "mnemonic": "call",
     "operands": "0x7c8e17"
    },
    {
     "address": "0x6BD80C",
     "bytes": "83c404",
     "mnemonic": "add",
     "operands": "esp, 4"
    },
    {
     "address": "0x6BD80F",
     "bytes": "85c0",
     "mnemonic": "test",
     "operands": "eax, eax"
    },
    {
     "address": "0x6BD811",
     "bytes": "7418",
     "mnemonic": "je",
     "operands": "0x6bd82b"
    },
    {
     "address": "0x6BD813",
     "bytes": "6880698800",
     "mnemonic": "push",
     "operands": "0x886980"
    },
    {
     "address": "0x6BD818",
     "bytes": "684c0d8400",
     "mnemonic": "push",
     "operands": "0x840d4c"
    },
    {
     "address": "0x6BD81D",
     "bytes": "8bc8",
     "mnemonic": "mov",
     "operands": "ecx, eax"
    },
    {
     "address": "0x6BD81F",
     "bytes": "e8fc63efff",
     "mnemonic": "call",
     "operands": "0x5b3c20"
    },
    {
     "address": "0x6BD824",
     "bytes": "a3004e8800",
     "mnemonic": "mov",
     "operands": "dword ptr [0x884e00], eax"
    },
    {
     "address": "0x6BD829",
     "bytes": "eb0a",
     "mnemonic": "jmp",
     "operands": "0x6bd835"
    },
    {
     "address": "0x6BD82B",
     "bytes": "c705004e880000000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0x884e00], 0"
    },
    {
     "address": "0x6BD835",
     "bytes": "8bce",
     "mnemonic": "mov",
     "operands": "ecx, esi"
    },
    {
     "address": "0x6BD837",
     "bytes": "e874b8dbff",
     "mnemonic": "call",
     "operands": "0x4790b0"
    },
    {
     "address": "0x6BD83C",
     "bytes": "68c0e16b00",
     "mnemonic": "push",
     "operands": "0x6be1c0"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x6BD841",
     "bytes": "e844bf1000",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x6BD846",
     "bytes": "83c404",
     "mnemonic": "add",
     "operands": "esp, 4"
    },
    {
     "address": "0x6BD849",
     "bytes": "e8a2ac0f00",
     "mnemonic": "call",
     "operands": "0x7b84f0"
    },
    {
     "address": "0x6BD84E",
     "bytes": "b9400d8400",
     "mnemonic": "mov",
     "operands": "ecx, 0x840d40"
    },
    {
     "address": "0x6BD853",
     "bytes": "e8486e0700",
     "mnemonic": "call",
     "operands": "0x7346a0"
    },
    {
     "address": "0x6BD858",
     "bytes": "85c0",
     "mnemonic": "test",
     "operands": "eax, eax"
    },
    {
     "address": "0x6BD85A",
     "bytes": "7528",
     "mnemonic": "jne",
     "operands": "0x6bd884"
    },
    {
     "address": "0x6BD85C",
     "bytes": "6a10",
     "mnemonic": "push",
     "operands": "0x10"
    }
   ],
   "concrete_values": [
    "0x0",
    "0x28",
    "0x886980",
    "0x840D4C",
    "0x0",
    "0x6BE1C0"
   ],
   "mapping": [
    {
     "value": "0x0",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x0",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400000",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x28",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x28",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400028",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x886980",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x886980",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xC86980",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x840D4C",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x840D4C",
      "section": ".data",
      "file_offset": "0x440D4C",
      "first16": "4c414e47554147452e4d495800000000",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xC40D4C",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x0",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x0",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400000",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x6BE1C0",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x6BE1C0",
      "section": ".text",
      "file_offset": "0x2BE1C0",
      "first16": "53568b3594f7a80033db3bf3881da0e9",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xABE1C0",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x6E4D96",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e8ef490e00",
   "backward_start": "0x6E4B96",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x6E4D62",
      "bytes": "68a04d6e00",
      "mnemonic": "push",
      "operands": "0x6e4da0"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x6E4D7D",
      "bytes": "c70520e7b000a4a57e00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xb0e720], 0x7ea5a4"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x6E4D59",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E4D5A",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E4D5B",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E4D5C",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E4D5D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E4D5E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E4D5F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E4D60",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x6E4D62",
     "bytes": "68a04d6e00",
     "mnemonic": "push",
     "operands": "0x6e4da0"
    },
    {
     "address": "0x6E4D67",
     "bytes": "a324e7b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0e724], eax"
    },
    {
     "address": "0x6E4D6C",
     "bytes": "a328e7b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0e728], eax"
    },
    {
     "address": "0x6E4D71",
     "bytes": "c6052ce7b00001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0e72c], 1"
    },
    {
     "address": "0x6E4D78",
     "bytes": "a22de7b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0e72d], al"
    },
    {
     "address": "0x6E4D7D",
     "bytes": "c70520e7b000a4a57e00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0e720], 0x7ea5a4"
    },
    {
     "address": "0x6E4D87",
     "bytes": "c70534e7b0000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0e734], 0xa"
    },
    {
     "address": "0x6E4D91",
     "bytes": "a330e7b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0e730], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x6E4D96",
     "bytes": "e8ef490e00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x6E4D9B",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x6E4D9C",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x6E4D9D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E4D9E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E4D9F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E4DA0",
     "bytes": "a124e7b000",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [0xb0e724]"
    },
    {
     "address": "0x6E4DA5",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    }
   ],
   "concrete_values": [
    "0x6E4DA0",
    "0x1",
    "0x7EA5A4",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x6E4DA0",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x6E4DA0",
      "section": ".text",
      "file_offset": "0x2E4DA0",
      "first16": "a124e7b0005333dbc70520e7b000c4a5",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xAE4DA0",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7EA5A4",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7EA5A4",
      "section": ".rdata",
      "file_offset": "0x3EA5A4",
      "first16": "30f54e0000924e0080934e0090824e00",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBEA5A4",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x6E5B16",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e86f3c0e00",
   "backward_start": "0x6E5916",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x6E5AE2",
      "bytes": "68205b6e00",
      "mnemonic": "push",
      "operands": "0x6e5b20"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x6E5AFD",
      "bytes": "c70580e7b00058457f00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xb0e780], 0x7f4558"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x6E5AD9",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E5ADA",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E5ADB",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E5ADC",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E5ADD",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E5ADE",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E5ADF",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E5AE0",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x6E5AE2",
     "bytes": "68205b6e00",
     "mnemonic": "push",
     "operands": "0x6e5b20"
    },
    {
     "address": "0x6E5AE7",
     "bytes": "a384e7b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0e784], eax"
    },
    {
     "address": "0x6E5AEC",
     "bytes": "a388e7b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0e788], eax"
    },
    {
     "address": "0x6E5AF1",
     "bytes": "c6058ce7b00001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0e78c], 1"
    },
    {
     "address": "0x6E5AF8",
     "bytes": "a28de7b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0e78d], al"
    },
    {
     "address": "0x6E5AFD",
     "bytes": "c70580e7b00058457f00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0e780], 0x7f4558"
    },
    {
     "address": "0x6E5B07",
     "bytes": "c70594e7b0000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0e794], 0xa"
    },
    {
     "address": "0x6E5B11",
     "bytes": "a390e7b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0e790], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x6E5B16",
     "bytes": "e86f3c0e00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x6E5B1B",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x6E5B1C",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x6E5B1D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E5B1E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E5B1F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E5B20",
     "bytes": "a184e7b000",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [0xb0e784]"
    },
    {
     "address": "0x6E5B25",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    }
   ],
   "concrete_values": [
    "0x6E5B20",
    "0x1",
    "0x7F4558",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x6E5B20",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x6E5B20",
      "section": ".text",
      "file_offset": "0x2E5B20",
      "first16": "a184e7b0005333dbc70580e7b0007845",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xAE5B20",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7F4558",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7F4558",
      "section": ".rdata",
      "file_offset": "0x3F4558",
      "first16": "f0676e0040656e00c0666e00e0646e00",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBF4558",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x6E6A70",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e8152d0e00",
   "backward_start": "0x6E6870",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x6E6A52",
      "bytes": "68806a6e00",
      "mnemonic": "push",
      "operands": "0x6e6a80"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x6E6A47",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E6A48",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E6A49",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E6A4A",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E6A4B",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E6A4C",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E6A4D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E6A4E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E6A4F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E6A50",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x6E6A52",
     "bytes": "68806a6e00",
     "mnemonic": "push",
     "operands": "0x6e6a80"
    },
    {
     "address": "0x6E6A57",
     "bytes": "a340e8b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0e840], eax"
    },
    {
     "address": "0x6E6A5C",
     "bytes": "a344e8b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0e844], eax"
    },
    {
     "address": "0x6E6A61",
     "bytes": "a348e8b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0e848], eax"
    },
    {
     "address": "0x6E6A66",
     "bytes": "a24ce8b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0e84c], al"
    },
    {
     "address": "0x6E6A6B",
     "bytes": "a350e8b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0e850], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x6E6A70",
     "bytes": "e8152d0e00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x6E6A75",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x6E6A76",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x6E6A77",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E6A78",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E6A79",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E6A7A",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x6E6A7B",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    }
   ],
   "concrete_values": [
    "0x6E6A80"
   ],
   "mapping": [
    {
     "value": "0x6E6A80",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x6E6A80",
      "section": ".text",
      "file_offset": "0x2E6A80",
      "first16": "a140e8b00050e8b2200e0033c083c404",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xAE6A80",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x721676",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e80f810a00",
   "backward_start": "0x721476",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x721642",
      "bytes": "6880167200",
      "mnemonic": "push",
      "operands": "0x721680"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x72165D",
      "bytes": "c705e8f4b000bc567f00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xb0f4e8], 0x7f56bc"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x721639",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72163A",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72163B",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72163C",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72163D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72163E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72163F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x721640",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x721642",
     "bytes": "6880167200",
     "mnemonic": "push",
     "operands": "0x721680"
    },
    {
     "address": "0x721647",
     "bytes": "a3ecf4b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f4ec], eax"
    },
    {
     "address": "0x72164C",
     "bytes": "a3f0f4b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f4f0], eax"
    },
    {
     "address": "0x721651",
     "bytes": "c605f4f4b00001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f4f4], 1"
    },
    {
     "address": "0x721658",
     "bytes": "a2f5f4b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f4f5], al"
    },
    {
     "address": "0x72165D",
     "bytes": "c705e8f4b000bc567f00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f4e8], 0x7f56bc"
    },
    {
     "address": "0x721667",
     "bytes": "c705fcf4b0000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f4fc], 0xa"
    },
    {
     "address": "0x721671",
     "bytes": "a3f8f4b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f4f8], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x721676",
     "bytes": "e80f810a00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x72167B",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x72167C",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x72167D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72167E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72167F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x721680",
     "bytes": "a1ecf4b000",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [0xb0f4ec]"
    },
    {
     "address": "0x721685",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    }
   ],
   "concrete_values": [
    "0x721680",
    "0x1",
    "0x7F56BC",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x721680",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x721680",
      "section": ".text",
      "file_offset": "0x321680",
      "first16": "a1ecf4b0005333dbc705e8f4b000dc56",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xB21680",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7F56BC",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7F56BC",
      "section": ".rdata",
      "file_offset": "0x3F56BC",
      "first16": "403a7200903772001039720030377200",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBF56BC",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x725306",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e87f440a00",
   "backward_start": "0x725106",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x7252D2",
      "bytes": "6810537200",
      "mnemonic": "push",
      "operands": "0x725310"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x7252ED",
      "bytes": "c70520f7b000ec917e00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xb0f720], 0x7e91ec"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x7252C9",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7252CA",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7252CB",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7252CC",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7252CD",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7252CE",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7252CF",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7252D0",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x7252D2",
     "bytes": "6810537200",
     "mnemonic": "push",
     "operands": "0x725310"
    },
    {
     "address": "0x7252D7",
     "bytes": "a324f7b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f724], eax"
    },
    {
     "address": "0x7252DC",
     "bytes": "a328f7b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f728], eax"
    },
    {
     "address": "0x7252E1",
     "bytes": "c6052cf7b00001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f72c], 1"
    },
    {
     "address": "0x7252E8",
     "bytes": "a22df7b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f72d], al"
    },
    {
     "address": "0x7252ED",
     "bytes": "c70520f7b000ec917e00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f720], 0x7e91ec"
    },
    {
     "address": "0x7252F7",
     "bytes": "c70534f7b0000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f734], 0xa"
    },
    {
     "address": "0x725301",
     "bytes": "a330f7b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f730], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x725306",
     "bytes": "e87f440a00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x72530B",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x72530C",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x72530D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72530E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72530F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x725310",
     "bytes": "a124f7b000",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [0xb0f724]"
    },
    {
     "address": "0x725315",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    }
   ],
   "concrete_values": [
    "0x725310",
    "0x1",
    "0x7E91EC",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x725310",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x725310",
      "section": ".text",
      "file_offset": "0x325310",
      "first16": "a124f7b0005333dbc70520f7b0000c92",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xB25310",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7E91EC",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7E91EC",
      "section": ".rdata",
      "file_offset": "0x3E91EC",
      "first16": "70024e0020034e00a0044e0090014e00",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBE91EC",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x725386",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e8ff430a00",
   "backward_start": "0x725186",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x725352",
      "bytes": "6890537200",
      "mnemonic": "push",
      "operands": "0x725390"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x72536D",
      "bytes": "c70570f6b000ec917e00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xb0f670], 0x7e91ec"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x725349",
     "bytes": "5b",
     "mnemonic": "pop",
     "operands": "ebx"
    },
    {
     "address": "0x72534A",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x72534B",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72534C",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72534D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72534E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72534F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x725350",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x725352",
     "bytes": "6890537200",
     "mnemonic": "push",
     "operands": "0x725390"
    },
    {
     "address": "0x725357",
     "bytes": "a374f6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f674], eax"
    },
    {
     "address": "0x72535C",
     "bytes": "a378f6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f678], eax"
    },
    {
     "address": "0x725361",
     "bytes": "c6057cf6b00001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f67c], 1"
    },
    {
     "address": "0x725368",
     "bytes": "a27df6b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f67d], al"
    },
    {
     "address": "0x72536D",
     "bytes": "c70570f6b000ec917e00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f670], 0x7e91ec"
    },
    {
     "address": "0x725377",
     "bytes": "c70584f6b0000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f684], 0xa"
    },
    {
     "address": "0x725381",
     "bytes": "a380f6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f680], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x725386",
     "bytes": "e8ff430a00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x72538B",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x72538C",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x72538D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72538E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72538F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x725390",
     "bytes": "a174f6b000",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [0xb0f674]"
    },
    {
     "address": "0x725395",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    }
   ],
   "concrete_values": [
    "0x725390",
    "0x1",
    "0x7E91EC",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x725390",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x725390",
      "section": ".text",
      "file_offset": "0x325390",
      "first16": "a174f6b0005333dbc70570f6b0000c92",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xB25390",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7E91EC",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7E91EC",
      "section": ".rdata",
      "file_offset": "0x3E91EC",
      "first16": "70024e0020034e00a0044e0090014e00",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBE91EC",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x725406",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e87f430a00",
   "backward_start": "0x725206",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x7253D2",
      "bytes": "6810547200",
      "mnemonic": "push",
      "operands": "0x725410"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x7253ED",
      "bytes": "c70518f6b000ec917e00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xb0f618], 0x7e91ec"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x7253C9",
     "bytes": "5b",
     "mnemonic": "pop",
     "operands": "ebx"
    },
    {
     "address": "0x7253CA",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x7253CB",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7253CC",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7253CD",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7253CE",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7253CF",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7253D0",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x7253D2",
     "bytes": "6810547200",
     "mnemonic": "push",
     "operands": "0x725410"
    },
    {
     "address": "0x7253D7",
     "bytes": "a31cf6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f61c], eax"
    },
    {
     "address": "0x7253DC",
     "bytes": "a320f6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f620], eax"
    },
    {
     "address": "0x7253E1",
     "bytes": "c60524f6b00001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f624], 1"
    },
    {
     "address": "0x7253E8",
     "bytes": "a225f6b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f625], al"
    },
    {
     "address": "0x7253ED",
     "bytes": "c70518f6b000ec917e00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f618], 0x7e91ec"
    },
    {
     "address": "0x7253F7",
     "bytes": "c7052cf6b0000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f62c], 0xa"
    },
    {
     "address": "0x725401",
     "bytes": "a328f6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f628], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x725406",
     "bytes": "e87f430a00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x72540B",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x72540C",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x72540D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72540E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72540F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x725410",
     "bytes": "a11cf6b000",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [0xb0f61c]"
    },
    {
     "address": "0x725415",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    }
   ],
   "concrete_values": [
    "0x725410",
    "0x1",
    "0x7E91EC",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x725410",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x725410",
      "section": ".text",
      "file_offset": "0x325410",
      "first16": "a11cf6b0005333dbc70518f6b0000c92",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xB25410",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7E91EC",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7E91EC",
      "section": ".rdata",
      "file_offset": "0x3E91EC",
      "first16": "70024e0020034e00a0044e0090014e00",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBE91EC",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x725486",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e8ff420a00",
   "backward_start": "0x725286",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x725452",
      "bytes": "6890547200",
      "mnemonic": "push",
      "operands": "0x725490"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x72546D",
      "bytes": "c70508f7b000ec917e00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xb0f708], 0x7e91ec"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x725449",
     "bytes": "5b",
     "mnemonic": "pop",
     "operands": "ebx"
    },
    {
     "address": "0x72544A",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x72544B",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72544C",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72544D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72544E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72544F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x725450",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x725452",
     "bytes": "6890547200",
     "mnemonic": "push",
     "operands": "0x725490"
    },
    {
     "address": "0x725457",
     "bytes": "a30cf7b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f70c], eax"
    },
    {
     "address": "0x72545C",
     "bytes": "a310f7b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f710], eax"
    },
    {
     "address": "0x725461",
     "bytes": "c60514f7b00001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f714], 1"
    },
    {
     "address": "0x725468",
     "bytes": "a215f7b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f715], al"
    },
    {
     "address": "0x72546D",
     "bytes": "c70508f7b000ec917e00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f708], 0x7e91ec"
    },
    {
     "address": "0x725477",
     "bytes": "c7051cf7b0000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f71c], 0xa"
    },
    {
     "address": "0x725481",
     "bytes": "a318f7b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f718], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x725486",
     "bytes": "e8ff420a00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x72548B",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x72548C",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x72548D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72548E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72548F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x725490",
     "bytes": "a10cf7b000",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [0xb0f70c]"
    },
    {
     "address": "0x725495",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    }
   ],
   "concrete_values": [
    "0x725490",
    "0x1",
    "0x7E91EC",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x725490",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x725490",
      "section": ".text",
      "file_offset": "0x325490",
      "first16": "a10cf7b0005333dbc70508f7b0000c92",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xB25490",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7E91EC",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7E91EC",
      "section": ".rdata",
      "file_offset": "0x3E91EC",
      "first16": "70024e0020034e00a0044e0090014e00",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBE91EC",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x725506",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e87f420a00",
   "backward_start": "0x725306",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x7254D2",
      "bytes": "6810557200",
      "mnemonic": "push",
      "operands": "0x725510"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x7254ED",
      "bytes": "c705b8f5b000ec917e00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xb0f5b8], 0x7e91ec"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x7254C9",
     "bytes": "5b",
     "mnemonic": "pop",
     "operands": "ebx"
    },
    {
     "address": "0x7254CA",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x7254CB",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7254CC",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7254CD",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7254CE",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7254CF",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7254D0",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x7254D2",
     "bytes": "6810557200",
     "mnemonic": "push",
     "operands": "0x725510"
    },
    {
     "address": "0x7254D7",
     "bytes": "a3bcf5b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f5bc], eax"
    },
    {
     "address": "0x7254DC",
     "bytes": "a3c0f5b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f5c0], eax"
    },
    {
     "address": "0x7254E1",
     "bytes": "c605c4f5b00001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f5c4], 1"
    },
    {
     "address": "0x7254E8",
     "bytes": "a2c5f5b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f5c5], al"
    },
    {
     "address": "0x7254ED",
     "bytes": "c705b8f5b000ec917e00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f5b8], 0x7e91ec"
    },
    {
     "address": "0x7254F7",
     "bytes": "c705ccf5b0000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f5cc], 0xa"
    },
    {
     "address": "0x725501",
     "bytes": "a3c8f5b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f5c8], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x725506",
     "bytes": "e87f420a00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x72550B",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x72550C",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x72550D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72550E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72550F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x725510",
     "bytes": "a1bcf5b000",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [0xb0f5bc]"
    },
    {
     "address": "0x725515",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    }
   ],
   "concrete_values": [
    "0x725510",
    "0x1",
    "0x7E91EC",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x725510",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x725510",
      "section": ".text",
      "file_offset": "0x325510",
      "first16": "a1bcf5b0005333dbc705b8f5b0000c92",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xB25510",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7E91EC",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7E91EC",
      "section": ".rdata",
      "file_offset": "0x3E91EC",
      "first16": "70024e0020034e00a0044e0090014e00",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBE91EC",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x725586",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e8ff410a00",
   "backward_start": "0x725386",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x725552",
      "bytes": "6890557200",
      "mnemonic": "push",
      "operands": "0x725590"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x72556D",
      "bytes": "c70540f6b000ec917e00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xb0f640], 0x7e91ec"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x725549",
     "bytes": "5b",
     "mnemonic": "pop",
     "operands": "ebx"
    },
    {
     "address": "0x72554A",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x72554B",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72554C",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72554D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72554E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72554F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x725550",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x725552",
     "bytes": "6890557200",
     "mnemonic": "push",
     "operands": "0x725590"
    },
    {
     "address": "0x725557",
     "bytes": "a344f6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f644], eax"
    },
    {
     "address": "0x72555C",
     "bytes": "a348f6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f648], eax"
    },
    {
     "address": "0x725561",
     "bytes": "c6054cf6b00001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f64c], 1"
    },
    {
     "address": "0x725568",
     "bytes": "a24df6b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f64d], al"
    },
    {
     "address": "0x72556D",
     "bytes": "c70540f6b000ec917e00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f640], 0x7e91ec"
    },
    {
     "address": "0x725577",
     "bytes": "c70554f6b0000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f654], 0xa"
    },
    {
     "address": "0x725581",
     "bytes": "a350f6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f650], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x725586",
     "bytes": "e8ff410a00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x72558B",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x72558C",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x72558D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72558E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72558F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x725590",
     "bytes": "a144f6b000",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [0xb0f644]"
    },
    {
     "address": "0x725595",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    }
   ],
   "concrete_values": [
    "0x725590",
    "0x1",
    "0x7E91EC",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x725590",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x725590",
      "section": ".text",
      "file_offset": "0x325590",
      "first16": "a144f6b0005333dbc70540f6b0000c92",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xB25590",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7E91EC",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7E91EC",
      "section": ".rdata",
      "file_offset": "0x3E91EC",
      "first16": "70024e0020034e00a0044e0090014e00",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBE91EC",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x725606",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e87f410a00",
   "backward_start": "0x725406",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x7255D2",
      "bytes": "6810567200",
      "mnemonic": "push",
      "operands": "0x725610"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x7255ED",
      "bytes": "c70558f6b000ec917e00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xb0f658], 0x7e91ec"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x7255C9",
     "bytes": "5b",
     "mnemonic": "pop",
     "operands": "ebx"
    },
    {
     "address": "0x7255CA",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x7255CB",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7255CC",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7255CD",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7255CE",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7255CF",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7255D0",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x7255D2",
     "bytes": "6810567200",
     "mnemonic": "push",
     "operands": "0x725610"
    },
    {
     "address": "0x7255D7",
     "bytes": "a35cf6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f65c], eax"
    },
    {
     "address": "0x7255DC",
     "bytes": "a360f6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f660], eax"
    },
    {
     "address": "0x7255E1",
     "bytes": "c60564f6b00001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f664], 1"
    },
    {
     "address": "0x7255E8",
     "bytes": "a265f6b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f665], al"
    },
    {
     "address": "0x7255ED",
     "bytes": "c70558f6b000ec917e00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f658], 0x7e91ec"
    },
    {
     "address": "0x7255F7",
     "bytes": "c7056cf6b0000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f66c], 0xa"
    },
    {
     "address": "0x725601",
     "bytes": "a368f6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f668], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x725606",
     "bytes": "e87f410a00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x72560B",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x72560C",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x72560D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72560E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72560F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x725610",
     "bytes": "a15cf6b000",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [0xb0f65c]"
    },
    {
     "address": "0x725615",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    }
   ],
   "concrete_values": [
    "0x725610",
    "0x1",
    "0x7E91EC",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x725610",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x725610",
      "section": ".text",
      "file_offset": "0x325610",
      "first16": "a15cf6b0005333dbc70558f6b0000c92",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xB25610",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7E91EC",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7E91EC",
      "section": ".rdata",
      "file_offset": "0x3E91EC",
      "first16": "70024e0020034e00a0044e0090014e00",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBE91EC",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x725686",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e8ff400a00",
   "backward_start": "0x725486",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x725652",
      "bytes": "6890567200",
      "mnemonic": "push",
      "operands": "0x725690"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x72566D",
      "bytes": "c705f0f5b000ec917e00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xb0f5f0], 0x7e91ec"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x725649",
     "bytes": "5b",
     "mnemonic": "pop",
     "operands": "ebx"
    },
    {
     "address": "0x72564A",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x72564B",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72564C",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72564D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72564E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72564F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x725650",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x725652",
     "bytes": "6890567200",
     "mnemonic": "push",
     "operands": "0x725690"
    },
    {
     "address": "0x725657",
     "bytes": "a3f4f5b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f5f4], eax"
    },
    {
     "address": "0x72565C",
     "bytes": "a3f8f5b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f5f8], eax"
    },
    {
     "address": "0x725661",
     "bytes": "c605fcf5b00001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f5fc], 1"
    },
    {
     "address": "0x725668",
     "bytes": "a2fdf5b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f5fd], al"
    },
    {
     "address": "0x72566D",
     "bytes": "c705f0f5b000ec917e00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f5f0], 0x7e91ec"
    },
    {
     "address": "0x725677",
     "bytes": "c70504f6b0000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f604], 0xa"
    },
    {
     "address": "0x725681",
     "bytes": "a300f6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f600], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x725686",
     "bytes": "e8ff400a00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x72568B",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x72568C",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x72568D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72568E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72568F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x725690",
     "bytes": "a1f4f5b000",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [0xb0f5f4]"
    },
    {
     "address": "0x725695",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    }
   ],
   "concrete_values": [
    "0x725690",
    "0x1",
    "0x7E91EC",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x725690",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x725690",
      "section": ".text",
      "file_offset": "0x325690",
      "first16": "a1f4f5b0005333dbc705f0f5b0000c92",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xB25690",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7E91EC",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7E91EC",
      "section": ".rdata",
      "file_offset": "0x3E91EC",
      "first16": "70024e0020034e00a0044e0090014e00",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBE91EC",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x725706",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e87f400a00",
   "backward_start": "0x725506",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x7256D2",
      "bytes": "6810577200",
      "mnemonic": "push",
      "operands": "0x725710"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x7256ED",
      "bytes": "c705d8f5b000ec917e00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xb0f5d8], 0x7e91ec"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x7256C9",
     "bytes": "5b",
     "mnemonic": "pop",
     "operands": "ebx"
    },
    {
     "address": "0x7256CA",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x7256CB",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7256CC",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7256CD",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7256CE",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7256CF",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7256D0",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x7256D2",
     "bytes": "6810577200",
     "mnemonic": "push",
     "operands": "0x725710"
    },
    {
     "address": "0x7256D7",
     "bytes": "a3dcf5b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f5dc], eax"
    },
    {
     "address": "0x7256DC",
     "bytes": "a3e0f5b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f5e0], eax"
    },
    {
     "address": "0x7256E1",
     "bytes": "c605e4f5b00001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f5e4], 1"
    },
    {
     "address": "0x7256E8",
     "bytes": "a2e5f5b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f5e5], al"
    },
    {
     "address": "0x7256ED",
     "bytes": "c705d8f5b000ec917e00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f5d8], 0x7e91ec"
    },
    {
     "address": "0x7256F7",
     "bytes": "c705ecf5b0000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f5ec], 0xa"
    },
    {
     "address": "0x725701",
     "bytes": "a3e8f5b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f5e8], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x725706",
     "bytes": "e87f400a00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x72570B",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x72570C",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x72570D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72570E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72570F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x725710",
     "bytes": "a1dcf5b000",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [0xb0f5dc]"
    },
    {
     "address": "0x725715",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    }
   ],
   "concrete_values": [
    "0x725710",
    "0x1",
    "0x7E91EC",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x725710",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x725710",
      "section": ".text",
      "file_offset": "0x325710",
      "first16": "a1dcf5b0005333dbc705d8f5b0000c92",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xB25710",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7E91EC",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7E91EC",
      "section": ".rdata",
      "file_offset": "0x3E91EC",
      "first16": "70024e0020034e00a0044e0090014e00",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBE91EC",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x725786",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e8ff3f0a00",
   "backward_start": "0x725586",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x725752",
      "bytes": "6890577200",
      "mnemonic": "push",
      "operands": "0x725790"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x72576D",
      "bytes": "c705c8f6b000ec917e00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xb0f6c8], 0x7e91ec"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x725749",
     "bytes": "5b",
     "mnemonic": "pop",
     "operands": "ebx"
    },
    {
     "address": "0x72574A",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x72574B",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72574C",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72574D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72574E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72574F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x725750",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x725752",
     "bytes": "6890577200",
     "mnemonic": "push",
     "operands": "0x725790"
    },
    {
     "address": "0x725757",
     "bytes": "a3ccf6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f6cc], eax"
    },
    {
     "address": "0x72575C",
     "bytes": "a3d0f6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f6d0], eax"
    },
    {
     "address": "0x725761",
     "bytes": "c605d4f6b00001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f6d4], 1"
    },
    {
     "address": "0x725768",
     "bytes": "a2d5f6b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f6d5], al"
    },
    {
     "address": "0x72576D",
     "bytes": "c705c8f6b000ec917e00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f6c8], 0x7e91ec"
    },
    {
     "address": "0x725777",
     "bytes": "c705dcf6b0000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f6dc], 0xa"
    },
    {
     "address": "0x725781",
     "bytes": "a3d8f6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f6d8], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x725786",
     "bytes": "e8ff3f0a00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x72578B",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x72578C",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x72578D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72578E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72578F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x725790",
     "bytes": "a1ccf6b000",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [0xb0f6cc]"
    },
    {
     "address": "0x725795",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    }
   ],
   "concrete_values": [
    "0x725790",
    "0x1",
    "0x7E91EC",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x725790",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x725790",
      "section": ".text",
      "file_offset": "0x325790",
      "first16": "a1ccf6b0005333dbc705c8f6b0000c92",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xB25790",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7E91EC",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7E91EC",
      "section": ".rdata",
      "file_offset": "0x3E91EC",
      "first16": "70024e0020034e00a0044e0090014e00",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBE91EC",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x725806",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e87f3f0a00",
   "backward_start": "0x725606",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x7257D2",
      "bytes": "6810587200",
      "mnemonic": "push",
      "operands": "0x725810"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x7257ED",
      "bytes": "c705f0f6b000ec917e00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xb0f6f0], 0x7e91ec"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x7257C9",
     "bytes": "5b",
     "mnemonic": "pop",
     "operands": "ebx"
    },
    {
     "address": "0x7257CA",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x7257CB",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7257CC",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7257CD",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7257CE",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7257CF",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7257D0",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x7257D2",
     "bytes": "6810587200",
     "mnemonic": "push",
     "operands": "0x725810"
    },
    {
     "address": "0x7257D7",
     "bytes": "a3f4f6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f6f4], eax"
    },
    {
     "address": "0x7257DC",
     "bytes": "a3f8f6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f6f8], eax"
    },
    {
     "address": "0x7257E1",
     "bytes": "c605fcf6b00001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f6fc], 1"
    },
    {
     "address": "0x7257E8",
     "bytes": "a2fdf6b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f6fd], al"
    },
    {
     "address": "0x7257ED",
     "bytes": "c705f0f6b000ec917e00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f6f0], 0x7e91ec"
    },
    {
     "address": "0x7257F7",
     "bytes": "c70504f7b0000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f704], 0xa"
    },
    {
     "address": "0x725801",
     "bytes": "a300f7b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f700], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x725806",
     "bytes": "e87f3f0a00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x72580B",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x72580C",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x72580D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72580E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72580F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x725810",
     "bytes": "a1f4f6b000",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [0xb0f6f4]"
    },
    {
     "address": "0x725815",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    }
   ],
   "concrete_values": [
    "0x725810",
    "0x1",
    "0x7E91EC",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x725810",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x725810",
      "section": ".text",
      "file_offset": "0x325810",
      "first16": "a1f4f6b0005333dbc705f0f6b0000c92",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xB25810",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7E91EC",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7E91EC",
      "section": ".rdata",
      "file_offset": "0x3E91EC",
      "first16": "70024e0020034e00a0044e0090014e00",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBE91EC",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x725886",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e8ff3e0a00",
   "backward_start": "0x725686",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x725852",
      "bytes": "6890587200",
      "mnemonic": "push",
      "operands": "0x725890"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x72586D",
      "bytes": "c70598f6b000ec917e00",
      "mnemonic": "mov",
      "operands": "dword ptr [0xb0f698], 0x7e91ec"
     }
    ],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x725849",
     "bytes": "5b",
     "mnemonic": "pop",
     "operands": "ebx"
    },
    {
     "address": "0x72584A",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x72584B",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72584C",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72584D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72584E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72584F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x725850",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x725852",
     "bytes": "6890587200",
     "mnemonic": "push",
     "operands": "0x725890"
    },
    {
     "address": "0x725857",
     "bytes": "a39cf6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f69c], eax"
    },
    {
     "address": "0x72585C",
     "bytes": "a3a0f6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f6a0], eax"
    },
    {
     "address": "0x725861",
     "bytes": "c605a4f6b00001",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f6a4], 1"
    },
    {
     "address": "0x725868",
     "bytes": "a2a5f6b000",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb0f6a5], al"
    },
    {
     "address": "0x72586D",
     "bytes": "c70598f6b000ec917e00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f698], 0x7e91ec"
    },
    {
     "address": "0x725877",
     "bytes": "c705acf6b0000a000000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f6ac], 0xa"
    },
    {
     "address": "0x725881",
     "bytes": "a3a8f6b000",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb0f6a8], eax"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x725886",
     "bytes": "e8ff3e0a00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x72588B",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x72588C",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x72588D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72588E",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x72588F",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x725890",
     "bytes": "a19cf6b000",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [0xb0f69c]"
    },
    {
     "address": "0x725895",
     "bytes": "53",
     "mnemonic": "push",
     "operands": "ebx"
    }
   ],
   "concrete_values": [
    "0x725890",
    "0x1",
    "0x7E91EC",
    "0xA"
   ],
   "mapping": [
    {
     "value": "0x725890",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x725890",
      "section": ".text",
      "file_offset": "0x325890",
      "first16": "a19cf6b0005333dbc70598f6b0000c92",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xB25890",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0x7E91EC",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x7E91EC",
      "section": ".rdata",
      "file_offset": "0x3E91EC",
      "first16": "70024e0020034e00a0044e0090014e00",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xBE91EC",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    },
    {
     "value": "0xA",
     "absolute_va": {
      "mapped": false,
      "as_va": "0xA",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x40000A",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x797C5E",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e8271b0300",
   "backward_start": "0x797A5E",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x797C59",
      "bytes": "6820817900",
      "mnemonic": "push",
      "operands": "0x798120"
     }
    ],
    "push_reg": [
     {
      "address": "0x797C35",
      "bytes": "56",
      "mnemonic": "push",
      "operands": "esi"
     },
     {
      "address": "0x797C3C",
      "bytes": "57",
      "mnemonic": "push",
      "operands": "edi"
     }
    ],
    "mov_stack_slot": [],
    "global_load": [
     {
      "address": "0x797C30",
      "bytes": "a05469b700",
      "mnemonic": "mov",
      "operands": "al, byte ptr [0xb76954]"
     },
     {
      "address": "0x797C42",
      "bytes": "be1469b700",
      "mnemonic": "mov",
      "operands": "esi, 0xb76914"
     }
    ],
    "api_call_or_other": [
     {
      "address": "0x797C4E",
      "bytes": "e8cdc90100",
      "mnemonic": "call",
      "operands": "0x7b4620"
     }
    ]
   },
   "last_16_before_call": [
    {
     "address": "0x797C2A",
     "bytes": "0f85e2040000",
     "mnemonic": "jne",
     "operands": "0x798112"
    },
    {
     "address": "0x797C30",
     "bytes": "a05469b700",
     "mnemonic": "mov",
     "operands": "al, byte ptr [0xb76954]"
    },
    {
     "address": "0x797C35",
     "bytes": "56",
     "mnemonic": "push",
     "operands": "esi"
    },
    {
     "address": "0x797C36",
     "bytes": "a801",
     "mnemonic": "test",
     "operands": "al, 1"
    },
    {
     "address": "0x797C38",
     "bytes": "752d",
     "mnemonic": "jne",
     "operands": "0x797c67"
    },
    {
     "address": "0x797C3A",
     "bytes": "0c01",
     "mnemonic": "or",
     "operands": "al, 1"
    },
    {
     "address": "0x797C3C",
     "bytes": "57",
     "mnemonic": "push",
     "operands": "edi"
    },
    {
     "address": "0x797C3D",
     "bytes": "a25469b700",
     "mnemonic": "mov",
     "operands": "byte ptr [0xb76954], al"
    },
    {
     "address": "0x797C42",
     "bytes": "be1469b700",
     "mnemonic": "mov",
     "operands": "esi, 0xb76914"
    },
    {
     "address": "0x797C47",
     "bytes": "bf10000000",
     "mnemonic": "mov",
     "operands": "edi, 0x10"
    },
    {
     "address": "0x797C4C",
     "bytes": "8bce",
     "mnemonic": "mov",
     "operands": "ecx, esi"
    },
    {
     "address": "0x797C4E",
     "bytes": "e8cdc90100",
     "mnemonic": "call",
     "operands": "0x7b4620"
    },
    {
     "address": "0x797C53",
     "bytes": "83c604",
     "mnemonic": "add",
     "operands": "esi, 4"
    },
    {
     "address": "0x797C56",
     "bytes": "4f",
     "mnemonic": "dec",
     "operands": "edi"
    },
    {
     "address": "0x797C57",
     "bytes": "75f3",
     "mnemonic": "jne",
     "operands": "0x797c4c"
    },
    {
     "address": "0x797C59",
     "bytes": "6820817900",
     "mnemonic": "push",
     "operands": "0x798120"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x797C5E",
     "bytes": "e8271b0300",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x797C63",
     "bytes": "83c404",
     "mnemonic": "add",
     "operands": "esp, 4"
    },
    {
     "address": "0x797C66",
     "bytes": "5f",
     "mnemonic": "pop",
     "operands": "edi"
    },
    {
     "address": "0x797C67",
     "bytes": "6860cd8400",
     "mnemonic": "push",
     "operands": "0x84cd60"
    },
    {
     "address": "0x797C6C",
     "bytes": "b91469b700",
     "mnemonic": "mov",
     "operands": "ecx, 0xb76914"
    },
    {
     "address": "0x797C71",
     "bytes": "e8cadd0100",
     "mnemonic": "call",
     "operands": "0x7b5a40"
    },
    {
     "address": "0x797C76",
     "bytes": "b91869b700",
     "mnemonic": "mov",
     "operands": "ecx, 0xb76918"
    },
    {
     "address": "0x797C7B",
     "bytes": "6854cd8400",
     "mnemonic": "push",
     "operands": "0x84cd54"
    }
   ],
   "concrete_values": [
    "0x798120"
   ],
   "mapping": [
    {
     "value": "0x798120",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x798120",
      "section": ".text",
      "file_offset": "0x398120",
      "first16": "5657be5469b700bf1000000083ee048b",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0xB98120",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x7B009F",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e8e6960100",
   "backward_start": "0x7AFE9F",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x7B0063",
      "bytes": "6a01",
      "mnemonic": "push",
      "operands": "1"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x7B005D",
     "bytes": "3bcf",
     "mnemonic": "cmp",
     "operands": "ecx, edi"
    },
    {
     "address": "0x7B005F",
     "bytes": "7406",
     "mnemonic": "je",
     "operands": "0x7b0067"
    },
    {
     "address": "0x7B0061",
     "bytes": "8b01",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [ecx]"
    },
    {
     "address": "0x7B0063",
     "bytes": "6a01",
     "mnemonic": "push",
     "operands": "1"
    },
    {
     "address": "0x7B0065",
     "bytes": "ff10",
     "mnemonic": "call",
     "operands": "dword ptr [eax]"
    },
    {
     "address": "0x7B0067",
     "bytes": "5f",
     "mnemonic": "pop",
     "operands": "edi"
    },
    {
     "address": "0x7B0068",
     "bytes": "5e",
     "mnemonic": "pop",
     "operands": "esi"
    },
    {
     "address": "0x7B0069",
     "bytes": "5d",
     "mnemonic": "pop",
     "operands": "ebp"
    },
    {
     "address": "0x7B006A",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x7B006C",
     "bytes": "5b",
     "mnemonic": "pop",
     "operands": "ebx"
    },
    {
     "address": "0x7B006D",
     "bytes": "81c42c010000",
     "mnemonic": "add",
     "operands": "esp, 0x12c"
    },
    {
     "address": "0x7B0073",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x7B0074",
     "bytes": "f5",
     "mnemonic": "cmc",
     "operands": ""
    },
    {
     "address": "0x7B0075",
     "bytes": "fd",
     "mnemonic": "std",
     "operands": ""
    },
    {
     "address": "0x7B0076",
     "bytes": "7a00",
     "mnemonic": "jp",
     "operands": "0x7b0078"
    },
    {
     "address": "0x7B0078",
     "bytes": "4b",
     "mnemonic": "dec",
     "operands": "ebx"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x7B009F",
     "bytes": "e8e6960100",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x7B00A4",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x7B00A5",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x7B00A6",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7B00A7",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7B00A8",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7B00A9",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7B00AA",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    }
   ],
   "concrete_values": [
    "0x1"
   ],
   "mapping": [
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x7B00DF",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e8a6960100",
   "backward_start": "0x7AFEDF",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x7B0063",
      "bytes": "6a01",
      "mnemonic": "push",
      "operands": "1"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x7B005D",
     "bytes": "3bcf",
     "mnemonic": "cmp",
     "operands": "ecx, edi"
    },
    {
     "address": "0x7B005F",
     "bytes": "7406",
     "mnemonic": "je",
     "operands": "0x7b0067"
    },
    {
     "address": "0x7B0061",
     "bytes": "8b01",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [ecx]"
    },
    {
     "address": "0x7B0063",
     "bytes": "6a01",
     "mnemonic": "push",
     "operands": "1"
    },
    {
     "address": "0x7B0065",
     "bytes": "ff10",
     "mnemonic": "call",
     "operands": "dword ptr [eax]"
    },
    {
     "address": "0x7B0067",
     "bytes": "5f",
     "mnemonic": "pop",
     "operands": "edi"
    },
    {
     "address": "0x7B0068",
     "bytes": "5e",
     "mnemonic": "pop",
     "operands": "esi"
    },
    {
     "address": "0x7B0069",
     "bytes": "5d",
     "mnemonic": "pop",
     "operands": "ebp"
    },
    {
     "address": "0x7B006A",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x7B006C",
     "bytes": "5b",
     "mnemonic": "pop",
     "operands": "ebx"
    },
    {
     "address": "0x7B006D",
     "bytes": "81c42c010000",
     "mnemonic": "add",
     "operands": "esp, 0x12c"
    },
    {
     "address": "0x7B0073",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x7B0074",
     "bytes": "f5",
     "mnemonic": "cmc",
     "operands": ""
    },
    {
     "address": "0x7B0075",
     "bytes": "fd",
     "mnemonic": "std",
     "operands": ""
    },
    {
     "address": "0x7B0076",
     "bytes": "7a00",
     "mnemonic": "jp",
     "operands": "0x7b0078"
    },
    {
     "address": "0x7B0078",
     "bytes": "4b",
     "mnemonic": "dec",
     "operands": "ebx"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x7B00DF",
     "bytes": "e8a6960100",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x7B00E4",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x7B00E5",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x7B00E6",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7B00E7",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7B00E8",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7B00E9",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7B00EA",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    }
   ],
   "concrete_values": [
    "0x1"
   ],
   "mapping": [
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x7B0129",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e85c960100",
   "backward_start": "0x7AFF29",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x7B0063",
      "bytes": "6a01",
      "mnemonic": "push",
      "operands": "1"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x7B005D",
     "bytes": "3bcf",
     "mnemonic": "cmp",
     "operands": "ecx, edi"
    },
    {
     "address": "0x7B005F",
     "bytes": "7406",
     "mnemonic": "je",
     "operands": "0x7b0067"
    },
    {
     "address": "0x7B0061",
     "bytes": "8b01",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [ecx]"
    },
    {
     "address": "0x7B0063",
     "bytes": "6a01",
     "mnemonic": "push",
     "operands": "1"
    },
    {
     "address": "0x7B0065",
     "bytes": "ff10",
     "mnemonic": "call",
     "operands": "dword ptr [eax]"
    },
    {
     "address": "0x7B0067",
     "bytes": "5f",
     "mnemonic": "pop",
     "operands": "edi"
    },
    {
     "address": "0x7B0068",
     "bytes": "5e",
     "mnemonic": "pop",
     "operands": "esi"
    },
    {
     "address": "0x7B0069",
     "bytes": "5d",
     "mnemonic": "pop",
     "operands": "ebp"
    },
    {
     "address": "0x7B006A",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x7B006C",
     "bytes": "5b",
     "mnemonic": "pop",
     "operands": "ebx"
    },
    {
     "address": "0x7B006D",
     "bytes": "81c42c010000",
     "mnemonic": "add",
     "operands": "esp, 0x12c"
    },
    {
     "address": "0x7B0073",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x7B0074",
     "bytes": "f5",
     "mnemonic": "cmc",
     "operands": ""
    },
    {
     "address": "0x7B0075",
     "bytes": "fd",
     "mnemonic": "std",
     "operands": ""
    },
    {
     "address": "0x7B0076",
     "bytes": "7a00",
     "mnemonic": "jp",
     "operands": "0x7b0078"
    },
    {
     "address": "0x7B0078",
     "bytes": "4b",
     "mnemonic": "dec",
     "operands": "ebx"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x7B0129",
     "bytes": "e85c960100",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x7B012E",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x7B012F",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x7B0130",
     "bytes": "c705587fb700ec707f00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb77f58], 0x7f70ec"
    },
    {
     "address": "0x7B013A",
     "bytes": "b9587fb700",
     "mnemonic": "mov",
     "operands": "ecx, 0xb77f58"
    },
    {
     "address": "0x7B013F",
     "bytes": "e91cd3eaff",
     "mnemonic": "jmp",
     "operands": "0x65d460"
    },
    {
     "address": "0x7B0144",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7B0145",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    }
   ],
   "concrete_values": [
    "0x1"
   ],
   "mapping": [
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x7B0169",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e81c960100",
   "backward_start": "0x7AFF69",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x7B0063",
      "bytes": "6a01",
      "mnemonic": "push",
      "operands": "1"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x7B005D",
     "bytes": "3bcf",
     "mnemonic": "cmp",
     "operands": "ecx, edi"
    },
    {
     "address": "0x7B005F",
     "bytes": "7406",
     "mnemonic": "je",
     "operands": "0x7b0067"
    },
    {
     "address": "0x7B0061",
     "bytes": "8b01",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [ecx]"
    },
    {
     "address": "0x7B0063",
     "bytes": "6a01",
     "mnemonic": "push",
     "operands": "1"
    },
    {
     "address": "0x7B0065",
     "bytes": "ff10",
     "mnemonic": "call",
     "operands": "dword ptr [eax]"
    },
    {
     "address": "0x7B0067",
     "bytes": "5f",
     "mnemonic": "pop",
     "operands": "edi"
    },
    {
     "address": "0x7B0068",
     "bytes": "5e",
     "mnemonic": "pop",
     "operands": "esi"
    },
    {
     "address": "0x7B0069",
     "bytes": "5d",
     "mnemonic": "pop",
     "operands": "ebp"
    },
    {
     "address": "0x7B006A",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x7B006C",
     "bytes": "5b",
     "mnemonic": "pop",
     "operands": "ebx"
    },
    {
     "address": "0x7B006D",
     "bytes": "81c42c010000",
     "mnemonic": "add",
     "operands": "esp, 0x12c"
    },
    {
     "address": "0x7B0073",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x7B0074",
     "bytes": "f5",
     "mnemonic": "cmc",
     "operands": ""
    },
    {
     "address": "0x7B0075",
     "bytes": "fd",
     "mnemonic": "std",
     "operands": ""
    },
    {
     "address": "0x7B0076",
     "bytes": "7a00",
     "mnemonic": "jp",
     "operands": "0x7b0078"
    },
    {
     "address": "0x7B0078",
     "bytes": "4b",
     "mnemonic": "dec",
     "operands": "ebx"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x7B0169",
     "bytes": "e81c960100",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x7B016E",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x7B016F",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x7B0170",
     "bytes": "c705707fb700ec707f00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb77f70], 0x7f70ec"
    },
    {
     "address": "0x7B017A",
     "bytes": "b9707fb700",
     "mnemonic": "mov",
     "operands": "ecx, 0xb77f70"
    },
    {
     "address": "0x7B017F",
     "bytes": "e9dcd2eaff",
     "mnemonic": "jmp",
     "operands": "0x65d460"
    },
    {
     "address": "0x7B0184",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7B0185",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    }
   ],
   "concrete_values": [
    "0x1"
   ],
   "mapping": [
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x7B01A9",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e8dc950100",
   "backward_start": "0x7AFFA9",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x7B0063",
      "bytes": "6a01",
      "mnemonic": "push",
      "operands": "1"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x7B005D",
     "bytes": "3bcf",
     "mnemonic": "cmp",
     "operands": "ecx, edi"
    },
    {
     "address": "0x7B005F",
     "bytes": "7406",
     "mnemonic": "je",
     "operands": "0x7b0067"
    },
    {
     "address": "0x7B0061",
     "bytes": "8b01",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [ecx]"
    },
    {
     "address": "0x7B0063",
     "bytes": "6a01",
     "mnemonic": "push",
     "operands": "1"
    },
    {
     "address": "0x7B0065",
     "bytes": "ff10",
     "mnemonic": "call",
     "operands": "dword ptr [eax]"
    },
    {
     "address": "0x7B0067",
     "bytes": "5f",
     "mnemonic": "pop",
     "operands": "edi"
    },
    {
     "address": "0x7B0068",
     "bytes": "5e",
     "mnemonic": "pop",
     "operands": "esi"
    },
    {
     "address": "0x7B0069",
     "bytes": "5d",
     "mnemonic": "pop",
     "operands": "ebp"
    },
    {
     "address": "0x7B006A",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x7B006C",
     "bytes": "5b",
     "mnemonic": "pop",
     "operands": "ebx"
    },
    {
     "address": "0x7B006D",
     "bytes": "81c42c010000",
     "mnemonic": "add",
     "operands": "esp, 0x12c"
    },
    {
     "address": "0x7B0073",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x7B0074",
     "bytes": "f5",
     "mnemonic": "cmc",
     "operands": ""
    },
    {
     "address": "0x7B0075",
     "bytes": "fd",
     "mnemonic": "std",
     "operands": ""
    },
    {
     "address": "0x7B0076",
     "bytes": "7a00",
     "mnemonic": "jp",
     "operands": "0x7b0078"
    },
    {
     "address": "0x7B0078",
     "bytes": "4b",
     "mnemonic": "dec",
     "operands": "ebx"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x7B01A9",
     "bytes": "e8dc950100",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x7B01AE",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x7B01AF",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x7B01B0",
     "bytes": "c705687fb700246f7f00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb77f68], 0x7f6f24"
    },
    {
     "address": "0x7B01BA",
     "bytes": "b9687fb700",
     "mnemonic": "mov",
     "operands": "ecx, 0xb77f68"
    },
    {
     "address": "0x7B01BF",
     "bytes": "e99cd2eaff",
     "mnemonic": "jmp",
     "operands": "0x65d460"
    },
    {
     "address": "0x7B01C4",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7B01C5",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    }
   ],
   "concrete_values": [
    "0x1"
   ],
   "mapping": [
    {
     "value": "0x1",
     "absolute_va": {
      "mapped": false,
      "as_va": "0x1",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "negative_rva"
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x400001",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x7B01E9",
   "target": "0x7C978A",
   "r373_class": "unknown",
   "r373_value": null,
   "call_bytes_5": "e89c950100",
   "backward_start": "0x7AFFE9",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "no_explicit_argument",
   "evidence": {
    "push_imm": [],
    "push_reg": [],
    "mov_stack_slot": [],
    "global_load": [],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x7AFFE9",
     "bytes": "fe83c606e9eb",
     "mnemonic": "inc",
     "operands": "byte ptr [ebx - 0x1416f93a]"
    },
    {
     "address": "0x7AFFEF",
     "bytes": "fd",
     "mnemonic": "std",
     "operands": ""
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x7B01E9",
     "bytes": "e89c950100",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x7B01EE",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x7B01EF",
     "bytes": "c3",
     "mnemonic": "ret",
     "operands": ""
    },
    {
     "address": "0x7B01F0",
     "bytes": "c705787fb700246f7f00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xb77f78], 0x7f6f24"
    },
    {
     "address": "0x7B01FA",
     "bytes": "b9787fb700",
     "mnemonic": "mov",
     "operands": "ecx, 0xb77f78"
    },
    {
     "address": "0x7B01FF",
     "bytes": "e95cd2eaff",
     "mnemonic": "jmp",
     "operands": "0x65d460"
    },
    {
     "address": "0x7B0204",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x7B0205",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    }
   ],
   "concrete_values": [],
   "mapping": []
  },
  {
   "call_site": "0x41CBBA",
   "target": "0x7C978A",
   "r373_class": "register_derived",
   "r373_value": "0x7FFF",
   "call_bytes_5": "e8cbcb3a00",
   "backward_start": "0x41C9BA",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x41CB7F",
      "bytes": "68d0cb4100",
      "mnemonic": "push",
      "operands": "0x41cbd0"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [
     {
      "address": "0x41CB88",
      "bytes": "6689442404",
      "mnemonic": "mov",
      "operands": "word ptr [esp + 4], ax"
     },
     {
      "address": "0x41CB8D",
      "bytes": "6689442406",
      "mnemonic": "mov",
      "operands": "word ptr [esp + 6], ax"
     },
     {
      "address": "0x41CBA6",
      "bytes": "6689442404",
      "mnemonic": "mov",
      "operands": "word ptr [esp + 4], ax"
     },
     {
      "address": "0x41CBAB",
      "bytes": "6689442406",
      "mnemonic": "mov",
      "operands": "word ptr [esp + 6], ax"
     }
    ],
    "global_load": [],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x41CB79",
     "bytes": "84c8",
     "mnemonic": "test",
     "operands": "al, cl"
    },
    {
     "address": "0x41CB7B",
     "bytes": "7545",
     "mnemonic": "jne",
     "operands": "0x41cbc2"
    },
    {
     "address": "0x41CB7D",
     "bytes": "8ad1",
     "mnemonic": "mov",
     "operands": "dl, cl"
    },
    {
     "address": "0x41CB7F",
     "bytes": "68d0cb4100",
     "mnemonic": "push",
     "operands": "0x41cbd0"
    },
    {
     "address": "0x41CB84",
     "bytes": "0ad0",
     "mnemonic": "or",
     "operands": "dl, al"
    },
    {
     "address": "0x41CB86",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x41CB88",
     "bytes": "6689442404",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 4], ax"
    },
    {
     "address": "0x41CB8D",
     "bytes": "6689442406",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 6], ax"
    },
    {
     "address": "0x41CB92",
     "bytes": "8b442404",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [esp + 4]"
    },
    {
     "address": "0x41CB96",
     "bytes": "8815389f8800",
     "mnemonic": "mov",
     "operands": "byte ptr [0x889f38], dl"
    },
    {
     "address": "0x41CB9C",
     "bytes": "a3209f8800",
     "mnemonic": "mov",
     "operands": "dword ptr [0x889f20], eax"
    },
    {
     "address": "0x41CBA1",
     "bytes": "b8ff7f0000",
     "mnemonic": "mov",
     "operands": "eax, 0x7fff"
    },
    {
     "address": "0x41CBA6",
     "bytes": "6689442404",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 4], ax"
    },
    {
     "address": "0x41CBAB",
     "bytes": "6689442406",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 6], ax"
    },
    {
     "address": "0x41CBB0",
     "bytes": "8b4c2404",
     "mnemonic": "mov",
     "operands": "ecx, dword ptr [esp + 4]"
    },
    {
     "address": "0x41CBB4",
     "bytes": "890d249f8800",
     "mnemonic": "mov",
     "operands": "dword ptr [0x889f24], ecx"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x41CBBA",
     "bytes": "e8cbcb3a00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x41CBBF",
     "bytes": "83c404",
     "mnemonic": "add",
     "operands": "esp, 4"
    },
    {
     "address": "0x41CBC2",
     "bytes": "b8209f8800",
     "mnemonic": "mov",
     "operands": "eax, 0x889f20"
    },
    {
     "address": "0x41CBC7",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x41CBC8",
     "bytes": "c20400",
     "mnemonic": "ret",
     "operands": "4"
    },
    {
     "address": "0x41CBCB",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x41CBCC",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x41CBCD",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    }
   ],
   "concrete_values": [
    "0x41CBD0"
   ],
   "mapping": [
    {
     "value": "0x41CBD0",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x41CBD0",
      "section": ".text",
      "file_offset": "0x1CBD0",
      "first16": "c3909090909090909090909090909090",
      "error": null
     },
     "rva_interpretation": {
      "mapped": true,
      "as_va": "0x81CBD0",
      "section": ".data",
      "file_offset": "0x41CBD0",
      "first16": "00000000000000000000000000000000",
      "error": null
     }
    }
   ]
  },
  {
   "call_site": "0x523C6A",
   "target": "0x7C978A",
   "r373_class": "register_derived",
   "r373_value": "0x7FFF",
   "call_bytes_5": "e81b5b2a00",
   "backward_start": "0x523A6A",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x523C2F",
      "bytes": "68803c5200",
      "mnemonic": "push",
      "operands": "0x523c80"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [
     {
      "address": "0x523C38",
      "bytes": "6689442404",
      "mnemonic": "mov",
      "operands": "word ptr [esp + 4], ax"
     },
     {
      "address": "0x523C3D",
      "bytes": "6689442406",
      "mnemonic": "mov",
      "operands": "word ptr [esp + 6], ax"
     },
     {
      "address": "0x523C56",
      "bytes": "6689442404",
      "mnemonic": "mov",
      "operands": "word ptr [esp + 4], ax"
     },
     {
      "address": "0x523C5B",
      "bytes": "6689442406",
      "mnemonic": "mov",
      "operands": "word ptr [esp + 6], ax"
     }
    ],
    "global_load": [],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x523C29",
     "bytes": "84c8",
     "mnemonic": "test",
     "operands": "al, cl"
    },
    {
     "address": "0x523C2B",
     "bytes": "7545",
     "mnemonic": "jne",
     "operands": "0x523c72"
    },
    {
     "address": "0x523C2D",
     "bytes": "8ad1",
     "mnemonic": "mov",
     "operands": "dl, cl"
    },
    {
     "address": "0x523C2F",
     "bytes": "68803c5200",
     "mnemonic": "push",
     "operands": "0x523c80"
    },
    {
     "address": "0x523C34",
     "bytes": "0ad0",
     "mnemonic": "or",
     "operands": "dl, al"
    },
    {
     "address": "0x523C36",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x523C38",
     "bytes": "6689442404",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 4], ax"
    },
    {
     "address": "0x523C3D",
     "bytes": "6689442406",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 6], ax"
    },
    {
     "address": "0x523C42",
     "bytes": "8b442404",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [esp + 4]"
    },
    {
     "address": "0x523C46",
     "bytes": "8815c8f2a800",
     "mnemonic": "mov",
     "operands": "byte ptr [0xa8f2c8], dl"
    },
    {
     "address": "0x523C4C",
     "bytes": "a38cf2a800",
     "mnemonic": "mov",
     "operands": "dword ptr [0xa8f28c], eax"
    },
    {
     "address": "0x523C51",
     "bytes": "b8ff7f0000",
     "mnemonic": "mov",
     "operands": "eax, 0x7fff"
    },
    {
     "address": "0x523C56",
     "bytes": "6689442404",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 4], ax"
    },
    {
     "address": "0x523C5B",
     "bytes": "6689442406",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 6], ax"
    },
    {
     "address": "0x523C60",
     "bytes": "8b4c2404",
     "mnemonic": "mov",
     "operands": "ecx, dword ptr [esp + 4]"
    },
    {
     "address": "0x523C64",
     "bytes": "890d90f2a800",
     "mnemonic": "mov",
     "operands": "dword ptr [0xa8f290], ecx"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x523C6A",
     "bytes": "e81b5b2a00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x523C6F",
     "bytes": "83c404",
     "mnemonic": "add",
     "operands": "esp, 4"
    },
    {
     "address": "0x523C72",
     "bytes": "b88cf2a800",
     "mnemonic": "mov",
     "operands": "eax, 0xa8f28c"
    },
    {
     "address": "0x523C77",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x523C78",
     "bytes": "c20400",
     "mnemonic": "ret",
     "operands": "4"
    },
    {
     "address": "0x523C7B",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x523C7C",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x523C7D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    }
   ],
   "concrete_values": [
    "0x523C80"
   ],
   "mapping": [
    {
     "value": "0x523C80",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x523C80",
      "section": ".text",
      "file_offset": "0x123C80",
      "first16": "c3909090909090909090909090909090",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x923C80",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x5F768A",
   "target": "0x7C978A",
   "r373_class": "register_derived",
   "r373_value": "0x7FFF",
   "call_bytes_5": "e8fb201d00",
   "backward_start": "0x5F748A",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x5F764F",
      "bytes": "68a0765f00",
      "mnemonic": "push",
      "operands": "0x5f76a0"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [
     {
      "address": "0x5F7658",
      "bytes": "6689442404",
      "mnemonic": "mov",
      "operands": "word ptr [esp + 4], ax"
     },
     {
      "address": "0x5F765D",
      "bytes": "6689442406",
      "mnemonic": "mov",
      "operands": "word ptr [esp + 6], ax"
     },
     {
      "address": "0x5F7676",
      "bytes": "6689442404",
      "mnemonic": "mov",
      "operands": "word ptr [esp + 4], ax"
     },
     {
      "address": "0x5F767B",
      "bytes": "6689442406",
      "mnemonic": "mov",
      "operands": "word ptr [esp + 6], ax"
     }
    ],
    "global_load": [],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x5F7649",
     "bytes": "84c8",
     "mnemonic": "test",
     "operands": "al, cl"
    },
    {
     "address": "0x5F764B",
     "bytes": "7545",
     "mnemonic": "jne",
     "operands": "0x5f7692"
    },
    {
     "address": "0x5F764D",
     "bytes": "8ad1",
     "mnemonic": "mov",
     "operands": "dl, cl"
    },
    {
     "address": "0x5F764F",
     "bytes": "68a0765f00",
     "mnemonic": "push",
     "operands": "0x5f76a0"
    },
    {
     "address": "0x5F7654",
     "bytes": "0ad0",
     "mnemonic": "or",
     "operands": "dl, al"
    },
    {
     "address": "0x5F7656",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x5F7658",
     "bytes": "6689442404",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 4], ax"
    },
    {
     "address": "0x5F765D",
     "bytes": "6689442406",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 6], ax"
    },
    {
     "address": "0x5F7662",
     "bytes": "8b442404",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [esp + 4]"
    },
    {
     "address": "0x5F7666",
     "bytes": "88155c14ac00",
     "mnemonic": "mov",
     "operands": "byte ptr [0xac145c], dl"
    },
    {
     "address": "0x5F766C",
     "bytes": "a33814ac00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xac1438], eax"
    },
    {
     "address": "0x5F7671",
     "bytes": "b8ff7f0000",
     "mnemonic": "mov",
     "operands": "eax, 0x7fff"
    },
    {
     "address": "0x5F7676",
     "bytes": "6689442404",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 4], ax"
    },
    {
     "address": "0x5F767B",
     "bytes": "6689442406",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 6], ax"
    },
    {
     "address": "0x5F7680",
     "bytes": "8b4c2404",
     "mnemonic": "mov",
     "operands": "ecx, dword ptr [esp + 4]"
    },
    {
     "address": "0x5F7684",
     "bytes": "890d3c14ac00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xac143c], ecx"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x5F768A",
     "bytes": "e8fb201d00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x5F768F",
     "bytes": "83c404",
     "mnemonic": "add",
     "operands": "esp, 4"
    },
    {
     "address": "0x5F7692",
     "bytes": "b83814ac00",
     "mnemonic": "mov",
     "operands": "eax, 0xac1438"
    },
    {
     "address": "0x5F7697",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x5F7698",
     "bytes": "c20400",
     "mnemonic": "ret",
     "operands": "4"
    },
    {
     "address": "0x5F769B",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5F769C",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5F769D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    }
   ],
   "concrete_values": [
    "0x5F76A0"
   ],
   "mapping": [
    {
     "value": "0x5F76A0",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x5F76A0",
      "section": ".text",
      "file_offset": "0x1F76A0",
      "first16": "c3909090909090909090909090909090",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x9F76A0",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  },
  {
   "call_site": "0x5FE50A",
   "target": "0x7C978A",
   "r373_class": "register_derived",
   "r373_value": "0x7FFF",
   "call_bytes_5": "e87bb21c00",
   "backward_start": "0x5FE30A",
   "backward_start_why": "window_cap_fallback",
   "backward_bytes": 512,
   "forward_bytes": 64,
   "argument_shape": "push_imm",
   "evidence": {
    "push_imm": [
     {
      "address": "0x5FE4CF",
      "bytes": "6820e55f00",
      "mnemonic": "push",
      "operands": "0x5fe520"
     }
    ],
    "push_reg": [],
    "mov_stack_slot": [
     {
      "address": "0x5FE4D8",
      "bytes": "6689442404",
      "mnemonic": "mov",
      "operands": "word ptr [esp + 4], ax"
     },
     {
      "address": "0x5FE4DD",
      "bytes": "6689442406",
      "mnemonic": "mov",
      "operands": "word ptr [esp + 6], ax"
     },
     {
      "address": "0x5FE4F6",
      "bytes": "6689442404",
      "mnemonic": "mov",
      "operands": "word ptr [esp + 4], ax"
     },
     {
      "address": "0x5FE4FB",
      "bytes": "6689442406",
      "mnemonic": "mov",
      "operands": "word ptr [esp + 6], ax"
     }
    ],
    "global_load": [],
    "api_call_or_other": []
   },
   "last_16_before_call": [
    {
     "address": "0x5FE4C9",
     "bytes": "84c8",
     "mnemonic": "test",
     "operands": "al, cl"
    },
    {
     "address": "0x5FE4CB",
     "bytes": "7545",
     "mnemonic": "jne",
     "operands": "0x5fe512"
    },
    {
     "address": "0x5FE4CD",
     "bytes": "8ad1",
     "mnemonic": "mov",
     "operands": "dl, cl"
    },
    {
     "address": "0x5FE4CF",
     "bytes": "6820e55f00",
     "mnemonic": "push",
     "operands": "0x5fe520"
    },
    {
     "address": "0x5FE4D4",
     "bytes": "0ad0",
     "mnemonic": "or",
     "operands": "dl, al"
    },
    {
     "address": "0x5FE4D6",
     "bytes": "33c0",
     "mnemonic": "xor",
     "operands": "eax, eax"
    },
    {
     "address": "0x5FE4D8",
     "bytes": "6689442404",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 4], ax"
    },
    {
     "address": "0x5FE4DD",
     "bytes": "6689442406",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 6], ax"
    },
    {
     "address": "0x5FE4E2",
     "bytes": "8b442404",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [esp + 4]"
    },
    {
     "address": "0x5FE4E6",
     "bytes": "8815e815ac00",
     "mnemonic": "mov",
     "operands": "byte ptr [0xac15e8], dl"
    },
    {
     "address": "0x5FE4EC",
     "bytes": "a34016ac00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xac1640], eax"
    },
    {
     "address": "0x5FE4F1",
     "bytes": "b8ff7f0000",
     "mnemonic": "mov",
     "operands": "eax, 0x7fff"
    },
    {
     "address": "0x5FE4F6",
     "bytes": "6689442404",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 4], ax"
    },
    {
     "address": "0x5FE4FB",
     "bytes": "6689442406",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 6], ax"
    },
    {
     "address": "0x5FE500",
     "bytes": "8b4c2404",
     "mnemonic": "mov",
     "operands": "ecx, dword ptr [esp + 4]"
    },
    {
     "address": "0x5FE504",
     "bytes": "890d4416ac00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xac1644], ecx"
    }
   ],
   "first_8_after_call": [
    {
     "address": "0x5FE50A",
     "bytes": "e87bb21c00",
     "mnemonic": "call",
     "operands": "0x7c978a"
    },
    {
     "address": "0x5FE50F",
     "bytes": "83c404",
     "mnemonic": "add",
     "operands": "esp, 4"
    },
    {
     "address": "0x5FE512",
     "bytes": "b84016ac00",
     "mnemonic": "mov",
     "operands": "eax, 0xac1640"
    },
    {
     "address": "0x5FE517",
     "bytes": "59",
     "mnemonic": "pop",
     "operands": "ecx"
    },
    {
     "address": "0x5FE518",
     "bytes": "c20400",
     "mnemonic": "ret",
     "operands": "4"
    },
    {
     "address": "0x5FE51B",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5FE51C",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    },
    {
     "address": "0x5FE51D",
     "bytes": "90",
     "mnemonic": "nop",
     "operands": ""
    }
   ],
   "concrete_values": [
    "0x5FE520"
   ],
   "mapping": [
    {
     "value": "0x5FE520",
     "absolute_va": {
      "mapped": true,
      "as_va": "0x5FE520",
      "section": ".text",
      "file_offset": "0x1FE520",
      "first16": "c3909090909090909090909090909090",
      "error": null
     },
     "rva_interpretation": {
      "mapped": false,
      "as_va": "0x9FE520",
      "section": null,
      "file_offset": null,
      "first16": null,
      "error": "unmapped"
     }
    }
   ]
  }
 ],
 "class_counts": {
  "global_load": 1,
  "push_imm": 39,
  "no_explicit_argument": 1
 },
 "shape_groups": [
  {
   "shape_bytes": "bc8bb7008b44240889018305bc8bb700048bf0e8442700008bc65ec3ff742404",
   "count": 1,
   "call_sites": [
    "0x7C978E"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a205ed8900c705f8ec890018537e00c7050ced89000a000000a308ed8900",
   "count": 1,
   "call_sites": [
    "0x48E6D6"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a21d3d8b00c705103d8b00f4447e00c705243d8b000a000000a3203d8b00",
   "count": 1,
   "call_sites": [
    "0x4D0786"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "33c06820084d00a3c03c8b00a3c43c8b00a3c83c8b00a2cc3c8b00a3d03c8b00",
   "count": 1,
   "call_sites": [
    "0x4D0810"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "9090b9a4f2ab00e846b210006820da5b00a3a0f2ab00c705a8f2ab0000000000",
   "count": 1,
   "call_sites": [
    "0x5BDA0E"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a29df3ab00c70590f3ab00b4e07e00c705a4f3ab000a000000a3a0f3ab00",
   "count": 1,
   "call_sites": [
    "0x5BF806"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "52b0002c0c7f00c705e452b0000a000000a3e052b000a2e852b000a3ec52b000",
   "count": 1,
   "call_sites": [
    "0x663840"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "52b00084c875218ad1b9c052b0000ad08815a852b000e8e8a9edff6880436600",
   "count": 1,
   "call_sites": [
    "0x6642CD"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a2fdb5b000c705f0b5b0005c317f00c70504b6b0000a000000a300b6b000",
   "count": 1,
   "call_sites": [
    "0x6AF156"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a25db6b000c70550b6b0007c327f00c70564b6b0000a000000a360b6b000",
   "count": 1,
   "call_sites": [
    "0x6B23E6"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a28db8b000c70580b8b000e4357f00c70594b8b0000a000000a390b8b000",
   "count": 1,
   "call_sites": [
    "0x6B6C46"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "b000a80175228ad06820a26b0080ca01c70548b9b00000000000881530b9b000",
   "count": 1,
   "call_sites": [
    "0x6BA174"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a295bcb000c70588bcb00028377f00c7059cbcb0000a000000a398bcb000",
   "count": 1,
   "call_sites": [
    "0x6BB296"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "63efffa3004e8800eb0ac705004e8800000000008bcee874b8dbff68c0e16b00",
   "count": 1,
   "call_sites": [
    "0x6BD841"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a22de7b000c70520e7b000a4a57e00c70534e7b0000a000000a330e7b000",
   "count": 1,
   "call_sites": [
    "0x6E4D96"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a28de7b000c70580e7b00058457f00c70594e7b0000a000000a390e7b000",
   "count": 1,
   "call_sites": [
    "0x6E5B16"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "33c068806a6e00a340e8b000a344e8b000a348e8b000a24ce8b000a350e8b000",
   "count": 1,
   "call_sites": [
    "0x6E6A70"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a2f5f4b000c705e8f4b000bc567f00c705fcf4b0000a000000a3f8f4b000",
   "count": 1,
   "call_sites": [
    "0x721676"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a22df7b000c70520f7b000ec917e00c70534f7b0000a000000a330f7b000",
   "count": 1,
   "call_sites": [
    "0x725306"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a27df6b000c70570f6b000ec917e00c70584f6b0000a000000a380f6b000",
   "count": 1,
   "call_sites": [
    "0x725386"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a225f6b000c70518f6b000ec917e00c7052cf6b0000a000000a328f6b000",
   "count": 1,
   "call_sites": [
    "0x725406"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a215f7b000c70508f7b000ec917e00c7051cf7b0000a000000a318f7b000",
   "count": 1,
   "call_sites": [
    "0x725486"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a2c5f5b000c705b8f5b000ec917e00c705ccf5b0000a000000a3c8f5b000",
   "count": 1,
   "call_sites": [
    "0x725506"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a24df6b000c70540f6b000ec917e00c70554f6b0000a000000a350f6b000",
   "count": 1,
   "call_sites": [
    "0x725586"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a265f6b000c70558f6b000ec917e00c7056cf6b0000a000000a368f6b000",
   "count": 1,
   "call_sites": [
    "0x725606"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a2fdf5b000c705f0f5b000ec917e00c70504f6b0000a000000a300f6b000",
   "count": 1,
   "call_sites": [
    "0x725686"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a2e5f5b000c705d8f5b000ec917e00c705ecf5b0000a000000a3e8f5b000",
   "count": 1,
   "call_sites": [
    "0x725706"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a2d5f6b000c705c8f6b000ec917e00c705dcf6b0000a000000a3d8f6b000",
   "count": 1,
   "call_sites": [
    "0x725786"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a2fdf6b000c705f0f6b000ec917e00c70504f7b0000a000000a300f7b000",
   "count": 1,
   "call_sites": [
    "0x725806"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "0001a2a5f6b000c70598f6b000ec917e00c705acf6b0000a000000a3a8f6b000",
   "count": 1,
   "call_sites": [
    "0x725886"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "5469b700be1469b700bf100000008bcee8cdc9010083c6044f75f36820817900",
   "count": 1,
   "call_sites": [
    "0x797C5E"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "00effe7a00dbff7a00909090909090909068b0007b00c705547fb70000000000",
   "count": 1,
   "call_sites": [
    "0x7B009F"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "83c404c705547fb70000000000c390909068f0007b00c705607fb70000000000",
   "count": 1,
   "call_sites": [
    "0x7B00DF"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "000000c3909090b9587fb700e816d3eaff6830017b00c705587fb700ec707f00",
   "count": 1,
   "call_sites": [
    "0x7B0129"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "90909090909090b9707fb700e8d6d2eaff6870017b00c705707fb700ec707f00",
   "count": 1,
   "call_sites": [
    "0x7B0169"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "90909090909090b9687fb700e896d2eaff68b0017b00c705687fb700246f7f00",
   "count": 1,
   "call_sites": [
    "0x7B01A9"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "90909090909090b9787fb700e856d2eaff68f0017b00c705787fb700246f7f00",
   "count": 1,
   "call_sites": [
    "0x7B01E9"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "8800a3209f8800b8ff7f0000668944240466894424068b4c2404890d249f8800",
   "count": 1,
   "call_sites": [
    "0x41CBBA"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "a800a38cf2a800b8ff7f0000668944240466894424068b4c2404890d90f2a800",
   "count": 1,
   "call_sites": [
    "0x523C6A"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "ac00a33814ac00b8ff7f0000668944240466894424068b4c2404890d3c14ac00",
   "count": 1,
   "call_sites": [
    "0x5F768A"
   ],
   "repeated_5plus": false
  },
  {
   "shape_bytes": "ac00a34016ac00b8ff7f0000668944240466894424068b4c2404890d4416ac00",
   "count": 1,
   "call_sites": [
    "0x5FE50A"
   ],
   "repeated_5plus": false
  }
 ],
 "concrete_values": [
  {
   "call_site": "0x48E6D6",
   "value": "0x48E6E0",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x48E6E0",
    "section": ".text",
    "file_offset": "0x8E6E0",
    "first16": "8a0d10ed8900b00184c8754b8ad1c705",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x88E6E0",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x48E6A2",
    "bytes": "68e0e64800",
    "mnemonic": "push",
    "operands": "0x48e6e0"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x48E6D6",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x48E6B1",
    "bytes": "c60504ed890001",
    "mnemonic": "mov",
    "operands": "byte ptr [0x89ed04], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x48E6D6",
   "value": "0x7E5318",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7E5318",
    "section": ".rdata",
    "file_offset": "0x3E5318",
    "first16": "30b1490080ae490000b0490090134900",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBE5318",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x48E6BD",
    "bytes": "c705f8ec890018537e00",
    "mnemonic": "mov",
    "operands": "dword ptr [0x89ecf8], 0x7e5318"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x48E6D6",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x48E6C7",
    "bytes": "c7050ced89000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0x89ed0c], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x4D0786",
   "value": "0x4D0790",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x4D0790",
    "section": ".text",
    "file_offset": "0xD0790",
    "first16": "8a0dd53c8b00b00184c8754b8ad1c705",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x8D0790",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x4D0752",
    "bytes": "6890074d00",
    "mnemonic": "push",
    "operands": "0x4d0790"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x4D0786",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x4D0761",
    "bytes": "c6051c3d8b0001",
    "mnemonic": "mov",
    "operands": "byte ptr [0x8b3d1c], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x4D0786",
   "value": "0x7E44F4",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7E44F4",
    "section": ".rdata",
    "file_offset": "0x3E44F4",
    "first16": "00ab450040a6450080a6450070a04500",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBE44F4",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x4D076D",
    "bytes": "c705103d8b00f4447e00",
    "mnemonic": "mov",
    "operands": "dword ptr [0x8b3d10], 0x7e44f4"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x4D0786",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x4D0777",
    "bytes": "c705243d8b000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0x8b3d24], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x4D0810",
   "value": "0x4D0820",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x4D0820",
    "section": ".text",
    "file_offset": "0xD0820",
    "first16": "8a0dd43c8b00b00184c875338ad10ad0",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x8D0820",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x4D07F2",
    "bytes": "6820084d00",
    "mnemonic": "push",
    "operands": "0x4d0820"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x5BDA0E",
   "value": "0x5BDA20",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x5BDA20",
    "section": ".text",
    "file_offset": "0x1BDA20",
    "first16": "8a0d50f2ab00b00184c875080ac8880d",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x9BDA20",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x5BD9FA",
    "bytes": "6820da5b00",
    "mnemonic": "push",
    "operands": "0x5bda20"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x5BDA0E",
   "value": "0x0",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x0",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400000",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x5BDA04",
    "bytes": "c705a8f2ab0000000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xabf2a8], 0"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x5BF806",
   "value": "0x5BF810",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x5BF810",
    "section": ".text",
    "file_offset": "0x1BF810",
    "first16": "a194f3ab005333dbc70590f3ab00d4e0",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x9BF810",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x5BF7D2",
    "bytes": "6810f85b00",
    "mnemonic": "push",
    "operands": "0x5bf810"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x5BF806",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x5BF7E1",
    "bytes": "c6059cf3ab0001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xabf39c], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x5BF806",
   "value": "0x7EE0B4",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7EE0B4",
    "section": ".rdata",
    "file_offset": "0x3EE0B4",
    "first16": "800d5c00d00a5c00500c5c00700a5c00",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBEE0B4",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x5BF7ED",
    "bytes": "c70590f3ab00b4e07e00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xabf390], 0x7ee0b4"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x5BF806",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x5BF7F7",
    "bytes": "c705a4f3ab000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xabf3a4], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x663840",
   "value": "0x663850",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x663850",
    "section": ".text",
    "file_offset": "0x263850",
    "first16": "a1e052b0005333db3bc37443a1d452b0",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xA63850",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x663802",
    "bytes": "6850386600",
    "mnemonic": "push",
    "operands": "0x663850"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x663840",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x663811",
    "bytes": "c605dc52b00001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xb052dc], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x663840",
   "value": "0x7F0C2C",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7F0C2C",
    "section": ".rdata",
    "file_offset": "0x3F0C2C",
    "first16": "c04a66001048660090496600b0476600",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBF0C2C",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x66381D",
    "bytes": "c705d052b0002c0c7f00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb052d0], 0x7f0c2c"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x663840",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x663827",
    "bytes": "c705e452b0000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb052e4], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6642CD",
   "value": "0x664380",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x664380",
    "section": ".text",
    "file_offset": "0x264380",
    "first16": "c3909090909090909090909090909090",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xA64380",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6642C8",
    "bytes": "6880436600",
    "mnemonic": "push",
    "operands": "0x664380"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x6AF156",
   "value": "0x6AF160",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x6AF160",
    "section": ".text",
    "file_offset": "0x2AF160",
    "first16": "a1f4b5b0005333dbc705f0b5b0007c31",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xAAF160",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6AF122",
    "bytes": "6860f16a00",
    "mnemonic": "push",
    "operands": "0x6af160"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x6AF156",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6AF131",
    "bytes": "c605fcb5b00001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xb0b5fc], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6AF156",
   "value": "0x7F315C",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7F315C",
    "section": ".rdata",
    "file_offset": "0x3F315C",
    "first16": "201a6b00d0166b0050186b0010146b00",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBF315C",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6AF13D",
    "bytes": "c705f0b5b0005c317f00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0b5f0], 0x7f315c"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6AF156",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6AF147",
    "bytes": "c70504b6b0000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0b604], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6B23E6",
   "value": "0x6B23F0",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x6B23F0",
    "section": ".text",
    "file_offset": "0x2B23F0",
    "first16": "a154b6b0005333dbc70550b6b0009c32",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xAB23F0",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6B23B2",
    "bytes": "68f0236b00",
    "mnemonic": "push",
    "operands": "0x6b23f0"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x6B23E6",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6B23C1",
    "bytes": "c6055cb6b00001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xb0b65c], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6B23E6",
   "value": "0x7F327C",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7F327C",
    "section": ".rdata",
    "file_offset": "0x3F327C",
    "first16": "f0476b0040446b0050466b00b0436b00",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBF327C",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6B23CD",
    "bytes": "c70550b6b0007c327f00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0b650], 0x7f327c"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6B23E6",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6B23D7",
    "bytes": "c70564b6b0000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0b664], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6B6C46",
   "value": "0x6B6C50",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x6B6C50",
    "section": ".text",
    "file_offset": "0x2B6C50",
    "first16": "a184b8b0005333dbc70580b8b0000436",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xAB6C50",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6B6C12",
    "bytes": "68506c6b00",
    "mnemonic": "push",
    "operands": "0x6b6c50"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x6B6C46",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6B6C21",
    "bytes": "c6058cb8b00001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xb0b88c], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6B6C46",
   "value": "0x7F35E4",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7F35E4",
    "section": ".rdata",
    "file_offset": "0x3F35E4",
    "first16": "30886b00e0846b0060866b00c0816b00",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBF35E4",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6B6C2D",
    "bytes": "c70580b8b000e4357f00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0b880], 0x7f35e4"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6B6C46",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6B6C37",
    "bytes": "c70594b8b0000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0b894], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6BA174",
   "value": "0x6BA220",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x6BA220",
    "section": ".text",
    "file_offset": "0x2BA220",
    "first16": "c3909090909090909090909090909090",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xABA220",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6BA15C",
    "bytes": "6820a26b00",
    "mnemonic": "push",
    "operands": "0x6ba220"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x6BA174",
   "value": "0x0",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x0",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400000",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6BA164",
    "bytes": "c70548b9b00000000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0b948], 0"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6BB296",
   "value": "0x6BB2A0",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x6BB2A0",
    "section": ".text",
    "file_offset": "0x2BB2A0",
    "first16": "a18cbcb0005333dbc70588bcb0004837",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xABB2A0",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6BB262",
    "bytes": "68a0b26b00",
    "mnemonic": "push",
    "operands": "0x6bb2a0"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x6BB296",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6BB271",
    "bytes": "c60594bcb00001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xb0bc94], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6BB296",
   "value": "0x7F3728",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7F3728",
    "section": ".rdata",
    "file_offset": "0x3F3728",
    "first16": "d0646c00d0616c0050636c0050ed6b00",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBF3728",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6BB27D",
    "bytes": "c70588bcb00028377f00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0bc88], 0x7f3728"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6BB296",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6BB287",
    "bytes": "c7059cbcb0000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0bc9c], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6BD841",
   "value": "0x0",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x0",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400000",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6BD7FB",
    "bytes": "c705044e880000000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0x884e04], 0"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6BD841",
   "value": "0x28",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x28",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400028",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6BD805",
    "bytes": "6a28",
    "mnemonic": "push",
    "operands": "0x28"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x6BD841",
   "value": "0x886980",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x886980",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xC86980",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6BD813",
    "bytes": "6880698800",
    "mnemonic": "push",
    "operands": "0x886980"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x6BD841",
   "value": "0x840D4C",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x840D4C",
    "section": ".data",
    "file_offset": "0x440D4C",
    "first16": "4c414e47554147452e4d495800000000",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xC40D4C",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6BD818",
    "bytes": "684c0d8400",
    "mnemonic": "push",
    "operands": "0x840d4c"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x6BD841",
   "value": "0x0",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x0",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400000",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6BD82B",
    "bytes": "c705004e880000000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0x884e00], 0"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6BD841",
   "value": "0x6BE1C0",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x6BE1C0",
    "section": ".text",
    "file_offset": "0x2BE1C0",
    "first16": "53568b3594f7a80033db3bf3881da0e9",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xABE1C0",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6BD83C",
    "bytes": "68c0e16b00",
    "mnemonic": "push",
    "operands": "0x6be1c0"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x6E4D96",
   "value": "0x6E4DA0",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x6E4DA0",
    "section": ".text",
    "file_offset": "0x2E4DA0",
    "first16": "a124e7b0005333dbc70520e7b000c4a5",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xAE4DA0",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6E4D62",
    "bytes": "68a04d6e00",
    "mnemonic": "push",
    "operands": "0x6e4da0"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x6E4D96",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6E4D71",
    "bytes": "c6052ce7b00001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xb0e72c], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6E4D96",
   "value": "0x7EA5A4",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7EA5A4",
    "section": ".rdata",
    "file_offset": "0x3EA5A4",
    "first16": "30f54e0000924e0080934e0090824e00",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBEA5A4",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6E4D7D",
    "bytes": "c70520e7b000a4a57e00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0e720], 0x7ea5a4"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6E4D96",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6E4D87",
    "bytes": "c70534e7b0000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0e734], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6E5B16",
   "value": "0x6E5B20",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x6E5B20",
    "section": ".text",
    "file_offset": "0x2E5B20",
    "first16": "a184e7b0005333dbc70580e7b0007845",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xAE5B20",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6E5AE2",
    "bytes": "68205b6e00",
    "mnemonic": "push",
    "operands": "0x6e5b20"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x6E5B16",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6E5AF1",
    "bytes": "c6058ce7b00001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xb0e78c], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6E5B16",
   "value": "0x7F4558",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7F4558",
    "section": ".rdata",
    "file_offset": "0x3F4558",
    "first16": "f0676e0040656e00c0666e00e0646e00",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBF4558",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6E5AFD",
    "bytes": "c70580e7b00058457f00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0e780], 0x7f4558"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6E5B16",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6E5B07",
    "bytes": "c70594e7b0000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0e794], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x6E6A70",
   "value": "0x6E6A80",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x6E6A80",
    "section": ".text",
    "file_offset": "0x2E6A80",
    "first16": "a140e8b00050e8b2200e0033c083c404",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xAE6A80",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x6E6A52",
    "bytes": "68806a6e00",
    "mnemonic": "push",
    "operands": "0x6e6a80"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x721676",
   "value": "0x721680",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x721680",
    "section": ".text",
    "file_offset": "0x321680",
    "first16": "a1ecf4b0005333dbc705e8f4b000dc56",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xB21680",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x721642",
    "bytes": "6880167200",
    "mnemonic": "push",
    "operands": "0x721680"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x721676",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x721651",
    "bytes": "c605f4f4b00001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xb0f4f4], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x721676",
   "value": "0x7F56BC",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7F56BC",
    "section": ".rdata",
    "file_offset": "0x3F56BC",
    "first16": "403a7200903772001039720030377200",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBF56BC",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x72165D",
    "bytes": "c705e8f4b000bc567f00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f4e8], 0x7f56bc"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x721676",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x721667",
    "bytes": "c705fcf4b0000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f4fc], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725306",
   "value": "0x725310",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x725310",
    "section": ".text",
    "file_offset": "0x325310",
    "first16": "a124f7b0005333dbc70520f7b0000c92",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xB25310",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7252D2",
    "bytes": "6810537200",
    "mnemonic": "push",
    "operands": "0x725310"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x725306",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7252E1",
    "bytes": "c6052cf7b00001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xb0f72c], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725306",
   "value": "0x7E91EC",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7E91EC",
    "section": ".rdata",
    "file_offset": "0x3E91EC",
    "first16": "70024e0020034e00a0044e0090014e00",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBE91EC",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7252ED",
    "bytes": "c70520f7b000ec917e00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f720], 0x7e91ec"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725306",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7252F7",
    "bytes": "c70534f7b0000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f734], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725386",
   "value": "0x725390",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x725390",
    "section": ".text",
    "file_offset": "0x325390",
    "first16": "a174f6b0005333dbc70570f6b0000c92",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xB25390",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x725352",
    "bytes": "6890537200",
    "mnemonic": "push",
    "operands": "0x725390"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x725386",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x725361",
    "bytes": "c6057cf6b00001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xb0f67c], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725386",
   "value": "0x7E91EC",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7E91EC",
    "section": ".rdata",
    "file_offset": "0x3E91EC",
    "first16": "70024e0020034e00a0044e0090014e00",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBE91EC",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x72536D",
    "bytes": "c70570f6b000ec917e00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f670], 0x7e91ec"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725386",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x725377",
    "bytes": "c70584f6b0000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f684], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725406",
   "value": "0x725410",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x725410",
    "section": ".text",
    "file_offset": "0x325410",
    "first16": "a11cf6b0005333dbc70518f6b0000c92",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xB25410",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7253D2",
    "bytes": "6810547200",
    "mnemonic": "push",
    "operands": "0x725410"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x725406",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7253E1",
    "bytes": "c60524f6b00001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xb0f624], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725406",
   "value": "0x7E91EC",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7E91EC",
    "section": ".rdata",
    "file_offset": "0x3E91EC",
    "first16": "70024e0020034e00a0044e0090014e00",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBE91EC",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7253ED",
    "bytes": "c70518f6b000ec917e00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f618], 0x7e91ec"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725406",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7253F7",
    "bytes": "c7052cf6b0000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f62c], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725486",
   "value": "0x725490",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x725490",
    "section": ".text",
    "file_offset": "0x325490",
    "first16": "a10cf7b0005333dbc70508f7b0000c92",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xB25490",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x725452",
    "bytes": "6890547200",
    "mnemonic": "push",
    "operands": "0x725490"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x725486",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x725461",
    "bytes": "c60514f7b00001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xb0f714], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725486",
   "value": "0x7E91EC",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7E91EC",
    "section": ".rdata",
    "file_offset": "0x3E91EC",
    "first16": "70024e0020034e00a0044e0090014e00",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBE91EC",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x72546D",
    "bytes": "c70508f7b000ec917e00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f708], 0x7e91ec"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725486",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x725477",
    "bytes": "c7051cf7b0000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f71c], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725506",
   "value": "0x725510",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x725510",
    "section": ".text",
    "file_offset": "0x325510",
    "first16": "a1bcf5b0005333dbc705b8f5b0000c92",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xB25510",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7254D2",
    "bytes": "6810557200",
    "mnemonic": "push",
    "operands": "0x725510"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x725506",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7254E1",
    "bytes": "c605c4f5b00001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xb0f5c4], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725506",
   "value": "0x7E91EC",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7E91EC",
    "section": ".rdata",
    "file_offset": "0x3E91EC",
    "first16": "70024e0020034e00a0044e0090014e00",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBE91EC",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7254ED",
    "bytes": "c705b8f5b000ec917e00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f5b8], 0x7e91ec"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725506",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7254F7",
    "bytes": "c705ccf5b0000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f5cc], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725586",
   "value": "0x725590",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x725590",
    "section": ".text",
    "file_offset": "0x325590",
    "first16": "a144f6b0005333dbc70540f6b0000c92",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xB25590",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x725552",
    "bytes": "6890557200",
    "mnemonic": "push",
    "operands": "0x725590"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x725586",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x725561",
    "bytes": "c6054cf6b00001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xb0f64c], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725586",
   "value": "0x7E91EC",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7E91EC",
    "section": ".rdata",
    "file_offset": "0x3E91EC",
    "first16": "70024e0020034e00a0044e0090014e00",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBE91EC",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x72556D",
    "bytes": "c70540f6b000ec917e00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f640], 0x7e91ec"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725586",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x725577",
    "bytes": "c70554f6b0000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f654], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725606",
   "value": "0x725610",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x725610",
    "section": ".text",
    "file_offset": "0x325610",
    "first16": "a15cf6b0005333dbc70558f6b0000c92",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xB25610",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7255D2",
    "bytes": "6810567200",
    "mnemonic": "push",
    "operands": "0x725610"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x725606",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7255E1",
    "bytes": "c60564f6b00001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xb0f664], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725606",
   "value": "0x7E91EC",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7E91EC",
    "section": ".rdata",
    "file_offset": "0x3E91EC",
    "first16": "70024e0020034e00a0044e0090014e00",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBE91EC",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7255ED",
    "bytes": "c70558f6b000ec917e00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f658], 0x7e91ec"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725606",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7255F7",
    "bytes": "c7056cf6b0000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f66c], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725686",
   "value": "0x725690",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x725690",
    "section": ".text",
    "file_offset": "0x325690",
    "first16": "a1f4f5b0005333dbc705f0f5b0000c92",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xB25690",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x725652",
    "bytes": "6890567200",
    "mnemonic": "push",
    "operands": "0x725690"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x725686",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x725661",
    "bytes": "c605fcf5b00001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xb0f5fc], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725686",
   "value": "0x7E91EC",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7E91EC",
    "section": ".rdata",
    "file_offset": "0x3E91EC",
    "first16": "70024e0020034e00a0044e0090014e00",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBE91EC",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x72566D",
    "bytes": "c705f0f5b000ec917e00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f5f0], 0x7e91ec"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725686",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x725677",
    "bytes": "c70504f6b0000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f604], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725706",
   "value": "0x725710",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x725710",
    "section": ".text",
    "file_offset": "0x325710",
    "first16": "a1dcf5b0005333dbc705d8f5b0000c92",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xB25710",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7256D2",
    "bytes": "6810577200",
    "mnemonic": "push",
    "operands": "0x725710"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x725706",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7256E1",
    "bytes": "c605e4f5b00001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xb0f5e4], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725706",
   "value": "0x7E91EC",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7E91EC",
    "section": ".rdata",
    "file_offset": "0x3E91EC",
    "first16": "70024e0020034e00a0044e0090014e00",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBE91EC",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7256ED",
    "bytes": "c705d8f5b000ec917e00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f5d8], 0x7e91ec"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725706",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7256F7",
    "bytes": "c705ecf5b0000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f5ec], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725786",
   "value": "0x725790",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x725790",
    "section": ".text",
    "file_offset": "0x325790",
    "first16": "a1ccf6b0005333dbc705c8f6b0000c92",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xB25790",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x725752",
    "bytes": "6890577200",
    "mnemonic": "push",
    "operands": "0x725790"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x725786",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x725761",
    "bytes": "c605d4f6b00001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xb0f6d4], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725786",
   "value": "0x7E91EC",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7E91EC",
    "section": ".rdata",
    "file_offset": "0x3E91EC",
    "first16": "70024e0020034e00a0044e0090014e00",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBE91EC",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x72576D",
    "bytes": "c705c8f6b000ec917e00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f6c8], 0x7e91ec"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725786",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x725777",
    "bytes": "c705dcf6b0000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f6dc], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725806",
   "value": "0x725810",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x725810",
    "section": ".text",
    "file_offset": "0x325810",
    "first16": "a1f4f6b0005333dbc705f0f6b0000c92",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xB25810",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7257D2",
    "bytes": "6810587200",
    "mnemonic": "push",
    "operands": "0x725810"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x725806",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7257E1",
    "bytes": "c605fcf6b00001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xb0f6fc], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725806",
   "value": "0x7E91EC",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7E91EC",
    "section": ".rdata",
    "file_offset": "0x3E91EC",
    "first16": "70024e0020034e00a0044e0090014e00",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBE91EC",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7257ED",
    "bytes": "c705f0f6b000ec917e00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f6f0], 0x7e91ec"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725806",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7257F7",
    "bytes": "c70504f7b0000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f704], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725886",
   "value": "0x725890",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x725890",
    "section": ".text",
    "file_offset": "0x325890",
    "first16": "a19cf6b0005333dbc70598f6b0000c92",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xB25890",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x725852",
    "bytes": "6890587200",
    "mnemonic": "push",
    "operands": "0x725890"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x725886",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x725861",
    "bytes": "c605a4f6b00001",
    "mnemonic": "mov",
    "operands": "byte ptr [0xb0f6a4], 1"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725886",
   "value": "0x7E91EC",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x7E91EC",
    "section": ".rdata",
    "file_offset": "0x3E91EC",
    "first16": "70024e0020034e00a0044e0090014e00",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xBE91EC",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x72586D",
    "bytes": "c70598f6b000ec917e00",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f698], 0x7e91ec"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x725886",
   "value": "0xA",
   "absolute_va": {
    "mapped": false,
    "as_va": "0xA",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x40000A",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x725877",
    "bytes": "c705acf6b0000a000000",
    "mnemonic": "mov",
    "operands": "dword ptr [0xb0f6ac], 0xa"
   },
   "source_kind": "mov_global_imm"
  },
  {
   "call_site": "0x797C5E",
   "value": "0x798120",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x798120",
    "section": ".text",
    "file_offset": "0x398120",
    "first16": "5657be5469b700bf1000000083ee048b",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0xB98120",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x797C59",
    "bytes": "6820817900",
    "mnemonic": "push",
    "operands": "0x798120"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x7B009F",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7B0063",
    "bytes": "6a01",
    "mnemonic": "push",
    "operands": "1"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x7B00DF",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7B0063",
    "bytes": "6a01",
    "mnemonic": "push",
    "operands": "1"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x7B0129",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7B0063",
    "bytes": "6a01",
    "mnemonic": "push",
    "operands": "1"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x7B0169",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7B0063",
    "bytes": "6a01",
    "mnemonic": "push",
    "operands": "1"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x7B01A9",
   "value": "0x1",
   "absolute_va": {
    "mapped": false,
    "as_va": "0x1",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "negative_rva"
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x400001",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x7B0063",
    "bytes": "6a01",
    "mnemonic": "push",
    "operands": "1"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x41CBBA",
   "value": "0x41CBD0",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x41CBD0",
    "section": ".text",
    "file_offset": "0x1CBD0",
    "first16": "c3909090909090909090909090909090",
    "error": null
   },
   "rva_interpretation": {
    "mapped": true,
    "as_va": "0x81CBD0",
    "section": ".data",
    "file_offset": "0x41CBD0",
    "first16": "00000000000000000000000000000000",
    "error": null
   },
   "source": {
    "address": "0x41CB7F",
    "bytes": "68d0cb4100",
    "mnemonic": "push",
    "operands": "0x41cbd0"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x523C6A",
   "value": "0x523C80",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x523C80",
    "section": ".text",
    "file_offset": "0x123C80",
    "first16": "c3909090909090909090909090909090",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x923C80",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x523C2F",
    "bytes": "68803c5200",
    "mnemonic": "push",
    "operands": "0x523c80"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x5F768A",
   "value": "0x5F76A0",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x5F76A0",
    "section": ".text",
    "file_offset": "0x1F76A0",
    "first16": "c3909090909090909090909090909090",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x9F76A0",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x5F764F",
    "bytes": "68a0765f00",
    "mnemonic": "push",
    "operands": "0x5f76a0"
   },
   "source_kind": "push_imm"
  },
  {
   "call_site": "0x5FE50A",
   "value": "0x5FE520",
   "absolute_va": {
    "mapped": true,
    "as_va": "0x5FE520",
    "section": ".text",
    "file_offset": "0x1FE520",
    "first16": "c3909090909090909090909090909090",
    "error": null
   },
   "rva_interpretation": {
    "mapped": false,
    "as_va": "0x9FE520",
    "section": null,
    "file_offset": null,
    "first16": null,
    "error": "unmapped"
   },
   "source": {
    "address": "0x5FE4CF",
    "bytes": "6820e55f00",
    "mnemonic": "push",
    "operands": "0x5fe520"
   },
   "source_kind": "push_imm"
  }
 ],
 "register_derived_detail": [
  {
   "call_site": "0x41CBBA",
   "r373_source": {
    "address": "0x41CBA1",
    "bytes": "b8ff7f0000",
    "mnemonic": "mov",
    "operands": "eax, 0x7fff"
   },
   "exact_source": {
    "address": "0x41CBA1",
    "bytes": "b8ff7f0000",
    "mnemonic": "mov",
    "operands": "eax, 0x7fff"
   },
   "origin_class": "immediate",
   "decoded_sequence": [
    {
     "address": "0x41CB92",
     "bytes": "8b442404",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [esp + 4]"
    },
    {
     "address": "0x41CB96",
     "bytes": "8815389f8800",
     "mnemonic": "mov",
     "operands": "byte ptr [0x889f38], dl"
    },
    {
     "address": "0x41CB9C",
     "bytes": "a3209f8800",
     "mnemonic": "mov",
     "operands": "dword ptr [0x889f20], eax"
    },
    {
     "address": "0x41CBA1",
     "bytes": "b8ff7f0000",
     "mnemonic": "mov",
     "operands": "eax, 0x7fff"
    },
    {
     "address": "0x41CBA6",
     "bytes": "6689442404",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 4], ax"
    },
    {
     "address": "0x41CBAB",
     "bytes": "6689442406",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 6], ax"
    },
    {
     "address": "0x41CBB0",
     "bytes": "8b4c2404",
     "mnemonic": "mov",
     "operands": "ecx, dword ptr [esp + 4]"
    },
    {
     "address": "0x41CBB4",
     "bytes": "890d249f8800",
     "mnemonic": "mov",
     "operands": "dword ptr [0x889f24], ecx"
    }
   ]
  },
  {
   "call_site": "0x523C6A",
   "r373_source": {
    "address": "0x523C51",
    "bytes": "b8ff7f0000",
    "mnemonic": "mov",
    "operands": "eax, 0x7fff"
   },
   "exact_source": {
    "address": "0x523C51",
    "bytes": "b8ff7f0000",
    "mnemonic": "mov",
    "operands": "eax, 0x7fff"
   },
   "origin_class": "immediate",
   "decoded_sequence": [
    {
     "address": "0x523C42",
     "bytes": "8b442404",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [esp + 4]"
    },
    {
     "address": "0x523C46",
     "bytes": "8815c8f2a800",
     "mnemonic": "mov",
     "operands": "byte ptr [0xa8f2c8], dl"
    },
    {
     "address": "0x523C4C",
     "bytes": "a38cf2a800",
     "mnemonic": "mov",
     "operands": "dword ptr [0xa8f28c], eax"
    },
    {
     "address": "0x523C51",
     "bytes": "b8ff7f0000",
     "mnemonic": "mov",
     "operands": "eax, 0x7fff"
    },
    {
     "address": "0x523C56",
     "bytes": "6689442404",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 4], ax"
    },
    {
     "address": "0x523C5B",
     "bytes": "6689442406",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 6], ax"
    },
    {
     "address": "0x523C60",
     "bytes": "8b4c2404",
     "mnemonic": "mov",
     "operands": "ecx, dword ptr [esp + 4]"
    },
    {
     "address": "0x523C64",
     "bytes": "890d90f2a800",
     "mnemonic": "mov",
     "operands": "dword ptr [0xa8f290], ecx"
    }
   ]
  },
  {
   "call_site": "0x5F768A",
   "r373_source": {
    "address": "0x5F7671",
    "bytes": "b8ff7f0000",
    "mnemonic": "mov",
    "operands": "eax, 0x7fff"
   },
   "exact_source": {
    "address": "0x5F7671",
    "bytes": "b8ff7f0000",
    "mnemonic": "mov",
    "operands": "eax, 0x7fff"
   },
   "origin_class": "immediate",
   "decoded_sequence": [
    {
     "address": "0x5F7662",
     "bytes": "8b442404",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [esp + 4]"
    },
    {
     "address": "0x5F7666",
     "bytes": "88155c14ac00",
     "mnemonic": "mov",
     "operands": "byte ptr [0xac145c], dl"
    },
    {
     "address": "0x5F766C",
     "bytes": "a33814ac00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xac1438], eax"
    },
    {
     "address": "0x5F7671",
     "bytes": "b8ff7f0000",
     "mnemonic": "mov",
     "operands": "eax, 0x7fff"
    },
    {
     "address": "0x5F7676",
     "bytes": "6689442404",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 4], ax"
    },
    {
     "address": "0x5F767B",
     "bytes": "6689442406",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 6], ax"
    },
    {
     "address": "0x5F7680",
     "bytes": "8b4c2404",
     "mnemonic": "mov",
     "operands": "ecx, dword ptr [esp + 4]"
    },
    {
     "address": "0x5F7684",
     "bytes": "890d3c14ac00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xac143c], ecx"
    }
   ]
  },
  {
   "call_site": "0x5FE50A",
   "r373_source": {
    "address": "0x5FE4F1",
    "bytes": "b8ff7f0000",
    "mnemonic": "mov",
    "operands": "eax, 0x7fff"
   },
   "exact_source": {
    "address": "0x5FE4F1",
    "bytes": "b8ff7f0000",
    "mnemonic": "mov",
    "operands": "eax, 0x7fff"
   },
   "origin_class": "immediate",
   "decoded_sequence": [
    {
     "address": "0x5FE4E2",
     "bytes": "8b442404",
     "mnemonic": "mov",
     "operands": "eax, dword ptr [esp + 4]"
    },
    {
     "address": "0x5FE4E6",
     "bytes": "8815e815ac00",
     "mnemonic": "mov",
     "operands": "byte ptr [0xac15e8], dl"
    },
    {
     "address": "0x5FE4EC",
     "bytes": "a34016ac00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xac1640], eax"
    },
    {
     "address": "0x5FE4F1",
     "bytes": "b8ff7f0000",
     "mnemonic": "mov",
     "operands": "eax, 0x7fff"
    },
    {
     "address": "0x5FE4F6",
     "bytes": "6689442404",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 4], ax"
    },
    {
     "address": "0x5FE4FB",
     "bytes": "6689442406",
     "mnemonic": "mov",
     "operands": "word ptr [esp + 6], ax"
    },
    {
     "address": "0x5FE500",
     "bytes": "8b4c2404",
     "mnemonic": "mov",
     "operands": "ecx, dword ptr [esp + 4]"
    },
    {
     "address": "0x5FE504",
     "bytes": "890d4416ac00",
     "mnemonic": "mov",
     "operands": "dword ptr [0xac1644], ecx"
    }
   ]
  }
 ],
 "controls": {
  "positive": {
   "helper_body_0x7c978a": {
    "va": "0x7C978A",
    "expected": "ff742404e879ffffff",
    "actual": "ff742404e879ffffff",
    "pass": true
   },
   "helper_tail_0x7cbee4": {
    "va": "0x7CBEE4",
    "expected": "ffd083c604ebed",
    "actual": "ffd083c604ebed",
    "pass": true
   },
   "unclassified_site_0x725306": {
    "va": "0x725306",
    "expected": "e87f440a0059c3",
    "actual": "e87f440a0059c3",
    "pass": true
   },
   "site_0x7b00df": {
    "va": "0x7B00DF",
    "expected": "e8a696010059c3",
    "actual": "e8a696010059c3",
    "pass": true
   },
   "site_0x41cbba": {
    "va": "0x41CBBA",
    "expected": "e8cbcb3a0083c404",
    "actual": "e8cbcb3a0083c404",
    "pass": true
   }
  },
  "negative": {
   "operand_hits": {
    "0x7C970D": 0,
    "0x7C978B": 0,
    "0xDEADBEEF": 0
   },
   "fake_symbol_hits": 0,
   "pass": true
  },
  "one_past_section_end": {
   "va": "0x7E038D",
   "offset": null,
   "reason": "one_past_section_end:.text",
   "pass": true
  }
 },
 "symbol_crosscheck": {
  "classes_total": 988,
  "vfunc_values_total": 9395,
  "per_value": {
   "0x0": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x1": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x28": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x41CBD0": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x48E6E0": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x4D0790": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x4D0820": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x523C80": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x5BDA20": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x5BF810": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x5F76A0": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x5FE520": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x663850": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x664380": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x6AF160": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x6B23F0": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x6B6C50": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x6BA220": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x6BB2A0": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x6BE1C0": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x6E4DA0": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x6E5B20": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x6E6A80": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x721680": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x725310": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x725390": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x725410": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x725490": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x725510": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x725590": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x725610": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x725690": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x725710": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x725790": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x725810": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x725890": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x798120": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x7E44F4": {
    "scalar_name_hit": true,
    "vfunc_member": true
   },
   "0x7E5318": {
    "scalar_name_hit": true,
    "vfunc_member": true
   },
   "0x7E91EC": {
    "scalar_name_hit": true,
    "vfunc_member": true
   },
   "0x7EA5A4": {
    "scalar_name_hit": true,
    "vfunc_member": true
   },
   "0x7EE0B4": {
    "scalar_name_hit": true,
    "vfunc_member": true
   },
   "0x7F0C2C": {
    "scalar_name_hit": true,
    "vfunc_member": true
   },
   "0x7F315C": {
    "scalar_name_hit": true,
    "vfunc_member": true
   },
   "0x7F327C": {
    "scalar_name_hit": true,
    "vfunc_member": true
   },
   "0x7F35E4": {
    "scalar_name_hit": true,
    "vfunc_member": true
   },
   "0x7F3728": {
    "scalar_name_hit": true,
    "vfunc_member": true
   },
   "0x7F4558": {
    "scalar_name_hit": true,
    "vfunc_member": true
   },
   "0x7F56BC": {
    "scalar_name_hit": true,
    "vfunc_member": true
   },
   "0x840D4C": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0x886980": {
    "scalar_name_hit": true,
    "vfunc_member": false
   },
   "0xA": {
    "scalar_name_hit": true,
    "vfunc_member": false
   }
  },
  "scalar_hit_count": 52,
  "vfunc_member_count": 12,
  "values_checked": 52,
  "note": "absence from symbols.json is not evidence against vtable or object-model status"
 },
 "invariants": [
  {
   "name": "r373_site_count",
   "status": "PASS",
   "detail": "unclassified=37 (36 unknown helper + 1 unknown direct)"
  },
  {
   "name": "register_derived_count",
   "status": "PASS",
   "detail": "count=4"
  },
  {
   "name": "direct_970c_count",
   "status": "PASS",
   "detail": "count=1"
  },
  {
   "name": "unified_total",
   "status": "PASS",
   "detail": "count=41 (37 unclassified + 4 register_derived; direct 7c970c is within the 37)"
  },
  {
   "name": "decoded_class_sum",
   "status": "PASS",
   "detail": "sum=41 total=41 classes={'global_load': 1, 'push_imm': 39, 'no_explicit_argument': 1}"
  },
  {
   "name": "exact_shape_sum",
   "status": "PASS",
   "detail": "sum=41 total=41 groups=41"
  },
  {
   "name": "register_derived_origin_sum",
   "status": "PASS",
   "detail": "decoded=4/4"
  },
  {
   "name": "mapping_control_sum",
   "status": "PASS",
   "detail": "site_maps=115 concrete=115"
  },
  {
   "name": "positive_controls",
   "status": "PASS",
   "detail": "{'helper_body_0x7c978a': True, 'helper_tail_0x7cbee4': True, 'unclassified_site_0x725306': True, 'site_0x7b00df': True, 'site_0x41cbba': True}"
  },
  {
   "name": "negative_controls",
   "status": "PASS",
   "detail": "{'operand_hits': {'0x7C970D': 0, '0x7C978B': 0, '0xDEADBEEF': 0}, 'fake_symbol_hits': 0, 'pass': True}"
  },
  {
   "name": "one_past_rejected",
   "status": "PASS",
   "detail": "{'va': '0x7E038D', 'offset': None, 'reason': 'one_past_section_end:.text', 'pass': True}"
  },
  {
   "name": "symbol_counts",
   "status": "PASS",
   "detail": "scalar=52 vfunc=12 values=52"
  }
 ],
 "all_pass": true,
 "verdict": "H2",
 "verdict_detail": {
  "no_explicit_argument_count": 1,
  "distinct_byte_shapes": 41,
  "shapes_repeated_5plus": 0,
  "all_controls_pass": true
 }
}
