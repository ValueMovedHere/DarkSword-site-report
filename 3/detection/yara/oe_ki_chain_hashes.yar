// DarkSword / O.E.KI chain - hash-based YARA rules
// Generated 2026-12-25 from raw evidence in 3/evidence/payloads/. Defensive use only.
// Each rule matches exact SHA-256 + file size; no exploit logic is included.
// Reference hashes: 3/evidence/payloads/SHA256SUMS-2026-12-25.txt

import "hash"

rule DarkSword_OEKI_weifile_2026_11_05
{
  meta:
    description = "O.E.KI weifile delivery HTML (telemetry /hit?k=html)"
    family = "DarkSword/O.E.KI"
    file = "weifile.html"
    sha256 = "cbd2c4cd48e0f1ed78b598274ffcf82884886d160a6b1c8d7fecb1861ffd6182"
    size = "2619"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1189, T1204"
  condition:
    filesize == 2619 and hash.sha256(0, filesize) == "cbd2c4cd48e0f1ed78b598274ffcf82884886d160a6b1c8d7fecb1861ffd6182"
}

rule DarkSword_OEKI_frame_2026_09_25
{
  meta:
    description = "O.E.KI frame gate loader; shared with J.I.N2 deployment"
    family = "DarkSword/O.E.KI"
    file = "frame.html"
    sha256 = "62fd9708c4d651de502ac7aa2524d66bfe83ec081e60b6382343b38f6aeeb5d5"
    size = "3186"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1189"
  condition:
    filesize == 3186 and hash.sha256(0, filesize) == "62fd9708c4d651de502ac7aa2524d66bfe83ec081e60b6382343b38f6aeeb5d5"
}

rule DarkSword_OEKI_rce_loader_2026_10_14
{
  meta:
    description = "O.E.KI stage-1 loader (iOS 18.4.0-18.7.2 band)"
    family = "DarkSword/O.E.KI"
    file = "rce_loader.js"
    sha256 = "ef401bdb3c1164e1b30e3e6754a05e7d2f77deee256c209803086a34ac851b49"
    size = "15698"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1204"
  condition:
    filesize == 15698 and hash.sha256(0, filesize) == "ef401bdb3c1164e1b30e3e6754a05e7d2f77deee256c209803086a34ac851b49"
}

rule DarkSword_OEKI_rce_module_2026_10_14
{
  meta:
    description = "O.E.KI stage-1 WebKit RCE module for iOS 18.4/18.5"
    family = "DarkSword/O.E.KI"
    file = "rce_module.js"
    sha256 = "835b11f9a333d382a17e8006afe9729237f2c65ad25742502e04e2a43d432ad2"
    size = "467374"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1204"
  condition:
    filesize == 467374 and hash.sha256(0, filesize) == "835b11f9a333d382a17e8006afe9729237f2c65ad25742502e04e2a43d432ad2"
}

rule DarkSword_OEKI_worker_18_4_2026_10_10
{
  meta:
    description = "O.E.KI stage-1 worker (18.4/18.5; uses rce_module.js + check_attempt)"
    family = "DarkSword/O.E.KI"
    file = "rce_worker_18.4.js"
    sha256 = "c531d1856b9d4ad5f33fdb764e43c73358401bce320eac6be073568e7f30f936"
    size = "49120"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1204"
  condition:
    filesize == 49120 and hash.sha256(0, filesize) == "c531d1856b9d4ad5f33fdb764e43c73358401bce320eac6be073568e7f30f936"
}

rule DarkSword_OEKI_worker_18_6_2026_10_10
{
  meta:
    description = "O.E.KI self-contained stage-1 worker (18.6.x)"
    family = "DarkSword/O.E.KI"
    file = "rce_worker_18.6.js"
    sha256 = "8399c833d3c745a1e0d3e67d5078fa6487bf7bf354ecdbca6fe8ff1d5393d5e8"
    size = "612104"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1204"
  condition:
    filesize == 612104 and hash.sha256(0, filesize) == "8399c833d3c745a1e0d3e67d5078fa6487bf7bf354ecdbca6fe8ff1d5393d5e8"
}

rule DarkSword_OEKI_worker_18_7_2026_10_10
{
  meta:
    description = "O.E.KI self-contained stage-1 worker (18.7.0-18.7.2); includes lab/exfil helpers"
    family = "DarkSword/O.E.KI"
    file = "rce_worker_18.7.js"
    sha256 = "72a591326ddc5ed0d7726ad4daadf7a5928818a77287ff32f540fa39d25a884a"
    size = "1301753"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1204"
  condition:
    filesize == 1301753 and hash.sha256(0, filesize) == "72a591326ddc5ed0d7726ad4daadf7a5928818a77287ff32f540fa39d25a884a"
}

rule DarkSword_OEKI_module_18_6_stub
{
  meta:
    description = "O.E.KI 18.6 page-side stub module (85 bytes)"
    family = "DarkSword/O.E.KI"
    file = "rce_module_18.6.js"
    sha256 = "37efaa4237a28a4be411d40de80b2935be5b8c4e6731ee1f858c609142a87445"
    size = "85"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1204"
  condition:
    filesize == 85 and hash.sha256(0, filesize) == "37efaa4237a28a4be411d40de80b2935be5b8c4e6731ee1f858c609142a87445"
}

rule DarkSword_OEKI_module_18_7_stub
{
  meta:
    description = "O.E.KI 18.7 page-side stub module (222 bytes)"
    family = "DarkSword/O.E.KI"
    file = "rce_module_18.7.js"
    sha256 = "9e1f17786807560ff467367bd8f9cb0766351c80e2b40af6edfb888132285ef7"
    size = "222"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1204"
  condition:
    filesize == 222 and hash.sha256(0, filesize) == "9e1f17786807560ff467367bd8f9cb0766351c80e2b40af6edfb888132285ef7"
}

rule DarkSword_OEKI_pe_worker_2026_12_23
{
  meta:
    description = "O.E.KI C2 agent 1.0.56 + keychain/kbd modules (current 2026-12-23 build)"
    family = "DarkSword/O.E.KI"
    file = "pe_worker.js"
    sha256 = "ba3ff8722274748ab8bf6fdaa0bcb8efbe75c0b862099bd11f89c0e3b59f746a"
    size = "878811"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1071.001, T1573.002, T1041, T1555, T1056.001, T1005"
  condition:
    filesize == 878811 and hash.sha256(0, filesize) == "ba3ff8722274748ab8bf6fdaa0bcb8efbe75c0b862099bd11f89c0e3b59f746a"
}

rule DarkSword_OEKI_sbx0_main_18_4_2026_09_25
{
  meta:
    description = "O.E.KI post-RCE sandbox/GPU stage; fetches /sbx1_main.js"
    family = "DarkSword/O.E.KI"
    file = "sbx0_main_18.4.js"
    sha256 = "a5ca944459c08038bfabf7ddbfc6ec2505ef0dc22b987569ed295f7378f30d59"
    size = "425856"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1204, T1106, T1055"
  condition:
    filesize == 425856 and hash.sha256(0, filesize) == "a5ca944459c08038bfabf7ddbfc6ec2505ef0dc22b987569ed295f7378f30d59"
}

rule DarkSword_OEKI_sbx1_main_2026_10_02
{
  meta:
    description = "O.E.KI PE spawner; fetches pe_worker.js and injects into SpringBoard"
    family = "DarkSword/O.E.KI"
    file = "sbx1_main.js"
    sha256 = "1be07adc4aca0741282a7d1cc442f28d6e7a693d09e42f3214bed81eaa1b2767"
    size = "318348"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1204, T1055, T1106"
  condition:
    filesize == 318348 and hash.sha256(0, filesize) == "1be07adc4aca0741282a7d1cc442f28d6e7a693d09e42f3214bed81eaa1b2767"
}

rule DarkSword_OEKI_index_lt18_2026_09_25
{
  meta:
    description = "O.E.KI iOS <18 branch loader (obfuscated; derives hashed stage filenames)"
    family = "DarkSword/O.E.KI"
    file = "weifile_index.js"
    sha256 = "65f36adef5e3dbbe2dbd81be62085555d8c629dcde581dd809810801db831346"
    size = "47726"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1027, T1189"
  condition:
    filesize == 47726 and hash.sha256(0, filesize) == "65f36adef5e3dbbe2dbd81be62085555d8c629dcde581dd809810801db831346"
}

rule DarkSword_OEKI_ios_lt18_asset_2026_12_17
{
  meta:
    description = "O.E.KI iOS <18 high-entropy binary asset referenced by index.js path resolver (role unresolved)"
    family = "DarkSword/O.E.KI"
    file = "7a7d99099b035b2c6512b6ebeeea6df1ede70fbb.min.js"
    sha256 = "c46f10963abb667af65d53e9b1d867ae8f8e0243de5ca45dd5ead3931dd61056"
    size = "1320"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1027, T1608.001"
  condition:
    filesize == 1320 and hash.sha256(0, filesize) == "c46f10963abb667af65d53e9b1d867ae8f8e0243de5ca45dd5ead3931dd61056"
}

rule DarkSword_OEKI_ios_lt18_17480ecc0120
{
  meta:
    description = "O.E.KI iOS <18 obfuscated stage module (SHA-256-derived filename; static decode)"
    family = "DarkSword/O.E.KI"
    file = "17480ecc0120292fb6b8b19f2fa134385dcfd0fd.js"
    sha256 = "7b8436669563e7d317c219b26432bdaab70e39061ea2c1c70fcc201f2c19c470"
    size = "36636"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1027, T1189"
  condition:
    filesize == 36636 and hash.sha256(0, filesize) == "7b8436669563e7d317c219b26432bdaab70e39061ea2c1c70fcc201f2c19c470"
}

rule DarkSword_OEKI_ios_lt18_3bc0f6865c04
{
  meta:
    description = "O.E.KI iOS <18 obfuscated stage module (SHA-256-derived filename; static decode)"
    family = "DarkSword/O.E.KI"
    file = "3bc0f6865c0476c0a98a76cb9924d6b3972df591.js"
    sha256 = "675a40df5f517f8f0cd99f74c5468f56d1d8f05003e997477a2af3bc7b0105a9"
    size = "36143"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1027, T1189"
  condition:
    filesize == 36143 and hash.sha256(0, filesize) == "675a40df5f517f8f0cd99f74c5468f56d1d8f05003e997477a2af3bc7b0105a9"
}

rule DarkSword_OEKI_ios_lt18_3fd66b32c441
{
  meta:
    description = "O.E.KI iOS <18 obfuscated stage module (SHA-256-derived filename; static decode)"
    family = "DarkSword/O.E.KI"
    file = "3fd66b32c44150acff3dcb80f86c759574148ed5.js"
    sha256 = "329ae1401819da4f87e3726b7e2707afcaf62d1219c4256c828df36af0a8784a"
    size = "14587"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1027, T1189"
  condition:
    filesize == 14587 and hash.sha256(0, filesize) == "329ae1401819da4f87e3726b7e2707afcaf62d1219c4256c828df36af0a8784a"
}

rule DarkSword_OEKI_ios_lt18_46ecd515ac9e
{
  meta:
    description = "O.E.KI iOS <18 obfuscated stage module (SHA-256-derived filename; static decode)"
    family = "DarkSword/O.E.KI"
    file = "46ecd515ac9e99ef0603063db39303a0fd849632.js"
    sha256 = "b0b29b6148c4b0dbd77d33f821ca01e2d7a711988b854285a2606dcc53894abe"
    size = "18073"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1027, T1189"
  condition:
    filesize == 18073 and hash.sha256(0, filesize) == "b0b29b6148c4b0dbd77d33f821ca01e2d7a711988b854285a2606dcc53894abe"
}

rule DarkSword_OEKI_ios_lt18_4a75f0551eba
{
  meta:
    description = "O.E.KI iOS <18 obfuscated stage module (SHA-256-derived filename; static decode)"
    family = "DarkSword/O.E.KI"
    file = "4a75f0551eba446b4fa35127024a84b71d9688d6.js"
    sha256 = "473f182b8cbbdb5b4b29b7ad875014d66f1691ed2e770c633b559d97243895a7"
    size = "19630"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1027, T1189"
  condition:
    filesize == 19630 and hash.sha256(0, filesize) == "473f182b8cbbdb5b4b29b7ad875014d66f1691ed2e770c633b559d97243895a7"
}

rule DarkSword_OEKI_ios_lt18_5ff38f5342bb
{
  meta:
    description = "O.E.KI iOS <18 obfuscated stage module (SHA-256-derived filename; static decode)"
    family = "DarkSword/O.E.KI"
    file = "5ff38f5342bb3c931bc504d6fa3523d0c8865b93.js"
    sha256 = "080da430f7e3a38d7cad59887df30d9ac40e70d203c7aa5f5afaf0cafcb73e5f"
    size = "14558"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1027, T1189"
  condition:
    filesize == 14558 and hash.sha256(0, filesize) == "080da430f7e3a38d7cad59887df30d9ac40e70d203c7aa5f5afaf0cafcb73e5f"
}

rule DarkSword_OEKI_ios_lt18_6beef463953f
{
  meta:
    description = "O.E.KI iOS <18 obfuscated stage module (SHA-256-derived filename; static decode)"
    family = "DarkSword/O.E.KI"
    file = "6beef463953ff422511395b79735ec990bed65f4.js"
    sha256 = "eaab0874332777ad8a03a292bcd608a3358547f9f16ab551d34eef35d5cd539e"
    size = "24215"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1027, T1189"
  condition:
    filesize == 24215 and hash.sha256(0, filesize) == "eaab0874332777ad8a03a292bcd608a3358547f9f16ab551d34eef35d5cd539e"
}

rule DarkSword_OEKI_ios_lt18_8835419f53fa
{
  meta:
    description = "O.E.KI iOS <18 obfuscated stage module (SHA-256-derived filename; static decode)"
    family = "DarkSword/O.E.KI"
    file = "8835419f53fa3b270c8928d53f012d4c28b29ea4.js"
    sha256 = "2cfa14b2cd1f3fd51406cf1ac49c761a5c26ce3994e97de7f1ca469d85248a52"
    size = "136710"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1027, T1189"
  condition:
    filesize == 136710 and hash.sha256(0, filesize) == "2cfa14b2cd1f3fd51406cf1ac49c761a5c26ce3994e97de7f1ca469d85248a52"
}

rule DarkSword_OEKI_ios_lt18_8c4451cf1258
{
  meta:
    description = "O.E.KI iOS <18 obfuscated stage module (SHA-256-derived filename; static decode)"
    family = "DarkSword/O.E.KI"
    file = "8c4451cf1258f9a8d6a8af27864f111fd69a0e99.js"
    sha256 = "2c4a5a49a84f55db0dd5554f7a9e055dbb0eae3782986726c6dcfab84ecd6dc5"
    size = "24310"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1027, T1189"
  condition:
    filesize == 24310 and hash.sha256(0, filesize) == "2c4a5a49a84f55db0dd5554f7a9e055dbb0eae3782986726c6dcfab84ecd6dc5"
}

rule DarkSword_OEKI_ios_lt18_9af53c1bb40f
{
  meta:
    description = "O.E.KI iOS <18 obfuscated stage module (SHA-256-derived filename; static decode)"
    family = "DarkSword/O.E.KI"
    file = "9af53c1bb40f0328841df6149f1ef94f5336ae11.js"
    sha256 = "ebcc76dcd5ef596e732321a8d16eb2dee525c5d9a68c700b7885648c13c65a57"
    size = "164440"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1027, T1189"
  condition:
    filesize == 164440 and hash.sha256(0, filesize) == "ebcc76dcd5ef596e732321a8d16eb2dee525c5d9a68c700b7885648c13c65a57"
}

rule DarkSword_OEKI_ios_lt18_bef10a7c014b
{
  meta:
    description = "O.E.KI iOS <18 obfuscated stage module (SHA-256-derived filename; static decode)"
    family = "DarkSword/O.E.KI"
    file = "bef10a7c014b826e9dd645984e80baf313c1635f.js"
    sha256 = "feb9442c39619d7bb3ff29de8e1d4bebceb1b24f8c0a63da2f2b30a1023dc94f"
    size = "28405"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1027, T1189"
  condition:
    filesize == 28405 and hash.sha256(0, filesize) == "feb9442c39619d7bb3ff29de8e1d4bebceb1b24f8c0a63da2f2b30a1023dc94f"
}

rule DarkSword_OEKI_ios_lt18_f6377d5d4581
{
  meta:
    description = "O.E.KI iOS <18 obfuscated stage module (SHA-256-derived filename; static decode)"
    family = "DarkSword/O.E.KI"
    file = "f6377d5d458183d41c5fd99661c5a306b42c6255.js"
    sha256 = "de1a07d8978725eaa6da5658e373e88264ac90515750201bfbe17947d5a9e788"
    size = "37149"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1027, T1189"
  condition:
    filesize == 37149 and hash.sha256(0, filesize) == "de1a07d8978725eaa6da5658e373e88264ac90515750201bfbe17947d5a9e788"
}

rule DarkSword_OEKI_ios_lt18_ff4f3cb4711f
{
  meta:
    description = "O.E.KI iOS <18 obfuscated stage module (SHA-256-derived filename; static decode)"
    family = "DarkSword/O.E.KI"
    file = "ff4f3cb4711fb364b52de5ab04a8f83140466f89.js"
    sha256 = "593548d714f6d48acb886d42bf576d8fd6b1ddae6f888dda0719671a53463663"
    size = "41967"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1027, T1189"
  condition:
    filesize == 41967 and hash.sha256(0, filesize) == "593548d714f6d48acb886d42bf576d8fd6b1ddae6f888dda0719671a53463663"
}

rule DarkSword_OEKI_pe_worker_2026_10_23_hist
{
  meta:
    description = "O.E.KI previous C2 agent build (0/ baseline, 878644 bytes)"
    family = "DarkSword/O.E.KI"
    file = "pe_worker.js"
    sha256 = "9c9a6f0a32a776c31c81e30fc106fd4a04a49525060a59b3585a52d367e821ed"
    size = "878644"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1071.001, T1573.002, T1041"
  condition:
    filesize == 878644 and hash.sha256(0, filesize) == "9c9a6f0a32a776c31c81e30fc106fd4a04a49525060a59b3585a52d367e821ed"
}

rule DarkSword_OEKI_weifile_2026_10_23_hist
{
  meta:
    description = "O.E.KI previous weifile (0/ baseline, /log.html telemetry)"
    family = "DarkSword/O.E.KI"
    file = "weifile.html"
    sha256 = "438a3ac4a2569c1bbc112a8facc2ae176b5f82899cee637ca39635bd1180c862"
    size = "2571"
    first_seen = "2026-12-25"
    reference = "3/evidence/payloads/payload-manifest-2026-12-25.csv"
    tlp = "WHITE"
    attack = "T1608.001, T1189"
  condition:
    filesize == 2571 and hash.sha256(0, filesize) == "438a3ac4a2569c1bbc112a8facc2ae176b5f82899cee637ca39635bd1180c862"
}
