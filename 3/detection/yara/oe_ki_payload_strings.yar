// DarkSword / O.E.KI chain - string-based YARA rules (defensive, no exploit logic)
// Generated 2026-12-25 from static review of samples in 3/evidence/payloads/.
// High-fidelity rules use multiple independent chain markers; generic rules are
// marked and should be correlated/triaged. See 3/detection/README.md for FP notes.

rule DarkSword_OEKI_weifile_html
{
  meta:
    description = "O.E.KI weifile delivery HTML: iOS 18 routing to hidden frame + /hit?k=html telemetry"
    family = "DarkSword/O.E.KI"
    role = "delivery/weifile"
    first_seen = "2026-12-25"
    reference = "3/evidence/derived/payload-analysis.md"
    tlp = "WHITE"
    attack = "T1608.001, T1189, T1204"
  strings:
    $frame = "/next-chain/frame.html" ascii
    $hit = "/hit?" ascii
    $khtml = "k=html" ascii
    $iframe_css = "position:absolute;width:1px;height:1px;left:-9999px;top:0;border:0" ascii
    $no_action = "iOS 19+ / 26+: no action." ascii
    $index_js = "index.js?" ascii
    $ios18 = "ios[0] === 18" ascii
  condition:
    filesize < 12000 and $frame and $hit and $iframe_css and 1 of ($khtml, $no_action, $ios18, $index_js)
}

rule DarkSword_OEKI_weifile_generic
{
  meta:
    description = "Generic DarkSword-style weifile (channel/weifile path + hidden iframe + /hit telemetry); overlaps adjacent same-kit deployments"
    family = "DarkSword/Coruna kit (generic)"
    role = "delivery/weifile (generic)"
    first_seen = "2026-12-25"
    reference = "3/evidence/derived/payload-analysis.md"
    tlp = "WHITE"
    attack = "T1608.001, T1189"
  strings:
    $html = "<html" nocase ascii
    $ch = "channel" ascii
    $hit = "/hit?" ascii
    $khtml = "k=html" ascii
    $frame = "/next-chain/frame.html" ascii
    $one = "1px" ascii
    $idx = "index.js?" ascii
    $nolog = "nolog=1" ascii
  condition:
    filesize < 30000 and $html and $ch and 3 of ($hit, $frame, $khtml, $one, $idx, $nolog) and ($frame or $hit)
}

rule DarkSword_OEKI_frame_gate
{
  meta:
    description = "O.E.KI frame.html gate (Gofun-style; MAX_TRIES=5; 10min _x_pe_done lock; ?force=1 reset)"
    family = "DarkSword/O.E.KI"
    role = "gate/loader bootstrap"
    first_seen = "2026-12-25"
    reference = "3/evidence/derived/payload-analysis.md"
    tlp = "WHITE"
    attack = "T1608.001, T1204"
  strings:
    $gofun = "Gofun-style gate" ascii
    $pe = "_x_pe_done" ascii
    $max = "MAX_TRIES = 5" ascii
    $try = "_x_try_ts" ascii
    $loader = "rce_loader.js?" ascii
    $force = "?force=1" ascii
  condition:
    filesize < 10000 and $gofun and $pe and 2 of ($max, $try, $loader, $force)
}

rule DarkSword_OEKI_rce_loader
{
  meta:
    description = "O.E.KI rce_loader.js: LIVE band 18.4.0-18.7.2, 18.7.3+ out, worker/module selection"
    family = "DarkSword/O.E.KI"
    role = "stage-1 loader"
    first_seen = "2026-12-25"
    reference = "3/evidence/derived/payload-analysis.md"
    tlp = "WHITE"
    attack = "T1608.001, T1204"
  strings:
    $live = "LIVE=18.4.0-18.7.2" ascii
    $patched = "18.7.3+ patched / out of LIVE" ascii
    $worker = "rce_worker_18.7.js" ascii
    $handoff = "stage1HandoffWarning" ascii
    $flip = "flipPhoneParsing" ascii
    $base = "normalizeChainBase" ascii
    $unsupported = "unsupported iOS" ascii
  condition:
    filesize > 8000 and filesize < 40000 and 4 of them and ($live or $worker)
}

rule DarkSword_OEKI_stage1_worker
{
  meta:
    description = "O.E.KI stage-1 worker (18.4/18.6/18.7): fetches /sbx0_main_18.4.js and signals pe_start"
    family = "DarkSword/O.E.KI"
    role = "stage-1 worker"
    first_seen = "2026-12-25"
    reference = "3/evidence/derived/payload-analysis.md"
    tlp = "WHITE"
    attack = "T1608.001, T1204"
  strings:
    $sbx0 = "/sbx0_main_18.4.js" ascii
    $pestart = "pe_start" ascii
    $log = "/log.html?" ascii
    $stage1 = "stage1_rce" ascii
    $dark = "DarkSword LIVE PE" ascii
    $prefetch = "prefetch sbx0_main_18.4.js before RCE" ascii
    $peexfil = "pe exfil" ascii
  condition:
    filesize > 40000 and $sbx0 and 2 of ($pestart, $log, $peexfil, $stage1, $dark, $prefetch)
}

rule DarkSword_OEKI_pe_worker_agent
{
  meta:
    description = "O.E.KI pe_worker.js C2 agent 1.0.56 (37ole7no82xtgse.icu /beacon /result /kbd; wallet/keychain/kbd modules)"
    family = "DarkSword/O.E.KI"
    role = "post-exploitation C2 agent"
    first_seen = "2026-12-25"
    reference = "3/evidence/derived/payload-analysis.md"
    tlp = "WHITE"
    attack = "T1071.001, T1573.002, T1041, T1555, T1056.001, T1005"
  strings:
    $beacon = "37ole7no82xtgse.icu/beacon" ascii
    $result = "37ole7no82xtgse.icu/result" ascii
    $kbd = "37ole7no82xtgse.icu/kbd" ascii
    $ver = "C2_AGENT_VERSION" ascii
    $verstr = "1.0.56" ascii
    $bound = "HqBound7photo" ascii
    $pwd = "reportAppPwd" ascii
    $fg = "/var/tmp/cysb_fg_" ascii
    $kc = "/tmp/keychain_c2_dump.json" ascii
    $tg = "/api/tg/t" ascii
    $wp = "/api/wp/t" ascii
    $noval = "kCFStreamSSLValidatesCertificateChain" ascii
  condition:
    filesize > 400000 and $beacon and $result and 2 of ($kbd, $ver, $verstr, $bound, $pwd, $fg, $kc, $tg, $wp, $noval)
}

rule DarkSword_OEKI_pe_worker_generic
{
  meta:
    description = "O.E.KI-style PE agent with rotated C2 domain: kbd/wallet/telegram/whatsapp/sandbox markers"
    family = "DarkSword/O.E.KI (generic)"
    role = "post-exploitation C2 agent (rotated C2)"
    first_seen = "2026-12-25"
    reference = "3/evidence/derived/payload-analysis.md"
    tlp = "WHITE"
    attack = "T1071.001, T1041, T1555, T1056.001, T1005"
  strings:
    $bound = "HqBound7photo" ascii
    $pwd = "reportAppPwd" ascii
    $fg = "/var/tmp/cysb_fg_" ascii
    $kq = "/var/tmp/kbd_q" ascii
    $hello = "kbd_hello" ascii
    $dsarm = "/var/tmp/ds_kbd_arm" ascii
    $tg = "/api/tg/t" ascii
    $wp = "/api/wp/t" ascii
    $ver = "C2_AGENT_VERSION" ascii
  condition:
    filesize > 500000 and 4 of them and ($bound or $pwd)
}

rule DarkSword_OEKI_sandbox_escape_stage
{
  meta:
    description = "O.E.KI sbx0_main_18.4.js / sbx1_main.js post-RCE sandbox and PE spawn stages"
    family = "DarkSword/O.E.KI"
    role = "post-RCE sandbox escape / PE spawn"
    first_seen = "2026-12-25"
    reference = "3/evidence/derived/payload-analysis.md"
    tlp = "WHITE"
    attack = "T1204, T1106, T1055, T1608.001"
  strings:
    $sbx1_ref = "/sbx1_main.js" ascii
    $stage7 = "[sbx0] stage7: fetching sbx1_main.js" ascii
    $stage6 = "[sbx0] stage6: SBX0 COMPLETE! loading sbx1..." ascii
    $pe = "pe_worker.js" ascii
    $spawn = "Spawning PE" ascii
    $dark = "DarkSword LIVE PE" ascii
    $lpe = "{{LPE_64BITE}}" ascii
    $mpd = "[MPD] pe spawned" ascii
  condition:
    filesize > 200000 and 3 of them and ($sbx1_ref or $pe)
}

rule DarkSword_OEKI_sbx1_pe_spawner
{
  meta:
    description = "O.E.KI sbx1_main.js: fetches pe_worker.js, prepends __CHANNEL_CODE__ and spawns PE"
    family = "DarkSword/O.E.KI"
    role = "PE spawner"
    first_seen = "2026-12-25"
    reference = "3/evidence/derived/payload-analysis.md"
    tlp = "WHITE"
    attack = "T1055, T1106, T1608.001"
  strings:
    $pe = "getJS('pe_worker.js')" ascii
    $spawn = "function spawn_pe()" ascii
    $dark = "DarkSword LIVE PE" ascii
    $lpe = "{{LPE_64BITE}}" ascii
  condition:
    filesize > 250000 and $pe and $spawn and $dark and $lpe
}

rule DarkSword_OEKI_index_lt18_loader
{
  meta:
    description = "O.E.KI iOS <18 index.js loader: obfuscated loader token + SHA-256-derived remote module fetch"
    family = "DarkSword/O.E.KI"
    role = "iOS <18 branch loader"
    first_seen = "2026-12-25"
    reference = "3/evidence/derived/payload-analysis.md"
    tlp = "WHITE"
    attack = "T1027, T1608.001, T1189"
  strings:
    $token = "cecd08aa6ff548c2" ascii
    $ob = "obChTK" ascii
    $zk = "ZKvD0e" ascii
    $hpl = "hPL3On" ascii
    $fn = "fqMaGkN" ascii
  condition:
    filesize > 40000 and filesize < 70000 and $token and 3 of ($ob, $zk, $hpl, $fn)
}

rule DarkSword_OEKI_ios_lt18_module
{
  meta:
    description = "O.E.KI iOS <18 obfuscated module family (obChTK / fgPoij / hPL3On / String.fromCharCode XOR loader); generic to Coruna-style modules"
    family = "DarkSword/O.E.KI iOS<18 (generic)"
    role = "obfuscated stage module (generic)"
    first_seen = "2026-12-25"
    reference = "3/evidence/derived/payload-analysis.md"
    tlp = "WHITE"
    attack = "T1027, T1608.001, T1189"
  strings:
    $ob = "globalThis.obChTK" ascii
    $fg = "fgPoij" ascii
    $hpl = "hPL3On" ascii
    $xor = "String.fromCharCode(x ^" ascii
    $join = ".join(\"\")" ascii
    $map = ".map(" ascii
  condition:
    filesize > 8000 and filesize < 200000 and $ob and ($fg or $hpl) and 2 of ($xor, $join, $map)
}

rule DarkSword_OEKI_hidden_iframe_landing
{
  meta:
    description = "Landing page with hidden/off-screen iframe loading a /channel/<X.Y.ZZ>/weifile/weifile.html URL"
    family = "DarkSword/Coruna kit (delivery)"
    role = "compromised landing page injection"
    first_seen = "2026-12-25"
    reference = "3/evidence/derived/payload-analysis.md"
    tlp = "WHITE"
    attack = "T1608.004, T1189"
  strings:
    $ch = "/channel/" ascii
    $wf = "/weifile/weifile.html" ascii
    $fixed = "position:fixed" ascii
    $off = "left:-1000px" ascii
    $pe = "pointer-events:none" ascii
    $abs = "position:absolute" ascii
    $off2 = "left:-9999px" ascii
  condition:
    filesize < 3000000 and $ch and $wf and 2 of ($fixed, $off, $pe, $abs, $off2)
}
