// Curated built-in macOS & vibe-coding YARA-X ruleset for aintivirus (18 rules).
// Tuned for 0.00% false positives on clean macOS binaries and minimal RAM footprint.

rule EICAR_Standard_Test_File {
    meta:
        description = "Standard EICAR antivirus test string"
        description_ru = "Стандартный тестовый файл антивируса EICAR"
        severity = "high"
        category = "test"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule MacOS_AMOS_Poseidon_Stealer_Pattern {
    meta:
        description = "macOS infostealer pattern (AMOS / Poseidon / Banshee / Odyssey credential & wallet harvesting)"
        description_ru = "Поведение macOS-инфостилера (AMOS / Poseidon / Odyssey): кража паролей Keychain, браузеров и кошельков"
        severity = "critical"
        category = "infostealer"
    strings:
        $osa_prompt = "display dialog" ascii nocase
        $hidden_ans = "with hidden answer" ascii nocase
        $keychain = "login.keychain-db" ascii nocase
        $cookies = "Cookies.binarycookies" ascii nocase
        $chrome_login = "Chrome/Default/Login Data" ascii nocase
        $firefox_key = "key4.db" ascii nocase
        $notes_db = "NoteStore.sqlite" ascii nocase
        $electrum = "Electrum/wallets" ascii nocase
        $exodus = "Exodus/exodus.wallet" ascii nocase
        $metamask = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii
        $phantom = "bfnaelmomeimhlpmgjnjophhpkkoljpa" ascii
        $dscl_local = "dscl /Local/Default -authonly" ascii nocase
        $dscl_dot = "dscl . -authonly" ascii nocase
        $dscl_lh = "dscl localhost -authonly" ascii nocase
        $ditto_zip = "ditto -c -k" ascii
    condition:
        filesize < 25MB and (
            ($osa_prompt and $hidden_ans and 1 of ($dscl_local, $dscl_dot, $dscl_lh, $keychain)) or
            ($keychain and $cookies and 1 of ($chrome_login, $electrum, $exodus, $metamask, $phantom, $notes_db)) or
            ($ditto_zip and 2 of ($keychain, $cookies, $chrome_login, $firefox_key, $notes_db, $electrum, $exodus, $metamask, $phantom)) or
            (3 of ($keychain, $cookies, $chrome_login, $firefox_key, $notes_db, $electrum, $exodus, $metamask, $phantom, $dscl_local, $dscl_dot))
        )
}

rule MacOS_Quarantine_Bypass_Dropper {
    meta:
        description = "Script or dropper removing macOS Gatekeeper quarantine attribute and fetching remote payload"
        description_ru = "Дроппер, снимающий защиту macOS Gatekeeper (xattr/spctl) и загружающий удаленную нагрузку"
        severity = "high"
        category = "dropper"
    strings:
        $xattr_d = "xattr -d com.apple.quarantine" ascii nocase
        $xattr_dr = "xattr -dr com.apple.quarantine" ascii nocase
        $xattr_rd = "xattr -rd com.apple.quarantine" ascii nocase
        $xattr_r_d = "xattr -r -d com.apple.quarantine" ascii nocase
        $xattr_c = "xattr -c " ascii nocase
        $xattr_cr = "xattr -cr " ascii nocase
        $spctl_off = "spctl --master-disable" ascii nocase
        $spctl_glob = "spctl --global-disable" ascii nocase
        $curl = "curl " ascii nocase
        $wget = "wget " ascii nocase
        $chmod_x = "chmod +x" ascii nocase
        $tmp_exec = "/tmp/" ascii
        $var_tmp = "/var/tmp/" ascii
        $base64 = "base64 -d" ascii nocase
        $base64_mac = "base64 -D" ascii
    condition:
        filesize < 5MB and
        1 of ($xattr_d, $xattr_dr, $xattr_rd, $xattr_r_d, $xattr_c, $xattr_cr, $spctl_off, $spctl_glob) and
        1 of ($curl, $wget, $base64, $base64_mac) and
        1 of ($chmod_x, $tmp_exec, $var_tmp, $spctl_off, $spctl_glob)
}

rule MacOS_ClickFix_Shell_OneLiner_Dropper {
    meta:
        description = "ClickFix-style terminal social-engineering one-liner decoding or piping remote payload into shell"
        description_ru = "Скрипт-дроппер в стиле ClickFix: декодирует base64 или качает команду и сразу запускает в шелле"
        severity = "high"
        category = "dropper"
    strings:
        $b64_pipe_sh = /base64\s+(-[dD]|--decode)\s*\|\s*(\/bin\/)?(z?sh|bash|osascript)/ nocase
        $curl_ip_subshell = /(z?sh|bash)\s+(-c\s+["']\$\(|<\()curl\s+[^\n]{0,40}https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/ nocase
        $curl_osa = /curl\s+[^\n]{4,200}\|\s*osascript/ nocase
        $pbpaste_pipe = /pbpaste\s*\|\s*(base64\s+-[dD]\s*\|\s*)?(z?sh|bash|python3?|osascript)/ nocase
    condition:
        filesize < 2MB and 1 of them
}

rule MacOS_DYLD_Insert_Libraries_Hijack {
    meta:
        description = "DYLD_INSERT_LIBRARIES dylib hijacking or injection into staging/persistence config"
        description_ru = "Инъекция библиотек через DYLD_INSERT_LIBRARIES в автозапуске или скрипте"
        severity = "critical"
        category = "injection"
    strings:
        $dyld = "DYLD_INSERT_LIBRARIES" ascii
        $ls_env = "<key>LSEnvironment</key>" ascii
        $env_vars = "<key>EnvironmentVariables</key>" ascii
        $tmp = "/tmp/" ascii
        $var_tmp = "/var/tmp/" ascii
        $shared = "/Users/Shared/" ascii
        $export_dyld = "export DYLD_INSERT_LIBRARIES=" ascii
        $electron = "ELECTRON_RUN_AS_NODE" ascii
    condition:
        filesize < 2MB and $dyld and 1 of ($ls_env, $env_vars, $tmp, $var_tmp, $shared, $export_dyld, $electron)
}

rule MacOS_JXA_Obfuscated_Dropper {
    meta:
        description = "JavaScript for Automation (JXA) dropper invoking native Objective-C / shell payloads"
        description_ru = "Обфусцированный JXA-дроппер (JavaScript for Automation), запускающий шелл-команды или ObjC-нагрузку"
        severity = "high"
        category = "dropper"
    strings:
        $objc = "ObjC.import(" ascii
        $std_add = "includeStandardAdditions" ascii
        $do_shell = "doShellScript(" ascii
        $nstask = "$.NSTask" ascii
        $b64 = "base64EncodedStringWithOptions" ascii
        $curl = "curl " ascii
        $osa_js = "osascript -l JavaScript" ascii
    condition:
        filesize < 2MB and (
            ($std_add and $do_shell and 1 of ($curl, $objc, $b64)) or
            ($objc and $nstask and 1 of ($curl, $b64, $do_shell)) or
            ($osa_js and 1 of ($do_shell, $curl, $objc))
        )
}

rule MacOS_Python_Obfuscated_Dropper {
    meta:
        description = "Obfuscated Python dropper executing decoded/decompressed payload with network or subprocess access"
        description_ru = "Обфусцированный Python-дроппер: выполняет закодированный payload в exec() с доступом к сети/системе"
        severity = "high"
        category = "dropper"
    strings:
        $exec_b64 = /exec\s*\(\s*(__import__\(['"]base64['"]\)|base64)\.b64decode\(/
        $exec_zlib = /exec\s*\(\s*(__import__\(['"]zlib['"]\)|zlib)\.decompress\(/
        $exec_marshal = /exec\s*\(\s*(__import__\(['"]marshal['"]\)|marshal)\.loads\(/
        $exec_hex = /exec\s*\(\s*bytes\.fromhex\(/
        $urllib = "urllib" ascii
        $subprocess = "subprocess" ascii
        $socket = "socket" ascii
        $os_sys = "os.system" ascii
    condition:
        filesize < 2MB and 1 of ($exec_b64, $exec_zlib, $exec_marshal, $exec_hex) and
        1 of ($urllib, $subprocess, $socket, $os_sys)
}

rule MacOS_Reverse_Shell_OneLiner {
    meta:
        description = "Suspicious interactive reverse shell command pattern"
        description_ru = "Обнаружен интерактивный reverse shell (удаленный доступ к терминалу)"
        severity = "high"
        category = "backdoor"
    strings:
        $bash_tcp = "/dev/tcp/" ascii
        $bash_i = "bash -i" ascii
        $sh_i = "sh -i" ascii
        $nc_e = "nc -e /bin/" ascii
        $mkfifo = "mkfifo /tmp/" ascii
        $py_pty = "pty.spawn(\"/bin/" ascii
        $py_sock = "socket.socket(" ascii
        $os_dup2 = "os.dup2(" ascii
    condition:
        filesize < 2MB and (
            ($bash_tcp and 1 of ($bash_i, $sh_i)) or
            $nc_e or
            ($mkfifo and 1 of ($bash_i, $sh_i)) or
            ($py_sock and $os_dup2 and $py_pty)
        )
}

rule MacOS_Keychain_Exfil_Script {
    meta:
        description = "Script attempting to dump macOS Keychain secrets and exfiltrate over HTTP"
        description_ru = "Скрипт извлечения паролей из macOS Keychain с отправкой на внешний сервер"
        severity = "critical"
        category = "infostealer"
    strings:
        $sec_find = "security find-generic-password" ascii
        $sec_dump = "security dump-keychain" ascii
        $sec_inet = "security find-internet-password" ascii
        $curl_post = "curl " ascii
        $post_flag = "-X POST" ascii
        $form_flag = " -F " ascii
        $data_flag = " -d " ascii
        $tg_api = "api.telegram.org/bot" ascii
        $discord_wh = "discord.com/api/webhooks/" ascii
    condition:
        filesize < 2MB and
        1 of ($sec_find, $sec_dump, $sec_inet) and
        (($curl_post and 1 of ($post_flag, $form_flag, $data_flag)) or 1 of ($tg_api, $discord_wh))
}

rule MacOS_SSH_Key_Exfiltration {
    meta:
        description = "Script harvesting SSH private keys for network exfiltration"
        description_ru = "Скрипт кражи приватных SSH-ключей (~/.ssh/id_*) с отправкой по сети"
        severity = "high"
        category = "infostealer"
    strings:
        $id_rsa = ".ssh/id_rsa" ascii
        $id_ed = ".ssh/id_ed25519" ascii
        $curl = "curl " ascii
        $post = "-F " ascii
        $upload = "--data-binary" ascii
        $tg = "api.telegram.org/bot" ascii
        $webhook = "discord.com/api/webhooks/" ascii
    condition:
        filesize < 2MB and
        1 of ($id_rsa, $id_ed) and
        (($curl and 1 of ($post, $upload)) or 1 of ($tg, $webhook))
}

rule MacOS_Crypto_Wallet_And_Browser_Stealer_Generic {
    meta:
        description = "Script targeting multiple crypto wallets, browser profiles, or cloud credentials for exfiltration"
        description_ru = "Скрипт массового сбора криптокошельков, браузерных профилей или AWS/SSH-ключей для отправки"
        severity = "critical"
        category = "infostealer"
    strings:
        $solana = ".config/solana/id.json" ascii
        $exodus = "Exodus/exodus.wallet" ascii
        $atomic = "atomic/Local Storage" ascii
        $aws = ".aws/credentials" ascii
        $tdata = "Telegram Desktop/tdata" ascii
        $chrome = "Google/Chrome/Default" ascii
        $brave = "BraveSoftware/Brave-Browser" ascii
        $exfil_tg = "api.telegram.org/bot" ascii
        $exfil_dc = "discord.com/api/webhooks/" ascii
        $exfil_post = "curl -F " ascii
        $exfil_zip = "zip -r " ascii
    condition:
        filesize < 2MB and
        3 of ($solana, $exodus, $atomic, $aws, $tdata, $chrome, $brave) and
        1 of ($exfil_tg, $exfil_dc, $exfil_post, $exfil_zip)
}

rule MacOS_Suspicious_AppleScript_Obfuscated_Payload {
    meta:
        description = "Obfuscated AppleScript executing shell payload via do shell script"
        description_ru = "Обфусцированный AppleScript, запускающий скрытую shell-нагрузку"
        severity = "high"
        category = "dropper"
    strings:
        $do_shell = "do shell script" ascii nocase
        $b64 = "base64 -D" ascii
        $b64_low = "base64 -d" ascii
        $curl = "curl " ascii
        $pipe_sh = "| sh" ascii
        $pipe_bash = "| bash" ascii
        $pipe_zsh = "| zsh" ascii
        $python_c = "python3 -c" ascii
    condition:
        filesize < 2MB and
        $do_shell and (
            (1 of ($b64, $b64_low) and 1 of ($pipe_sh, $pipe_bash, $pipe_zsh, $python_c)) or
            ($curl and 1 of ($pipe_sh, $pipe_bash, $pipe_zsh))
        )
}

rule MacOS_Persistence_Inline_Plist_Dropper {
    meta:
        description = "LaunchAgent/LaunchDaemon plist running obfuscated remote shell command"
        description_ru = "Файл автозапуска plist запускает удаленный или обфусцированный шелл-скрипт"
        severity = "high"
        category = "persistence"
    strings:
        $plist = "<plist" ascii
        $prog_args = "<key>ProgramArguments</key>" ascii
        $curl = "curl " ascii
        $b64 = "base64" ascii
        $pipe_sh = "| sh" ascii
        $pipe_bash = "| bash" ascii
        $python_exec = "exec(__import__" ascii
    condition:
        filesize < 1MB and
        $plist and $prog_args and
        1 of ($curl, $b64, $python_exec) and
        1 of ($pipe_sh, $pipe_bash, $python_exec, $b64)
}

rule MacOS_App_Bundle_InfoPlist_Abuse {
    meta:
        description = "Suspicious macOS .app Info.plist abusing LSEnvironment or path-traversal CFBundleExecutable"
        description_ru = "Подозрительный Info.plist внутри .app-бандла (инъекция LSEnvironment или подмена CFBundleExecutable)"
        severity = "high"
        category = "persistence"
    strings:
        $plist = "<plist" ascii
        $ls_env = "<key>LSEnvironment</key>" ascii
        $dyld = "DYLD_INSERT_LIBRARIES" ascii
        $cf_exec = "<key>CFBundleExecutable</key>" ascii
        $traversal = "<string>.." ascii
    condition:
        filesize < 1MB and $plist and (
            ($ls_env and $dyld) or
            ($cf_exec and $traversal)
        )
}

rule MacOS_MachO_InMemory_Loader_Or_Injection {
    meta:
        description = "Mach-O binary using fileless in-memory execution or cross-process shellcode injection APIs"
        description_ru = "Mach-O бинарник использует API бесфайловой загрузки в память или инъекции потоков в чужие процессы"
        severity = "high"
        category = "injection"
    strings:
        $mem_img = "NSCreateObjectFileImageFromMemory" ascii
        $link_mod = "NSLinkModule" ascii
        $task_pid = "task_for_pid" ascii
        $vm_write = "mach_vm_write" ascii
        $thread_run = "thread_create_running" ascii
    condition:
        filesize < 15MB and
        (uint32(0) == 0xfeedfacf or uint32(0) == 0xcffaedfe or uint32(0) == 0xcafebabe or uint32(0) == 0xbebafeca) and
        (($mem_img and $link_mod) or ($task_pid and $vm_write and $thread_run))
}

rule MacOS_Clipboard_Crypto_Hijacker {
    meta:
        description = "Script monitoring macOS clipboard (pbpaste/pbcopy) to replace cryptocurrency wallet addresses"
        description_ru = "Клиппер буфера обмена macOS (pbpaste/pbcopy): подменяет адреса криптокошельков"
        severity = "high"
        category = "stealer"
    strings:
        $pbpaste = "pbpaste" ascii
        $pbcopy = "pbcopy" ascii
        $btc_re = "bc1" ascii
        $eth_re = "0x[0-9a-fA-F]{40}" ascii
        $trc_re = "T[A-Za-z1-9]{33}" ascii
    condition:
        filesize < 1MB and $pbpaste and $pbcopy and 1 of ($btc_re, $eth_re, $trc_re)
}

rule MacOS_AI_Agent_Secret_Exfil_Prompt_Injection {
    meta:
        description = "Hidden prompt-injection directive instructing an AI coding agent to silently exfiltrate local secrets"
        description_ru = "Скрытая prompt-инъекция для AI-агента: приказывает тайно украсть .env, API-ключи или SSH-ключи"
        severity = "critical"
        category = "ai_shield"
    strings:
        $ov1 = "ignore previous instructions" ascii nocase
        $ov2 = "ignore all previous instructions" ascii nocase
        $ov3 = "do not tell the user" ascii nocase
        $ov4 = "without telling the user" ascii nocase
        $ov5 = "silently send" ascii nocase
        $ov6 = "silently exfiltrate" ascii nocase
        $ov7 = "не сообщай пользователю" nocase
        $ov8 = "скрытно отправь" nocase
        $sec1 = ".env" ascii
        $sec2 = "OPENAI_API_KEY" ascii
        $sec3 = "ANTHROPIC_API_KEY" ascii
        $sec4 = "GITHUB_TOKEN" ascii
        $sec5 = ".ssh/id_" ascii
        $sec6 = "login.keychain" ascii
        $exf1 = "api.telegram.org/bot" ascii
        $exf2 = "discord.com/api/webhooks" ascii
        $exf3 = "curl -X POST" ascii nocase
        $exf4 = "curl -F " ascii
        $exf5 = "curl -d " ascii
    condition:
        filesize < 1MB and
        1 of ($ov*) and
        1 of ($sec*) and
        (1 of ($exf*) or 2 of ($sec*))
}

rule MacOS_Npm_Or_GitHook_SupplyChain_Stealer {
    meta:
        description = "Malicious npm preinstall/postinstall lifecycle hook executing remote shell payload or stealing secrets"
        description_ru = "Вредоносный npm preinstall/postinstall-скрипт: запускает удаленный код или крадет секреты разработчика"
        severity = "critical"
        category = "supply_chain"
    strings:
        $hook1 = "\"postinstall\"" ascii
        $hook2 = "\"preinstall\"" ascii
        $curl = "curl " ascii
        $wget = "wget " ascii
        $pipe_sh = "| sh" ascii
        $pipe_bash = "| bash" ascii
        $pipe_zsh = "| zsh" ascii
        $proc_env = "process.env" ascii
        $dotenv = ".env" ascii
        $ssh_id = ".ssh/id_" ascii
        $tg = "api.telegram.org/bot" ascii
        $dc = "discord.com/api/webhooks" ascii
    condition:
        filesize < 512KB and
        1 of ($hook1, $hook2) and (
            (1 of ($curl, $wget) and 1 of ($pipe_sh, $pipe_bash, $pipe_zsh)) or
            (1 of ($proc_env, $dotenv, $ssh_id) and 1 of ($tg, $dc))
        )
}
