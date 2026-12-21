// Curated built-in macOS & high-signal YARA-X ruleset for aintivirus.
// Tuned for low false positives and minimal RAM footprint.

rule EICAR_Standard_Test_File {
    meta:
        description = "Standard EICAR antivirus test string"
        severity = "high"
        category = "test"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule MacOS_AMOS_Poseidon_Stealer_Pattern {
    meta:
        description = "macOS infostealer pattern (Atomic Stealer / Poseidon / Banshee style credential & wallet harvesting)"
        severity = "critical"
        category = "infostealer"
    strings:
        $osa_prompt = "display dialog" ascii nocase
        $hidden_ans = "with hidden answer" ascii nocase
        $keychain = "login.keychain-db" ascii nocase
        $cookies = "Cookies.binarycookies" ascii nocase
        $chrome_login = "Chrome/Default/Login Data" ascii nocase
        $electrum = "Electrum/wallets" ascii nocase
        $exodus = "Exodus/exodus.wallet" ascii nocase
        $dscl = "dscl /Local/Default -authonly" ascii nocase
    condition:
        filesize < 25MB and (
            ($osa_prompt and $hidden_ans and ($dscl or $keychain)) or
            ($keychain and $cookies and 1 of ($chrome_login, $electrum, $exodus)) or
            (3 of ($keychain, $cookies, $chrome_login, $electrum, $exodus, $dscl))
        )
}

rule MacOS_Quarantine_Bypass_Dropper {
    meta:
        description = "Script or dropper removing macOS Gatekeeper quarantine attribute and fetching remote payload"
        severity = "high"
        category = "dropper"
    strings:
        $xattr_d = "xattr -d com.apple.quarantine" ascii nocase
        $xattr_dr = "xattr -dr com.apple.quarantine" ascii nocase
        $xattr_c = "xattr -c" ascii nocase
        $curl = "curl " ascii nocase
        $wget = "wget " ascii nocase
        $chmod_x = "chmod +x" ascii nocase
        $tmp_exec = "/tmp/" ascii
        $var_tmp = "/var/tmp/" ascii
        $base64 = "base64 -d" ascii nocase
        $base64_mac = "base64 -D" ascii
    condition:
        filesize < 5MB and
        1 of ($xattr_d, $xattr_dr, $xattr_c) and
        1 of ($curl, $wget, $base64, $base64_mac) and
        1 of ($chmod_x, $tmp_exec, $var_tmp)
}

rule MacOS_Reverse_Shell_OneLiner {
    meta:
        description = "Suspicious interactive reverse shell command pattern"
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

rule MacOS_Suspicious_AppleScript_Obfuscated_Payload {
    meta:
        description = "Obfuscated AppleScript executing shell payload via do shell script"
        severity = "high"
        category = "dropper"
    strings:
        $do_shell = "do shell script" ascii nocase
        $b64 = "base64 -D" ascii
        $b64_low = "base64 -d" ascii
        $curl = "curl -" ascii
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
