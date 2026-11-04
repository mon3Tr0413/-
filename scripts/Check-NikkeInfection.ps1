<#
.SYNOPSIS
  NIKKE（勝利女神：妮姬）PC 啟動器遭植入事件（2026/10）唯讀自檢掃描程式。

.DESCRIPTION
  依 ioc\iocs.json 的指標，檢查本機是否有感染跡象：
    1. 遊戲目錄 Launcher\intl_service\debug.log 是否有 k2f_chan 等字串
    2. Launcher\log\tinyget 是否有 insight.bundle 下載紀錄 / LuaJIT 代理程式
    3. %APPDATA%\nikke_launcher*\tbs_cache 快取（Code Cache、LevelDB、HSTS）
    4. %TEMP% 的 k2f-* 暫存檔
    5. HKCU COM CLSID 劫持與 Chrome PlatformExperienceHelper 惡意 DLL
    6. 已載入惡意 DLL 的程序、對惡意 IP 的連線、DNS 快取
  本程式「只讀取、不刪除、不修改」系統，只會在 reports\ 寫出報告檔。
  掃描結束後會詢問是否執行 Microsoft Defender 離線掃描（需使用者同意兩次才會執行）。

.PARAMETER GamePath
  NIKKE 安裝目錄（例如 D:\NIKKE）。不指定時自動搜尋。

.PARAMETER IocFile
  IOC 設定檔路徑，預設為 ..\ioc\iocs.json。

.PARAMETER OutDir
  報告輸出目錄，預設為 ..\reports。

.PARAMETER NoPrompt
  不詢問離線掃描（適合自動化執行）。

.NOTES
  退出碼：0 = 未發現已知 IOC、1 = 可疑（曾接觸惡意載入器）、2 = 高度疑似感染
#>
[CmdletBinding()]
param(
    [string[]]$GamePath,
    [string]$IocFile,
    [string]$OutDir,
    [switch]$NoPrompt
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

$ScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot   = Split-Path -Parent $ScriptRoot
if (-not $IocFile) { $IocFile = Join-Path $RepoRoot 'ioc\iocs.json' }
if (-not $OutDir)  { $OutDir  = Join-Path $RepoRoot 'reports' }

if (-not (Test-Path -LiteralPath $IocFile)) {
    Write-Host "[錯誤] 找不到 IOC 設定檔：$IocFile" -ForegroundColor Red
    exit 3
}
$Ioc = Get-Content -LiteralPath $IocFile -Raw -Encoding UTF8 | ConvertFrom-Json

# ---------------------------------------------------------------- 共用
$Findings = New-Object System.Collections.Generic.List[object]
$Checked  = New-Object System.Collections.Generic.List[string]

function Add-Finding {
    param([ValidateSet('HIGH','MEDIUM','LOW','INFO')][string]$Severity,
          [string]$Check, [string]$Message, [string]$Evidence = '')
    $Findings.Add([pscustomobject]@{
        Severity = $Severity; Check = $Check; Message = $Message; Evidence = $Evidence
    })
    $color = @{ HIGH = 'Red'; MEDIUM = 'Yellow'; LOW = 'DarkYellow'; INFO = 'Cyan' }[$Severity]
    Write-Host ("  [{0}] {1}" -f $Severity, $Message) -ForegroundColor $color
    if ($Evidence) { Write-Host ("         {0}" -f $Evidence) -ForegroundColor DarkGray }
}

function Write-Section([string]$Title) {
    Write-Host ''
    Write-Host "== $Title" -ForegroundColor White
    $Checked.Add($Title)
}

function Get-Sha256([string]$Path) {
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $fs  = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
        try { return ([BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '').ToLower() }
        finally { $fs.Dispose(); $sha.Dispose() }
    } catch { return $null }
}

function Get-FileHead([string]$Path, [int]$Count = 4) {
    try {
        $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
        try {
            $buf = New-Object byte[] $Count
            $n = $fs.Read($buf, 0, $Count)
            return (([BitConverter]::ToString($buf, 0, $n)) -replace '-', '').ToUpper()
        } finally { $fs.Dispose() }
    } catch { return '' }
}

# 以共享模式讀取（啟動器執行中也能讀），bytes 以 Latin1 轉字串方便搜尋 ASCII 標記
function Read-TextShared([string]$Path, [long]$MaxBytes = 64MB) {
    try {
        $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
        try {
            $len = [Math]::Min($fs.Length, $MaxBytes)
            $buf = New-Object byte[] $len
            $read = 0
            while ($read -lt $len) {
                $n = $fs.Read($buf, $read, $len - $read)
                if ($n -le 0) { break }
                $read += $n
            }
            return [System.Text.Encoding]::GetEncoding(28591).GetString($buf, 0, $read)
        } finally { $fs.Dispose() }
    } catch { return $null }
}

function Find-Lines([string]$Text, [string]$Pattern, [int]$Max = 3) {
    $out = @()
    if (-not $Text) { return $out }
    foreach ($line in ($Text -split "`r?`n")) {
        if ($line.IndexOf($Pattern, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $s = $line.Trim()
            if ($s.Length -gt 200) { $s = $s.Substring(0, 200) + '...' }
            $out += $s
            if ($out.Count -ge $Max) { break }
        }
    }
    return $out
}

# Chromium TransportSecurity 以 base64(SHA256(DNS wire format)) 儲存主機名稱
function Get-ChromiumHostHash([string]$HostName) {
    $bytes = New-Object System.Collections.Generic.List[byte]
    foreach ($label in $HostName.TrimEnd('.').Split('.')) {
        $b = [System.Text.Encoding]::ASCII.GetBytes($label.ToLower())
        $bytes.Add([byte]$b.Length); $bytes.AddRange($b)
    }
    $bytes.Add(0)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return [Convert]::ToBase64String($sha.ComputeHash($bytes.ToArray())) } finally { $sha.Dispose() }
}

function Get-RegDefault([string]$KeyPath) {
    try { $k = Get-Item -LiteralPath $KeyPath -ErrorAction Stop; return [string]$k.GetValue('') } catch { return $null }
}

$HashMap = @{}
foreach ($h in $Ioc.hashes_sha256) { $HashMap[$h.sha256.ToLower()] = $h }

$IsWindowsOS = ($env:OS -eq 'Windows_NT')

Write-Host '============================================================' -ForegroundColor White
Write-Host ' NIKKE PC 啟動器植入事件 自檢掃描（唯讀）' -ForegroundColor White
Write-Host (" IOC 版本：{0}（{1}）" -f $Ioc.meta.ioc_version, $Ioc.meta.status)
Write-Host (" 主機：{0}　使用者：{1}　時間：{2}" -f $env:COMPUTERNAME, $env:USERNAME, (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Write-Host '============================================================' -ForegroundColor White
if (-not $IsWindowsOS) {
    Write-Host '[注意] 非 Windows 環境，登錄檔 / 網路 / 程序檢查會略過。Linux / Steam Deck 請改用 nikke_check.py。' -ForegroundColor Yellow
}

# ---------------------------------------------------------------- 1. 找遊戲目錄
Write-Section '尋找 NIKKE 安裝目錄'
$GameDirs = New-Object System.Collections.Generic.List[string]
function Add-GameDir([string]$p) {
    if (-not $p) { return }
    $p = $p.Trim('"').TrimEnd('\')
    # 使用者可能指到 Launcher 子目錄
    if ((Split-Path -Leaf $p) -ieq 'Launcher') { $p = Split-Path -Parent $p }
    if ((Test-Path -LiteralPath (Join-Path $p 'Launcher')) -and -not ($GameDirs -contains $p)) { $GameDirs.Add($p) }
}

if ($GamePath) { foreach ($g in $GamePath) { Add-GameDir $g } }
else {
    if ($IsWindowsOS) {
        $uninstallKeys = @(
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
        foreach ($k in $uninstallKeys) {
            Get-ItemProperty -Path $k -ErrorAction SilentlyContinue |
                Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -match 'NIKKE' } |
                ForEach-Object {
                    if ($_.PSObject.Properties['InstallLocation']) { Add-GameDir $_.InstallLocation }
                    if ($_.PSObject.Properties['DisplayIcon'] -and $_.DisplayIcon) {
                        $icon = ($_.DisplayIcon -split ',')[0].Trim('"')
                        Add-GameDir (Split-Path -Parent $icon)
                        Add-GameDir (Split-Path -Parent (Split-Path -Parent $icon))
                    }
                }
        }
        Get-Process -Name 'nikke_launcher' -ErrorAction SilentlyContinue | ForEach-Object {
            try { $exe = $_.Path; Add-GameDir (Split-Path -Parent $exe); Add-GameDir (Split-Path -Parent (Split-Path -Parent $exe)) } catch {}
        }
        $drives = [System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady } | ForEach-Object { $_.RootDirectory.FullName }
        foreach ($d in $drives) {
            foreach ($rel in $Ioc.game_dir.candidate_relative_dirs) { Add-GameDir (Join-Path $d $rel) }
        }
    }
}

if ($GameDirs.Count -eq 0) {
    Add-Finding INFO '遊戲目錄' '找不到 NIKKE 安裝目錄，遊戲目錄相關檢查略過。若有安裝，請用 -GamePath "D:\你的\NIKKE" 指定。'
} else {
    foreach ($g in $GameDirs) { Write-Host "  找到：$g" }
}

# ---------------------------------------------------------------- 2. debug.log
Write-Section '啟動器日誌 Launcher\intl_service\*.log'
foreach ($g in $GameDirs) {
    $logs = @(Get-ChildItem -Path (Join-Path $g $Ioc.game_dir.debug_log_glob) -File -ErrorAction SilentlyContinue)
    if ($logs.Count -eq 0) { Write-Host "  （$g 下沒有日誌檔）"; continue }
    foreach ($log in $logs) {
        $text = Read-TextShared $log.FullName
        if ($null -eq $text) { Add-Finding INFO 'debug.log' "無法讀取 $($log.FullName)"; continue }
        $hitStrong = $false
        foreach ($ind in $Ioc.game_dir.debug_log_indicators) {
            if ($ind.pattern -eq 'k2f_chan' -and $hitStrong) { continue }
            $lines = @(Find-Lines $text $ind.pattern)
            if ($lines.Count -gt 0) {
                if ($ind.severity -eq 'HIGH') { $hitStrong = $true }
                Add-Finding $ind.severity 'debug.log' "$($ind.desc)：$($log.Name)" ($lines -join ' | ')
            }
        }
    }
}

# ---------------------------------------------------------------- 3. tinyget
Write-Section '下載器目錄 Launcher\log\tinyget'
foreach ($g in $GameDirs) {
    $tg = Join-Path $g $Ioc.game_dir.tinyget_dir
    if (-not (Test-Path -LiteralPath $tg)) { Write-Host "  （$tg 不存在）"; continue }
    foreach ($f in Get-ChildItem -LiteralPath $tg -File -Recurse -ErrorAction SilentlyContinue) {
        if ((Get-FileHead $f.FullName 4) -eq $Ioc.game_dir.agent_magic_hex.ToUpper()) {
            Add-Finding HIGH 'tinyget' "發現 LuaJIT 惡意代理程式檔（$($Ioc.game_dir.agent_magic_desc)）" $f.FullName
        }
        if ($f.Length -lt 64MB) {
            $h = Get-Sha256 $f.FullName
            if ($h -and $HashMap.ContainsKey($h)) {
                Add-Finding $HashMap[$h].severity 'tinyget' "SHA-256 符合已知惡意檔：$($HashMap[$h].name)" "$($f.FullName) ($h)"
            }
        }
        if ($f.Name -ieq 'k2f.lua') { Add-Finding HIGH 'tinyget' '發現 k2f.lua（10/23 版代理程式檔名）' $f.FullName }

        if ($f.Name -like '*.log' -and $f.Length -lt 64MB) {
            $text = Read-TextShared $f.FullName
            $lines = @(Find-Lines $text $Ioc.game_dir.tinyget_payload_name 50)
            if ($lines.Count -gt 0) {
                $ok = @($lines | Where-Object { $_ -match 'result=0' -and $_ -match 'total=([1-9]\d*)' })
                if ($ok.Count -gt 0) {
                    Add-Finding HIGH 'tinyget' "insight.bundle 代理程式「下載成功」紀錄：$($f.Name)" ($ok[0])
                } else {
                    Add-Finding MEDIUM 'tinyget' "有 insight.bundle 下載嘗試（未見成功紀錄）：$($f.Name)" ($lines[0])
                }
            }
        }
    }
}

# ---------------------------------------------------------------- 4. 啟動器快取
Write-Section '啟動器快取 %APPDATA%\nikke_launcher*\tbs_cache'
$ProfileRoots = @()
if ($env:APPDATA) { foreach ($p in $Ioc.launcher_profile.appdata_profiles) { $ProfileRoots += (Join-Path $env:APPDATA $p) } }
$domainHashes = @{}
foreach ($d in $Ioc.network.malicious_domains) { $domainHashes[(Get-ChromiumHostHash $d)] = $d }

$anyProfile = $false
foreach ($root in $ProfileRoots) {
    $cache = Join-Path $root $Ioc.launcher_profile.cache_dir
    if (-not (Test-Path -LiteralPath $cache)) { continue }
    $anyProfile = $true
    Write-Host "  檢查：$cache"

    # Code Cache 中 4 個 loader 的快取鍵
    $cc = Join-Path $cache 'Code Cache\js'
    foreach ($k in $Ioc.launcher_profile.code_cache_keys) {
        $p = Join-Path $cc $k.name
        if (Test-Path -LiteralPath $p) { Add-Finding MEDIUM 'tbs_cache' "Code Cache 有惡意載入器快取鍵（$($k.desc)）" $p }
    }

    # LevelDB 代理程式狀態
    $ldb = Join-Path $cache 'Local Storage\leveldb'
    foreach ($f in Get-ChildItem -LiteralPath $ldb -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.log', '.ldb' }) {
        $text = Read-TextShared $f.FullName
        foreach ($m in $Ioc.launcher_profile.leveldb_markers) {
            if ($text -and $text.IndexOf($m, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                Add-Finding HIGH 'tbs_cache' "Local Storage 有惡意代理程式狀態（$m）" $f.FullName
            }
        }
    }

    # HSTS (TransportSecurity)
    $ts = Join-Path $cache 'TransportSecurity'
    if (Test-Path -LiteralPath $ts) {
        $text = Read-TextShared $ts
        foreach ($d in $Ioc.network.malicious_domains) {
            if ($text -and $text.IndexOf($d, [StringComparison]::OrdinalIgnoreCase) -ge 0) { Add-Finding MEDIUM 'tbs_cache' "TransportSecurity 有惡意網域：$d" $ts }
        }
        foreach ($hh in $domainHashes.Keys) {
            if ($text -and $text.Contains($hh)) { Add-Finding MEDIUM 'tbs_cache' "TransportSecurity 有惡意網域（雜湊形式）：$($domainHashes[$hh])" $ts }
        }
    }

    # 一般快取：搜尋 insightjs 字串與已知雜湊（限制總量）
    $budget = [long]$Ioc.launcher_profile.cache_scan_max_mb * 1MB
    $used = 0L; $markerHits = 0
    foreach ($f in Get-ChildItem -LiteralPath $cache -File -Recurse -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending) {
        if ($f.Length -gt 32MB) { continue }
        if ($used + $f.Length -gt $budget) { Write-Host "  （快取掃描已達 $($Ioc.launcher_profile.cache_scan_max_mb) MB 上限，其餘略過）"; break }
        $used += $f.Length
        $h = Get-Sha256 $f.FullName
        if ($h -and $HashMap.ContainsKey($h)) { Add-Finding $HashMap[$h].severity 'tbs_cache' "SHA-256 符合已知惡意檔：$($HashMap[$h].name)" $f.FullName }
        if ($markerHits -lt 5 -and $f.FullName -notmatch 'TransportSecurity') {
            $text = Read-TextShared $f.FullName
            foreach ($m in $Ioc.launcher_profile.cache_text_markers) {
                if ($text -and $text.IndexOf($m, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    $markerHits++
                    Add-Finding MEDIUM 'tbs_cache' "快取檔含惡意網域字串「$m」（曾載入惡意 loader）" $f.FullName
                }
            }
        }
    }
}
if (-not $anyProfile) { Write-Host '  （沒有找到啟動器快取目錄）' }

# ---------------------------------------------------------------- 5. TEMP
Write-Section '暫存檔 %TEMP%\k2f-*'
$tempDirs = @($env:TEMP, $env:TMP) | Where-Object { $_ } | Select-Object -Unique
if ($env:SystemRoot) { $tempDirs += (Join-Path $env:SystemRoot 'Temp') }
foreach ($t in ($tempDirs | Select-Object -Unique)) {
    foreach ($pat in $Ioc.temp_patterns) {
        Get-ChildItem -Path (Join-Path $t $pat) -File -ErrorAction SilentlyContinue | ForEach-Object {
            Add-Finding HIGH 'TEMP' '發現惡意代理程式暫存檔（竊取憑證 / 截圖）' "$($_.FullName)  ($($_.LastWriteTime))"
        }
    }
}

# ---------------------------------------------------------------- 6. 持久化
Write-Section '持久化：HKCU COM 劫持 / Chrome 惡意 DLL'
$clsid = $Ioc.persistence.hkcu_clsid
if ($IsWindowsOS) {
    $key = "HKCU:\Software\Classes\CLSID\$clsid\InprocServer32"
    if (Test-Path -LiteralPath $key) {
        $val = Get-RegDefault $key
        Add-Finding HIGH 'Registry' "HKCU COM CLSID 劫持存在：$clsid（$($Ioc.persistence.hkcu_clsid_note)）" "$key = $val"
    }
    # 泛用：任何 HKCU CLSID 指向 PlatformExperienceHelper\<64 hex>\
    Get-ChildItem -LiteralPath 'HKCU:\Software\Classes\CLSID' -ErrorAction SilentlyContinue | ForEach-Object {
        $ip = Join-Path $_.PSPath 'InprocServer32'
        $v = Get-RegDefault $ip
        if ($v -and $v -match 'PlatformExperienceHelper\\[0-9a-fA-F]{64}\\' -and $_.PSChildName -ne $clsid) {
            Add-Finding HIGH 'Registry' "HKCU CLSID 指向可疑 DLL：$($_.PSChildName)" $v
        }
    }
}

if ($env:LOCALAPPDATA) {
    $pehRoot = Join-Path $env:LOCALAPPDATA $Ioc.persistence.chrome_dll_parent
    foreach ($d in Get-ChildItem -LiteralPath $pehRoot -Directory -ErrorAction SilentlyContinue) {
        if ($d.Name -match $Ioc.persistence.chrome_dll_subdir_regex) {
            $dll = Join-Path $d.FullName $Ioc.persistence.chrome_dll_name
            if (Test-Path -LiteralPath $dll) {
                Add-Finding HIGH 'ChromeDLL' '發現惡意持久化 DLL（64 位十六進位資料夾內）' $dll
            } else {
                Add-Finding MEDIUM 'ChromeDLL' 'PlatformExperienceHelper 下有 64 位十六進位資料夾（DLL 不在，可能已被移除或為殘留）' $d.FullName
            }
        }
    }
}

foreach ($raw in $Ioc.persistence.chrome_application_dirs) {
    $dir = [Environment]::ExpandEnvironmentVariables($raw)
    if ($dir -match '%' -or -not (Test-Path -LiteralPath $dir)) { continue }
    foreach ($name in $Ioc.persistence.leftover_files) {
        Get-ChildItem -LiteralPath $dir -Recurse -File -Filter $name -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match 'PlatformExperienceHelper' } |
            ForEach-Object { Add-Finding MEDIUM 'ChromeDLL' "Chrome 目錄有疑似舊版殘留：$name" $_.FullName }
    }
}

# ---------------------------------------------------------------- 7. 程序 / 網路
Write-Section '執行中程序與網路'
if ($IsWindowsOS) {
    foreach ($p in Get-Process -ErrorAction SilentlyContinue) {
        $mods = $null
        try { $mods = $p.Modules } catch { continue }
        foreach ($m in $mods) {
            if ($m.FileName -match 'PlatformExperienceHelper\\[0-9a-fA-F]{64}\\') {
                Add-Finding HIGH 'Process' "程序 $($p.ProcessName) (PID $($p.Id)) 已載入惡意 DLL" $m.FileName
            }
        }
    }

    foreach ($p in Get-Process -Name 'nikke_launcher' -ErrorAction SilentlyContinue) {
        $exe = $null; try { $exe = $p.Path } catch {}
        Add-Finding INFO 'Process' '偵測到 nikke_launcher.exe 執行中。若有感染跡象，請先關閉啟動器再處理。' $exe
    }

    $ipSet = @{}; foreach ($ip in $Ioc.network.malicious_ips) { $ipSet[$ip] = $true }
    try {
        Get-NetTCPConnection -ErrorAction Stop | Where-Object { $ipSet.ContainsKey($_.RemoteAddress) } | ForEach-Object {
            $pn = (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName
            Add-Finding HIGH 'Network' "與惡意 IP 有連線：$($_.RemoteAddress):$($_.RemotePort)" "程序 $pn (PID $($_.OwningProcess)) 狀態 $($_.State)"
        }
    } catch {
        $ns = netstat -ano 2>$null
        foreach ($ip in $Ioc.network.malicious_ips) {
            $ns | Where-Object { $_ -match [regex]::Escape($ip) } | ForEach-Object { Add-Finding HIGH 'Network' "與惡意 IP 有連線：$ip" $_.Trim() }
        }
    }

    try {
        Get-DnsClientCache -ErrorAction Stop | Where-Object {
            $e = $_.Entry; @($Ioc.network.malicious_domains | Where-Object { $e -like "*$_" }).Count -gt 0
        } | ForEach-Object { Add-Finding MEDIUM 'DNS' "DNS 快取有惡意網域查詢紀錄：$($_.Entry)" $_.Data }
    } catch { Write-Host '  （無法讀取 DNS 快取，略過）' }

    $hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    $ht = Read-TextShared $hosts
    if ($ht -and $ht.IndexOf('insightjs', [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        Add-Finding INFO 'hosts' 'hosts 檔已封鎖 insightjs 網域（使用者或工具已設定，屬正常防護）' $hosts
    }

    $exes = @()
    foreach ($g in $GameDirs) { $exes += @(Get-ChildItem -Path $g -Filter $Ioc.affected_launcher.file -Recurse -Depth 2 -File -ErrorAction SilentlyContinue) }
    foreach ($e in $exes) {
        $ver = $e.VersionInfo.FileVersion
        if ($ver -and $ver.Replace(',', '.').Replace(' ', '') -eq $Ioc.affected_launcher.version) {
            Add-Finding INFO 'Launcher' "啟動器版本為事件期間版本 $($Ioc.affected_launcher.version)（啟動器本身非惡意，風險來自它載入的被竄改網頁腳本）" $e.FullName
        }
    }
}

# ---------------------------------------------------------------- 結論與報告
$high   = @($Findings | Where-Object Severity -eq 'HIGH').Count
$medium = @($Findings | Where-Object Severity -eq 'MEDIUM').Count

if ($high -gt 0) {
    $verdict = '高度疑似感染'; $exitCode = 2; $vColor = 'Red'
    $advice = @(
        '1. 立即關閉 NIKKE 啟動器，暫停使用；可先拔網路線 / 關 Wi-Fi。',
        '2. 用「另一台乾淨的裝置」更改密碼：加密貨幣錢包（建立新助記詞並轉移資產）> Email > NIKKE / 遊戲帳號 > 瀏覽器已存密碼 > 其他重要帳號，並登出所有工作階段。',
        '3. 本程式不會刪除任何東西。清除建議：備份證據後刪除 %APPDATA%\nikke_launcher\tbs_cache、HKCU 的 CLSID 機碼與 PlatformExperienceHelper\<64 hex> 資料夾。',
        '4. 攻擊者曾可執行任意指令（啟動器要求系統管理員權限），最穩妥的做法是備份資料後重灌 Windows。'
    )
} elseif ($medium -gt 0) {
    $verdict = '可疑：曾接觸被竄改的載入器'; $exitCode = 1; $vColor = 'Yellow'
    $advice = @(
        '1. 有載入器痕跡但未見代理程式執行證據，仍建議更改重要密碼（優先加密貨幣錢包、Email）。',
        '2. 重新開啟啟動器前，先刪除 %APPDATA%\nikke_launcher\tbs_cache（可先複製一份留存）。',
        '3. 檢查路由器 / DNS 紀錄是否有 analytics.insightjs.com（代表可能已進入代理程式階段）。'
    )
} else {
    $verdict = '未發現已知 IOC'; $exitCode = 0; $vColor = 'Green'
    $advice = @(
        '1. 這代表沒有找到「目前已公開」的指標，不保證 100% 安全（代理程式在記憶體執行、部分暫存檔會自刪）。',
        '2. 若曾在 2026/09/27 ~ 11/04 期間開過 NIKKE PC 啟動器，仍建議更改重要密碼並執行離線掃描。'
    )
}

Write-Host ''
Write-Host '============================================================' -ForegroundColor White
Write-Host (" 結論：{0}（HIGH {1} / MEDIUM {2}）" -f $verdict, $high, $medium) -ForegroundColor $vColor
Write-Host '============================================================' -ForegroundColor White
$advice | ForEach-Object { Write-Host " $_" }
Write-Host ''
Write-Host ' 待補 / 限制：' -ForegroundColor DarkGray
$Ioc.pending | ForEach-Object { Write-Host "  - $_" -ForegroundColor DarkGray }

try {
    if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $report = [pscustomobject]@{
        tool = 'Check-NikkeInfection.ps1'; ioc_version = $Ioc.meta.ioc_version
        host = $env:COMPUTERNAME; user = $env:USERNAME; time = (Get-Date).ToString('o')
        game_dirs = $GameDirs.ToArray(); verdict = $verdict; high = $high; medium = $medium
        findings = $Findings.ToArray(); checks = $Checked.ToArray(); advice = $advice
    }
    $jsonPath = Join-Path $OutDir "nikke-check-$stamp.json"
    $txtPath  = Join-Path $OutDir "nikke-check-$stamp.txt"
    $report | ConvertTo-Json -Depth 5 | Out-File -LiteralPath $jsonPath -Encoding UTF8
    $lines = @("NIKKE 自檢報告  $($report.time)", "主機 $($report.host) / 使用者 $($report.user)", "結論：$verdict (HIGH $high / MEDIUM $medium)", '')
    $lines += ($Findings | ForEach-Object { "[$($_.Severity)] [$($_.Check)] $($_.Message)`r`n        $($_.Evidence)" })
    $lines += ''; $lines += $advice
    $lines | Out-File -LiteralPath $txtPath -Encoding UTF8
    Write-Host ''
    Write-Host " 報告已儲存：$txtPath" -ForegroundColor Cyan
} catch { Write-Host " [警告] 報告寫入失敗：$_" -ForegroundColor Yellow }

# ---------------------------------------------------------------- Microsoft Defender 離線掃描（詢問）
function Invoke-OfflineScanPrompt {
    Write-Host ''
    Write-Host '------------------------------------------------------------' -ForegroundColor White
    Write-Host ' 建議：執行 Microsoft Defender 離線掃描' -ForegroundColor White
    Write-Host '  離線掃描會在 Windows 啟動前執行，可抓到執行中無法清除的惡意程式。'
    Write-Host '  執行後電腦會「立即重新開機」，約需 15 分鐘，完成後自動回到 Windows。'
    Write-Host '  結果查看：Windows 安全性 > 病毒與威脅防護 > 保護歷程記錄。'
    if ($exitCode -eq 2) { Write-Host '  ※ 本次結果為高度疑似感染，強烈建議執行。' -ForegroundColor Red }
    Write-Host '------------------------------------------------------------' -ForegroundColor White

    $ans = Read-Host ' 是否要執行 Microsoft Defender 離線掃描？(Y/N)'
    if ($ans -notmatch '^(y|yes|是)$') {
        Write-Host ' 已略過。之後可手動執行：Windows 安全性 > 病毒與威脅防護 > 掃描選項 > Microsoft Defender 離線掃描。'
        return
    }

    $hasCmd = [bool](Get-Command Start-MpWDOScan -ErrorAction SilentlyContinue)
    $defenderOn = $false
    try { $defenderOn = [bool](Get-MpComputerStatus -ErrorAction Stop).AntivirusEnabled } catch {}
    if (-not $hasCmd -or -not $defenderOn) {
        Write-Host ' 無法直接啟動離線掃描（Defender 可能被第三方防毒取代或已停用）。' -ForegroundColor Yellow
        Write-Host ' 將開啟「Windows 安全性」掃描選項頁面，請手動選擇「Microsoft Defender 離線掃描」，或改用你的防毒軟體開機掃描功能。'
        try { Start-Process 'windowsdefender://threatsettings' } catch {}
        return
    }

    $ans2 = Read-Host ' 電腦即將重新開機，請先儲存所有工作。確定立即開始？(Y/N)'
    if ($ans2 -notmatch '^(y|yes|是)$') { Write-Host ' 已取消。'; return }

    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    try {
        if ($isAdmin) {
            Start-MpWDOScan
        } else {
            Write-Host ' 需要系統管理員權限，將跳出 UAC 視窗，請按「是」。'
            Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList '-NoProfile -Command Start-MpWDOScan'
        }
        Write-Host ' 已送出離線掃描要求，電腦將自動重新開機。' -ForegroundColor Green
    } catch {
        Write-Host " 啟動失敗：$_" -ForegroundColor Yellow
        Write-Host ' 請手動執行：Windows 安全性 > 病毒與威脅防護 > 掃描選項 > Microsoft Defender 離線掃描 > 立即掃描。'
        try { Start-Process 'windowsdefender://threatsettings' } catch {}
    }
}

if ($IsWindowsOS -and -not $NoPrompt -and [Environment]::UserInteractive) {
    Invoke-OfflineScanPrompt
}

exit $exitCode
