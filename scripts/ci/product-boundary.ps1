# 真实产品边界验收（C1/C3/C28/C37）：在全新管理员 runner 的固定库上验收安装权限隔离、数据管道授权、C37 不迁移与回滚/防 owner 转移。
# 注意：本脚本会真实安装/启停 FindStutter Windows 服务，只允许在 CI 一次性管理员 runner 上执行。
param(
    [Parameter(Mandatory = $true)][string]$ExePath
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

function Assert-True([bool]$cond, [string]$msg) {
    if (-not $cond) { throw "断言失败: $msg" }
}

function Test-Elevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# C1: 仅在一次性托管测试机上运行。
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:RUNNER_OS -ne 'Windows' -or $env:GITHUB_REPOSITORY -ne 'sdegongzuo/find-stutter' -or
    $env:GITHUB_JOB -ne 'security-identity') { throw '仅允许 GitHub 托管的 security-identity 作业' }

if (-not (Test-Elevated)) {
    throw '需要管理员身份运行（GitHub windows-latest 默认已提权）'
}

$ExePath = (Resolve-Path -LiteralPath $ExePath).Path
$serviceCopy = Join-Path $env:ProgramFiles 'FindStutter\bin\find-stutter-service.exe'
$programDataRoot = Join-Path $env:ProgramData 'FindStutter'
$fixedDb = Join-Path $programDataRoot 'stutter.db'
$ownerFile = Join-Path $programDataRoot 'service_owner.sid'
$backupRoot = Join-Path $programDataRoot 'install-backup'
$diagLog = Join-Path (Split-Path -Parent $serviceCopy) 'find-stutter-service.diag.log'
$ownerUser = 'fs_ci_prod_owner'
$otherUser = 'fs_ci_prod_other'
$workDir = 'C:\Temp\fs_ci_product'
$outDir = 'C:\Temp\fs_ci_product_out'
$decoyDb = Join-Path $workDir 'custom-decoy\decoy.db'
$ownerPass = 'Fs!' + [guid]::NewGuid().ToString('N').Substring(0, 18) + 'aA1'
$otherPass = 'Fs!' + [guid]::NewGuid().ToString('N').Substring(0, 18) + 'bB2'
$createdUsers = New-Object System.Collections.Generic.List[string]
$ownerSid = $null
$otherSid = $null
$srcHash = (Get-FileHash -LiteralPath $ExePath -Algorithm SHA256).Hash
$fakeLegacyDb = Join-Path (Split-Path -Parent $serviceCopy) 'stutter.db'
$fakeLegacyCfg = Join-Path (Split-Path -Parent $serviceCopy) 'config.toml'
$fakeOtherDb = Join-Path $workDir 'fake-config-target\stutter.db'
$pwshExe = (Get-Process -Id $PID).Path
$pyExe = $null

function Get-Python {
    foreach ($candidate in @('python', 'python3')) {
        $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
        if ($cmd) { return $cmd.Source }
    }
    throw '找不到 Python（读取 SQLite 验收需要 python）'
}

function Write-DbHelper {
    $helper = Join-Path $workDir 'db_inspect.py'
    $code = @'
import sqlite3, sys, pathlib, json

mode = sys.argv[1]
if mode == 'make_fake_legacy':
    c2 = sqlite3.connect(sys.argv[2])
    c2.execute('CREATE TABLE legacy_marker(v TEXT)')
    c2.execute('INSERT INTO legacy_marker VALUES(?)', (sys.argv[3],))
    c2.commit()
    c2.close()
    print('ok')
    sys.exit(0)
db = sys.argv[2]
uri = pathlib.Path(db).resolve().as_uri() + '?mode=ro'
conn = sqlite3.connect(uri, uri=True, timeout=10)
conn.execute('PRAGMA query_only = ON')

if mode == 'heartbeat':
    row = conn.execute('SELECT pid, instance_id, startup_seq, timestamp FROM service_heartbeat WHERE id = 1').fetchone()
    print('NONE' if row is None else '|'.join(str(x) for x in row))
elif mode == 'deep_row':
    row = conn.execute('SELECT id, pid, phase, ts_ms FROM resource_deep_snapshots WHERE id = ?', (int(sys.argv[3]),)).fetchone()
    print('NONE' if row is None else '|'.join(str(x) for x in row))
elif mode == 'deep_count_pid':
    row = conn.execute("SELECT COUNT(*) FROM resource_deep_snapshots WHERE phase = 'manual' AND pid = ?", (int(sys.argv[3]),)).fetchone()
    print(row[0])
elif mode == 'usage_count':
    print(conn.execute('SELECT COUNT(*) FROM usage_context_events').fetchone()[0])
elif mode == 'summary':
    ic = conn.execute('PRAGMA integrity_check').fetchone()[0]
    sc = conn.execute('SELECT COUNT(*) FROM samples').fetchone()[0]
    dc = conn.execute('SELECT COUNT(*) FROM resource_deep_snapshots').fetchone()[0]
    print(f'{ic}|{sc}|{dc}')
elif mode != 'make_fake_legacy':
    raise SystemExit('unknown mode ' + mode)
    raise SystemExit('unknown mode ' + mode)
'@
    Set-Content -LiteralPath $helper -Value $code -Encoding utf8
    return $helper
}

$script:dbHelper = $null

function Invoke-DbQuery([string]$mode, [string]$extra = '') {
    if ($extra) {
        $out = & $pyExe $script:dbHelper $mode $fixedDb $extra 2>&1
    } else {
        $out = & $pyExe $script:dbHelper $mode $fixedDb 2>&1
    }
    if ($LASTEXITCODE -ne 0) { throw "Python DB 查询失败($mode): $out" }
    return (($out | Out-String).Trim())
}

function Get-RuleSid($rule) {
    try { return $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { return $rule.IdentityReference.Value }
}

function Show-Install-Diagnostics {
    Write-Host '================ FindStutter 安装/服务诊断 ================' -ForegroundColor Yellow
    try {
        $out = & sc.exe queryex FindStutter 2>&1
        Write-Host "sc queryex FindStutter:`n$out"
    } catch { Write-Host "sc queryex 失败: $($_.Exception.Message)" }
    try {
        $svc = Get-CimInstance Win32_Service -Filter "Name='FindStutter'" -ErrorAction SilentlyContinue
        if ($svc) {
            Write-Host "Win32_Service: State=$($svc.State) ProcessId=$($svc.ProcessId) StartName=$($svc.StartName) PathName=$($svc.PathName)"
            if ($svc.ProcessId -gt 0) {
                $p = Get-CimInstance Win32_Process -Filter "ProcessId=$($svc.ProcessId)" -ErrorAction SilentlyContinue
                if ($p) {
                    $owner = Invoke-CimMethod -InputObject $p -MethodName GetOwner
                    Write-Host "服务进程: Exe=$($p.ExecutablePath) Owner=$($owner.Domain)\$($owner.User) CreationDate=$($p.CreationDate)"
                }
            }
        } else {
            Write-Host 'Win32_Service: FindStutter 未注册'
        }
    } catch { Write-Host "Win32_Service 诊断失败: $($_.Exception.Message)" }
    if (Test-Path -LiteralPath $diagLog) {
        Write-Host "diag.log 位置: $diagLog 最后 60 行:"
        Get-Content -LiteralPath $diagLog -Tail 60 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host $_ }
    } else {
        Write-Host "diag.log 不存在: $diagLog"
    }
    try {
        Get-ChildItem -LiteralPath $programDataRoot -Force -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "ProgramData 项: $($_.FullName)" }
        if (Test-Path -LiteralPath $backupRoot) {
            Get-ChildItem -LiteralPath $backupRoot -Force -Recurse -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "install-backup: $($_.FullName)" }
            $stages = Get-ChildItem -LiteralPath $backupRoot -Filter 'stage.txt' -Recurse -ErrorAction SilentlyContinue
            foreach ($s in $stages) { Write-Host "遗留 stage $($s.FullName): $(Get-Content -LiteralPath $s.FullName -Raw)" }
        }
    } catch {}
    Write-Host '===========================================================' -ForegroundColor Yellow
}

function Remove-FindStutterService {
    $svc = Get-Service -Name FindStutter -ErrorAction SilentlyContinue
    if ($svc) {
        if ($svc.Status -ne 'Stopped') {
            try { Stop-Service -Name FindStutter -Force -ErrorAction SilentlyContinue } catch {}
            $deadline = (Get-Date).AddSeconds(25)
            while ((Get-Date) -lt $deadline) {
                $svc.Refresh()
                if ($svc.Status -eq 'Stopped') { break }
                Start-Sleep -Milliseconds 300
            }
        }
        try { & $ExePath service-uninstall 2>&1 | Out-Null } catch {}
    }
    $deadline = (Get-Date).AddSeconds(25)
    while ((Get-Date) -lt $deadline) {
        if (-not (Get-CimInstance Win32_Service -Filter "Name='FindStutter'" -ErrorAction SilentlyContinue)) { break }
        try { & sc.exe delete FindStutter 2>&1 | Out-Null } catch {}
        Start-Sleep -Milliseconds 300
    }
    Start-Sleep -Milliseconds 500
}

function Invoke-NativeExe([string[]]$Arguments, [string]$Binary = $ExePath) {
    $raw = & $Binary @Arguments 2>&1
    $code = $LASTEXITCODE
    $text = ($raw | Out-String)
    return @{ ExitCode = $code; Output = $text }
}

function Assert-ServiceHealthy([string]$ExpectedExe = '', [string]$ExpectedHash = '') {
    $svc = Get-CimInstance Win32_Service -Filter "Name='FindStutter'"
    Assert-True ($null -ne $svc) '服务未在 SCM 注册'
    Assert-True ($svc.State -eq 'Running') "服务 SCM 状态非 Running: $($svc.State)"
    Assert-True ($svc.StartName -eq 'LocalSystem') "服务账号非 LocalSystem: $($svc.StartName)"
    Assert-True ($svc.PathName -match 'service-scm') "SCM PathName 缺少 service-scm: $($svc.PathName)"
    Assert-True ($svc.PathName -notmatch '--db') "SCM PathName 不应携带 --db: $($svc.PathName)"
    Assert-True ($svc.PathName.ToLowerInvariant().Contains('find-stutter-service.exe')) "SCM 二进制路径不是服务副本: $($svc.PathName)"
    if ($ExpectedExe) {
        $expLine = ('"' + $ExpectedExe + '" service-scm')
        Assert-True ($svc.PathName -ieq $expLine) "SCM PathName 与期望命令行不一致（期望 $expLine，实际 $($svc.PathName)）"
    }
    $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$($svc.ProcessId)" -ErrorAction SilentlyContinue
    Assert-True ($null -ne $proc) '找不到服务 SCM 对应的真实进程'
    $owner = Invoke-CimMethod -InputObject $proc -MethodName GetOwner
    Assert-True ($owner.User -eq 'SYSTEM') "服务进程 Owner 非 SYSTEM: $($owner.User)"
    $expectedPath = if ($ExpectedExe) { $ExpectedExe } else { $serviceCopy }
    Assert-True ($proc.ExecutablePath -ieq $expectedPath) "进程 EXE 路径与期望不一致: $($proc.ExecutablePath) vs $expectedPath"
    if ($ExpectedHash) {
        $h = (Get-FileHash -LiteralPath $serviceCopy -Algorithm SHA256).Hash
        Assert-True ($h -eq $ExpectedHash) "服务副本哈希不符（期望 $ExpectedHash，实际 $h）"
    }
    $hb = Invoke-DbQuery 'heartbeat'
    $parts = $hb.Split('|')
    Assert-True ($parts.Count -ge 4) "心跳行字段异常: $hb"
    Assert-True ([int]$parts[0] -eq [int]$svc.ProcessId) "心跳 pid 不等于 SCM 真实 PID（$($parts[0]) vs $($svc.ProcessId)）"
    Assert-True ($parts[1].Length -ge 8) "心跳 instance_id 为空或过短: $hb"
    Assert-True ([int]$parts[2] -ge 2) "心跳 startup_seq 未达到 2: $hb"
    return $svc
}

function Assert-FixedDbAcl([string]$ExpectedOwnerSid) {
    Assert-True (Test-Path -LiteralPath $fixedDb) "固定库不存在: $fixedDb"
    $acl = Get-Acl -LiteralPath $fixedDb
    $allowRules = @($acl.Access | Where-Object { $_.AccessControlType -eq 'Allow' })
    # C1: 纯写/追加/改属性/删除/改 ACL/改所有者位，不能包含 Modify 里的 ReadAttributes(0x80)/ReadEA(0x08) 只读位
    $writeMask = [int]0x000C0156
    $sids = @()
    foreach ($r in $allowRules) {
        $sid = Get-RuleSid $r
        $sids += $sid
        Assert-True ($sid -in @('S-1-5-18', 'S-1-5-32-544', $ExpectedOwnerSid)) "固定库 ACL 出现非预期主体 $sid（权限 $($r.FileSystemRights)）"
        if ($sid -eq $ExpectedOwnerSid) {
            Assert-True (([int]$r.FileSystemRights -band $writeMask) -eq 0) "owner 对固定库不应有写权限（实际 $($r.FileSystemRights)）"
        }
    }
    Assert-True ($sids -contains 'S-1-5-18') '固定库 ACL 缺少 SYSTEM'
    Assert-True ($sids -contains 'S-1-5-32-544') '固定库 ACL 缺少 Administrators'
    Assert-True ($sids -contains $ExpectedOwnerSid) '固定库 ACL 缺少 owner GR'

    $ownAcl = Get-Acl -LiteralPath $ownerFile
    foreach ($r in @($ownAcl.Access | Where-Object { $_.AccessControlType -eq 'Allow' })) {
        $sid = Get-RuleSid $r
        Assert-True ($sid -in @('S-1-5-18', 'S-1-5-32-544')) "service_owner.sid ACL 非 SY/BA 主体可访问: $sid ($($r.FileSystemRights))"
    }

    $dirAcl = Get-Acl -LiteralPath $programDataRoot
    foreach ($r in @($dirAcl.Access | Where-Object { $_.AccessControlType -eq 'Allow' })) {
        $sid = Get-RuleSid $r
        if ($sid -notin @('S-1-5-18', 'S-1-5-32-544', $ExpectedOwnerSid)) {
            Assert-True (([int]$r.FileSystemRights -band $writeMask) -eq 0) "ProgramData 目录非授权主体有写权限: $sid"
        }
    }
}

function Invoke-UserCheck([string]$UserName, [string]$UserSid, [string]$Password, [bool]$ExpectOwnerRead, [string]$PipeLeaf) {
    $uOut = Join-Path $outDir ($UserName + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $uOut | Out-Null
    & icacls.exe $uOut /grant "*${UserSid}:(OI)(CI)F" | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) '授权测试输出目录失败'
    $expectText = if ($ExpectOwnerRead) { '$true' } else { '$false' }
    $pipeLit = if ($PipeLeaf) { $PipeLeaf } else { '' }
    $scriptPath = Join-Path $uOut 'check.ps1'
    $resultPath = Join-Path $uOut 'result.json'
    $template = @'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$r = [ordered]@{ db_read=$false; db_write=$false; db_delete=$false; dir_write=$false; prefs_write=$false; copy_read=$false; copy_write=$false; copy_delete=$false; owner_file_read=$false; sc_config_exit=-1; pipe_connect=$false }
try { $c = Get-Content -LiteralPath '__DB__' -Raw -ErrorAction Stop; $r.db_read = ($null -ne $c) -or (Test-Path -LiteralPath '__DB__') } catch {}
try { $fs = [IO.File]::Open('__DB__', 'Open', 'Write'); $fs.Close(); $r.db_write = $true } catch {}
try { Remove-Item -LiteralPath '__DB__' -Force -ErrorAction Stop; $r.db_delete = $true } catch {}
try { $t = '__DIR__\user-write-probe.txt'; [IO.File]::WriteAllText($t, 'x'); $r.dir_write = $true; Remove-Item $t -Force -ErrorAction SilentlyContinue } catch {}
try { $pf = '__DIR__\service_prefs.json'; $fs = [IO.File]::Open($pf, 'OpenOrCreate', 'Write'); $fs.Close(); $r.prefs_write = $true } catch {}
try { $s = Get-Content -LiteralPath '__COPY__' -TotalCount 1 -ErrorAction Stop; $r.copy_read = ($null -ne $s) } catch {}
try { $fs = [IO.File]::Open('__COPY__', 'Open', 'Write'); $fs.Close(); $r.copy_write = $true } catch {}
try { Rename-Item -LiteralPath '__COPY__' -NewName 'renamed.exe' -ErrorAction Stop; $r.copy_delete = $true; Rename-Item -LiteralPath '__RENAMED__' -NewName 'find-stutter-service.exe' -ErrorAction SilentlyContinue } catch {}
try { $of = Get-Content -LiteralPath '__OWNERFILE__' -Raw -ErrorAction Stop; $r.owner_file_read = ($null -ne $of) } catch {}
try {
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = 'sc.exe'
    $psi.Arguments = 'config FindStutter start= demand'
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardOutput = $true
    $p = [Diagnostics.Process]::Start($psi)
    $null = $p.StandardOutput.ReadToEnd()
    $null = $p.StandardError.ReadToEnd()
    $p.WaitForExit()
    $r.sc_config_exit = $p.ExitCode
} catch {}
if ('__PIPE__') {
    try {
        $client = New-Object System.IO.Pipes.NamedPipeClientStream('.', '__PIPE__', [System.IO.Pipes.PipeDirection]::InOut)
        $client.Connect(1500)
        $r.pipe_connect = $true
        $client.Dispose()
    } catch { $r.pipe_denied = ($_.Exception.GetBaseException() -is [UnauthorizedAccessException]) }
}
try {
    $m = [IO.MemoryMappedFiles.MemoryMappedFile]::OpenExisting('Global\FindStutterLiveV1-__SPID__', [IO.MemoryMappedFiles.MemoryMappedFileRights]::Read)
    $v = $m.CreateViewAccessor(0, 48, [IO.MemoryMappedFiles.MemoryMappedFileAccess]::Read)
    $r.live = ($v.ReadUInt32(0) -eq 0x46534C31 -and $v.ReadUInt64(8) -gt 0 -and $v.ReadUInt32(24) -eq __SPID__ -and $v.ReadInt64(40) -gt 0)
    $v.Dispose()
    $m.Dispose()
} catch { $r.live_denied = ($_.Exception.GetBaseException() -is [UnauthorizedAccessException]) }
$r | ConvertTo-Json | Set-Content -LiteralPath '__RESULT__' -Encoding utf8
'@
    $renamedCopy = Join-Path (Split-Path -Parent $serviceCopy) 'renamed.exe'
    $servicePid = (Get-CimInstance Win32_Service -Filter "Name='FindStutter'").ProcessId
    $body = $template.Replace('__SPID__', [string]$servicePid).Replace('__DB__', $fixedDb).Replace('__DIR__', $programDataRoot).Replace('__COPY__', $serviceCopy).Replace('__RENAMED__', $renamedCopy).Replace('__OWNERFILE__', $ownerFile).Replace('__PIPE__', $pipeLit).Replace('__RESULT__', $resultPath)
    Set-Content -LiteralPath $scriptPath -Value $body -Encoding utf8
    $sec = ConvertTo-SecureString $Password -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential($UserName, $sec)
    $proc = Start-Process -FilePath $pwshExe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $scriptPath) -Credential $cred -LoadUserProfile -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $uOut 'stdout.log') -RedirectStandardError (Join-Path $uOut 'stderr.log')
    if (-not $proc.WaitForExit(120000)) {
        try { $proc.Kill() } catch {}
        throw "普通用户验证脚本超时（$UserName）"
    }
    Assert-True (Test-Path -LiteralPath $resultPath) "普通用户验证未产出结果（$UserName exit=$($proc.ExitCode)）"
    $res = Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json
    if ($ExpectOwnerRead) {
        Assert-True $res.db_read "owner 应能读取固定库（$UserName）"
        # 服务副本目录 ACL 给 Authenticated Users GRGX（可读可执行但不可写），重点验收不可写/不可改名
    } else {
        Assert-True (-not $res.db_read) "非 owner 不能读取固定库（$UserName）"
        Assert-True (-not $res.copy_write -and -not $res.copy_delete) "非 owner 不能修改/替换服务副本（$UserName）"
    }
    Assert-True (-not $res.db_write) "普通用户不能写固定库（$UserName）"
    Assert-True (-not $res.db_delete) "普通用户不能删除固定库（$UserName）"
    Assert-True (-not $res.dir_write) "普通用户不能在 ProgramData 目录创建文件（$UserName）"
    Assert-True (-not $res.prefs_write) "普通用户不能写/创建 service_prefs.json（$UserName）"
    Assert-True (-not $res.copy_write -and -not $res.copy_delete) "普通用户不能改写/重命名服务副本（$UserName）"
    Assert-True (-not $res.owner_file_read) "普通用户不能读取 service_owner.sid（$UserName）"
    Assert-True ($res.sc_config_exit -ne 0) "普通用户修改 SCM 配置被拒绝（$UserName exit=$($res.sc_config_exit)）"
    if ($ExpectOwnerRead) { Assert-True ($res.live -eq $true) 'owner 无法读取实时映射' }
    else { Assert-True ($res.live_denied -eq $true) '非 owner 实时映射未明确拒绝' }
    if ($PipeLeaf -and $ExpectOwnerRead) { Assert-True ($res.pipe_connect -eq $true) 'owner 无法连接当前管道' }
    if ($PipeLeaf -and -not $ExpectOwnerRead) {
        Assert-True ($res.pipe_denied -eq $true -and -not $res.pipe_connect) "非 owner 连接数据管道必须在 SDDL 层被拒绝"
    }
    return $res
}

function Get-PipeLeaf {
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $deadline) {
        $pipe = Get-ChildItem '\\.\pipe\' -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'FindStutterDataV1-*' } | Select-Object -First 1
        if ($pipe) { return $pipe.Name }
        Start-Sleep -Milliseconds 500
    }
    return ''
}

function Invoke-OwnerPipeRequest([string]$TargetPid, [string]$ExpectSuccessLabel) {
    Start-Sleep -Milliseconds 1700
    $uOut = Join-Path $outDir ('pipe-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Force -Path $uOut | Out-Null
    & icacls.exe $uOut /grant "*${script:ownerSid}:(OI)(CI)F" | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) '授权测试输出目录失败'
    $scriptPath = Join-Path $uOut 'owner_pipe.ps1'
    $resultPath = Join-Path $uOut 'result.json'
    $template = @'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$raw = & '__EXE__' resource-inspect --pid __TPID__ --save --db '__FIXEDDB__' 2>&1
$code = $LASTEXITCODE
$text = ($raw | Out-String)
$snapId = $null
$okFlag = $false
try {
    $i = $text.IndexOf('{')
    $j = $text.LastIndexOf('}')
    if ($i -ge 0 -and $j -gt $i) {
        $obj = $text.Substring($i, $j - $i + 1) | ConvertFrom-Json
        $snapId = $obj.snapshot_id
        $okFlag = [bool]$obj.ok
    }
} catch {}
@{ exit_code = $code; snapshot_id = $snapId; ok = $okFlag; raw = $text } | ConvertTo-Json -Compress | Set-Content -LiteralPath '__RESULT__' -Encoding utf8
'@
    $body = $template.Replace('__EXE__', $ExePath).Replace('__TPID__', [string]$TargetPid).Replace('__FIXEDDB__', $fixedDb).Replace('__RESULT__', $resultPath)
    Set-Content -LiteralPath $scriptPath -Value $body -Encoding utf8
    $sec = ConvertTo-SecureString $script:ownerPass -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential($script:ownerUser, $sec)
    $proc = Start-Process -FilePath $pwshExe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $scriptPath) -Credential $cred -LoadUserProfile -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $uOut 'stdout.log') -RedirectStandardError (Join-Path $uOut 'stderr.log')
    if (-not $proc.WaitForExit(120000)) { try { $proc.Kill() } catch {}; throw "owner 管道测试超时 ($ExpectSuccessLabel)" }
    Assert-True (Test-Path -LiteralPath $resultPath) "owner 管道测试未产出结果 ($ExpectSuccessLabel exit=$($proc.ExitCode))"
    return (Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json)
}

function Assert-NoLeftoverBackups([string]$Context) {
    $left = @()
    if (Test-Path -LiteralPath $backupRoot) {
        $left = @(Get-ChildItem -LiteralPath $backupRoot -Directory -ErrorAction SilentlyContinue)
    }
    Assert-True ($left.Count -eq 0) "$Context 后 install-backup 不应残留子目录（实际 $($left.Count) 个：$($left.FullName -join ', ')）"
}

Assert-True (-not (Get-CimInstance Win32_Service -Filter "Name='FindStutter'")) '已有服务，停止测试'
foreach ($path in @($programDataRoot, (Join-Path $env:ProgramFiles 'FindStutter'), $workDir, $outDir)) {
    Assert-True (-not (Test-Path -LiteralPath $path)) "已有目录 $path，停止测试"
}
foreach ($u in @($ownerUser, $otherUser)) {
    Assert-True (-not (Get-LocalUser | Where-Object Name -eq $u)) "已有账户 $u，停止测试"
}
$script:pyExe = Get-Python

try {
    New-Item -ItemType Directory -Force -Path $workDir, $outDir | Out-Null
    $script:dbHelper = Write-DbHelper
    $script:ownerPass = $ownerPass

    $sec1 = ConvertTo-SecureString $ownerPass -AsPlainText -Force
    $sec2 = ConvertTo-SecureString $otherPass -AsPlainText -Force
    New-LocalUser -Name $ownerUser -Password $sec1 -FullName 'FS CI Owner' -Description 'CI standard owner' | Out-Null
    New-LocalUser -Name $otherUser -Password $sec2 -FullName 'FS CI Other' -Description 'CI standard other' | Out-Null
    $createdUsers.Add($ownerUser)
    $createdUsers.Add($otherUser)
    $ownerSid = (Get-LocalUser -Name $ownerUser).SID.Value
    $otherSid = (Get-LocalUser -Name $otherUser).SID.Value
    $script:ownerSid = $ownerSid

    # ================= 场景 1：安装与权限隔离（指定 --owner-sid + 传入其它 --db 被忽略） =================
    Write-Host '--- 场景 1：安装与权限隔离 ---'
    # C1: 预置可写目录必须在接管之前拒绝。
    New-Item -ItemType Directory -Path $programDataRoot | Out-Null
    & icacls.exe $programDataRoot /grant "*${otherSid}:(OI)(CI)M" | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) '无法构造目录权限'
    $originalAcl = (Get-Acl $programDataRoot).Sddl
    $denied = Invoke-NativeExe @('service-install-start', '--owner-sid', $ownerSid)
    Assert-True ($denied.ExitCode -ne 0 -and (Get-Acl $programDataRoot).Sddl -eq $originalAcl) '接管了不可信目录'
    Assert-True (-not (Get-CimInstance Win32_Service -Filter "Name='FindStutter'")) '目录拒绝前创建了服务'
    [IO.Directory]::Delete($programDataRoot, $false)
    $install1 = Invoke-NativeExe @('service-install-start', '--db', $decoyDb, '--owner-sid', $ownerSid)
    Write-Host $install1.Output
    Assert-True ($install1.ExitCode -eq 0) "场景1 service-install-start 退出码非 0: $($install1.Output)"
    Assert-True (-not (Test-Path -LiteralPath $decoyDb)) 'install 传入其它 --db 不得在该路径创建/切换数据库'
    $svc1 = Assert-ServiceHealthy -ExpectedExe $serviceCopy -ExpectedHash $srcHash
    Assert-FixedDbAcl -ExpectedOwnerSid $ownerSid
    $sidInFile = (Get-Content -LiteralPath $ownerFile -Raw).Trim()
    Assert-True ($sidInFile -eq $ownerSid) "service_owner.sid 内容($sidInFile)应为指定 owner($ownerSid)"

    Invoke-UserCheck -UserName $ownerUser -UserSid $ownerSid -Password $ownerPass -ExpectOwnerRead $true -PipeLeaf '' | Out-Null
    Invoke-UserCheck -UserName $otherUser -UserSid $otherSid -Password $otherPass -ExpectOwnerRead $false -PipeLeaf '' | Out-Null
    $svcAfterAcl = Get-CimInstance Win32_Service -Filter "Name='FindStutter'"
    Assert-True ($svcAfterAcl.PathName -eq $svc1.PathName) '普通用户尝试 sc config 后 SCM 二进制路径应保持不变'
    Assert-True ($svcAfterAcl.StartType -eq $svc1.StartType) '普通用户尝试 sc config 后 SCM 启动类型不应改变'

    # ================= 场景 2：数据管道授权与非 owner / 跨目标隔离 =================
    Write-Host '--- 场景 2：数据管道授权与隔离 ---'
    $pipeLeaf = Get-PipeLeaf
    Assert-True ($pipeLeaf -ne '') '服务运行后未找到 FindStutterDataV1-* 数据管道'

    # owner 对自己进程发合法管道请求成功，并由服务写入固定库
    $ownerScriptSelfPid = 0
    # 先起一个属于 owner 用户的常驻进程作为明确的目标 PID
    $ownerSleeper = Start-Process -FilePath $pwshExe -ArgumentList @('-NoProfile', '-Command', 'Start-Sleep -Seconds 120') -Credential (New-Object System.Management.Automation.PSCredential($ownerUser, (ConvertTo-SecureString $ownerPass -AsPlainText -Force))) -WindowStyle Hidden -PassThru
    Start-Sleep -Seconds 2
    try {
        $selfCountBefore = [int](Invoke-DbQuery 'deep_count_pid' ([string]$ownerSleeper.Id))
        $okRes = Invoke-OwnerPipeRequest -TargetPid $ownerSleeper.Id -ExpectSuccessLabel 'owner合法请求'
        Assert-True ($okRes.exit_code -eq 0 -and $okRes.ok) "owner 合法管道请求应成功: $($okRes.raw)"
        Assert-True ($null -ne $okRes.snapshot_id) "owner 管道请求应返回服务分配的 snapshot_id: $($okRes | ConvertTo-Json -Compress)"
        $selfCountAfter = [int](Invoke-DbQuery 'deep_count_pid' ([string]$ownerSleeper.Id))
        Assert-True ($selfCountAfter -gt $selfCountBefore) 'owner 管道请求应由服务写入固定库（manual 快照行数增加）'
        $sentinelRowText = Invoke-DbQuery 'deep_row' ([string]$okRes.snapshot_id)
        Assert-True ($sentinelRowText -ne 'NONE') "固定库应能读回服务写入的哨兵行 id=$($okRes.snapshot_id)"

        # owner 请求其它用户/SID 目标被拒绝（非提权 owner 无权诊断其它 SID）
        $otherTargetPid = $PID
        $crossCountBefore = [int](Invoke-DbQuery 'deep_count_pid' ([string]$otherTargetPid))
        $crossRes = Invoke-OwnerPipeRequest -TargetPid $otherTargetPid -ExpectSuccessLabel 'owner跨用户目标'
        Assert-True ($crossRes.exit_code -ne 0 -and $crossRes.raw -match '无权诊断其他用户的进程') "owner 操作其它 SID 目标应被拒绝（CLI 非零退出）: $($crossRes.raw)"
        $crossCountAfter = [int](Invoke-DbQuery 'deep_count_pid' ([string]$otherTargetPid))
        Assert-True ($crossCountAfter -eq $crossCountBefore) '被拒绝的跨用户目标不得在固定库产生新快照'

        # 按 dot 预审口径以真实 token 授权（GUI/CLI 与服务 EXE 哈希不同，不以磁盘 EXE 哈希判客户端）；
        # 原始管道发送超限长度前缀帧（> 64KB 上限）必须被服务端直接拒绝关闭、拿不到 ok:true，且后续合法 owner 请求仍正常。
        $uRawOut = Join-Path $outDir 'owner-raw-pipe'
        New-Item -ItemType Directory -Force -Path $uRawOut | Out-Null
        & icacls.exe $uRawOut /grant "*${ownerSid}:(OI)(CI)F" | Out-Null
        Assert-True ($LASTEXITCODE -eq 0) '授权测试输出目录失败'
        $rawScript = Join-Path $uRawOut 'raw_pipe.ps1'
        $rawResult = Join-Path $uRawOut 'result.json'
        $rawTemplate = @'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
# C1: 真实 owner 管道跨代拒绝及清除事务。
function Invoke-PrivacyFrame($request, $expectedError = '') {
    Start-Sleep -Milliseconds 120
    $pipe = [IO.Pipes.NamedPipeClientStream]::new('.', '__PIPE__', [IO.Pipes.PipeDirection]::InOut)
    try {
        $pipe.Connect(2500)
        $bytes = [Text.Encoding]::UTF8.GetBytes(($request | ConvertTo-Json -Depth 8 -Compress))
        $pipe.Write([BitConverter]::GetBytes($bytes.Length), 0, 4)
        $pipe.Write($bytes, 0, $bytes.Length)
        $reader = [IO.BinaryReader]::new($pipe)
        $length = $reader.ReadInt32()
        if ($length -le 0 -or $length -gt 1048576) { throw "bad response length $length" }
        $body = $reader.ReadBytes($length)
        if ($body.Length -ne $length) { throw 'short response' }
        $reply = [Text.Encoding]::UTF8.GetString($body) | ConvertFrom-Json -ErrorAction Stop
        if ($reply.ok -ne (-not $expectedError) -or ($expectedError -and $reply.error_kind -ne $expectedError)) {
            throw "unexpected $($request.op) response $($reply.message) $($reply.error_kind)"
        }
        return $reply
    } finally { $pipe.Dispose() }
}
function Set-TestPolicy($state, $enabled, $clear) {
    Invoke-PrivacyFrame @{op='mutate_usage_policy'; instance_id=$state.instance_id; expected_epoch=$state.epoch;
        request_id=[guid]::NewGuid().ToString(); usage_context_enabled=$enabled; usage_context_consent=$true;
        privacy_mode=$false; clear_usage=$clear}
}
$ErrorActionPreference = 'Stop'
$initial = Invoke-PrivacyFrame @{op='get_privacy_state'}
$on = Set-TestPolicy $initial $true $false
$batch = @{op='append_usage_batch'; instance_id=$on.instance_id; epoch=$on.epoch; batch_id=[guid]::NewGuid().ToString();
    events=@(@{ts_ms=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds(); fg_pid=$PID; fg_exe='ci.exe'; fg_title='ci';
    fg_minimized=$false; user_idle_ms=0; interaction_state='active'; visible=@(); closed_pids=@()})}
$null = Invoke-PrivacyFrame $batch
$off = Set-TestPolicy $on $false $false
$null = Invoke-PrivacyFrame $batch 'policy_disabled'
$again = Set-TestPolicy $off $true $false
$null = Invoke-PrivacyFrame $batch 'epoch_stale'
$batch.epoch = $again.epoch
$batch.batch_id = [guid]::NewGuid().ToString()
$null = Invoke-PrivacyFrame $batch
$cleared = Set-TestPolicy $again $true $true
$null = Invoke-PrivacyFrame $batch 'epoch_stale'
$null = Set-TestPolicy $cleared $false $false
$connected = $written = $closed = $false
$detail = ''
try {
    $c = New-Object System.IO.Pipes.NamedPipeClientStream('.', '__PIPE__', [System.IO.Pipes.PipeDirection]::InOut)
    $c.Connect(2000)
    $connected = $true
    $len = [BitConverter]::GetBytes(16777216)
    $c.Write($len, 0, 4)
    $c.Flush()
    $written = $true
    $buf = New-Object byte[] 4096
    $readTask = $c.ReadAsync($buf, 0, $buf.Length)
    if ($readTask.Wait(5000)) {
        $n = $readTask.Result
        $detail = "read=$n"
        $closed = ($n -eq 0)
    } else {
        $detail = 'read timeout'
    }
    $c.Dispose()
} catch {
    $err = $_.Exception.GetBaseException()
    $detail = $err.Message
    $closed = ($err -is [IO.IOException] -and ($err.HResult -band 65535) -in 109,232,233)
} finally { if ($c) { $c.Dispose() } }
@{ rejected = ($connected -and $written -and $closed); detail = $detail } | ConvertTo-Json -Compress | Set-Content -LiteralPath '__RESULT__' -Encoding utf8
'@
        $rawBody = $rawTemplate.Replace('__PIPE__', $pipeLeaf).Replace('__RESULT__', $rawResult)
        Set-Content -LiteralPath $rawScript -Value $rawBody -Encoding utf8
        $pRaw = Start-Process -FilePath $pwshExe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $rawScript) -Credential (New-Object System.Management.Automation.PSCredential($ownerUser, (ConvertTo-SecureString $ownerPass -AsPlainText -Force))) -LoadUserProfile -WindowStyle Hidden -PassThru
        if (-not $pRaw.WaitForExit(30000)) { $pRaw.Kill(); throw '管道验收超时' }
        Assert-True ($pRaw.ExitCode -eq 0) '隐私策略及超限帧验收子进程失败'
        Assert-True ((Invoke-DbQuery 'usage_count') -eq '0') '清除后残留使用记录'
        $rawObj = Get-Content -LiteralPath $rawResult -Raw | ConvertFrom-Json
        Assert-True ($rawObj.rejected -eq $true) "超限长度前缀帧不得拿到成功响应: $($rawObj.detail)"
        $afterRaw = Invoke-OwnerPipeRequest -TargetPid $ownerSleeper.Id -ExpectSuccessLabel '超限帧拒绝后 owner 重试'
        Assert-True ($afterRaw.exit_code -eq 0 -and $afterRaw.ok) "拒绝超限帧后 owner 合法管道请求仍应成功: $($afterRaw.raw)"
    } finally {
        try { Stop-Process -Id $ownerSleeper.Id -Force -ErrorAction SilentlyContinue } catch {}
    }

    # 非 owner 标准用户：管道 SDDL 层 Connect 拒绝、数据管道请求 CLI 非零失败
    Invoke-UserCheck -UserName $otherUser -UserSid $otherSid -Password $otherPass -ExpectOwnerRead $false -PipeLeaf $pipeLeaf | Out-Null
    $otherOutDir = Join-Path $outDir 'other-pipe-cli'
    New-Item -ItemType Directory -Force -Path $otherOutDir | Out-Null
    & icacls.exe $otherOutDir /grant "*${otherSid}:(OI)(CI)F" | Out-Null
    Assert-True ($LASTEXITCODE -eq 0) '授权测试输出目录失败'
    $oScript = Join-Path $otherOutDir 'other_cli.ps1'
    $oResult = Join-Path $otherOutDir 'result.json'
    $oBody = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; `$raw = & '$ExePath' resource-inspect --pid `$PID --save --db '$fixedDb' 2>&1; `$code = `$LASTEXITCODE; @{ exit_code = `$code; raw = (`$raw | Out-String) } | ConvertTo-Json -Compress | Set-Content -LiteralPath '$oResult' -Encoding utf8"
    Set-Content -LiteralPath $oScript -Value $oBody -Encoding utf8
    $otherCountBeforeTotal = [int]((Invoke-DbQuery 'summary').Split('|')[2])
    $pOther = Start-Process -FilePath $pwshExe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $oScript) -Credential (New-Object System.Management.Automation.PSCredential($otherUser, (ConvertTo-SecureString $otherPass -AsPlainText -Force))) -WindowStyle Hidden -PassThru
    $null = $pOther.WaitForExit(60000)
    $oRes = Get-Content -LiteralPath $oResult -Raw | ConvertFrom-Json
    Assert-True ($oRes.exit_code -ne 0) "非 owner 标准用户通过 CLI 请求数据管道/写库必须失败: $($oRes.raw)"
    $otherCountAfterTotal = [int]((Invoke-DbQuery 'summary').Split('|')[2])
    Assert-True ($otherCountAfterTotal -eq $otherCountBeforeTotal) '非 owner 失败后固定库 manual 快照数不得增加'
    Assert-FixedDbAcl -ExpectedOwnerSid $ownerSid

    # ================= 场景 3：C37 固定库与不迁移 =================
    Write-Host '--- 场景 3：C37 固定库与不迁移 ---'
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $fakeOtherDb) | Out-Null
    $null = & $pyExe $script:dbHelper 'make_fake_legacy' $fakeLegacyDb 'LEGACY-SVC-DIR-MARKER-12345' 2>&1
    Assert-True ($LASTEXITCODE -eq 0) '创建服务目录伪造旧库失败'
    $null = & $pyExe $script:dbHelper 'make_fake_legacy' $fakeOtherDb 'LEGACY-CONFIG-DB-MARKER-67890' 2>&1
    Assert-True ($LASTEXITCODE -eq 0) '创建 config 伪造旧库失败'
    $cfgToml = "[storage]`ndb_path = '" + $fakeOtherDb.Replace('\', '\\') + "'`n"
    Set-Content -LiteralPath $fakeLegacyCfg -Value $cfgToml -Encoding utf8
    $fakeDbHash1 = (Get-FileHash -LiteralPath $fakeLegacyDb -Algorithm SHA256).Hash
    $fakeCfgHash1 = (Get-FileHash -LiteralPath $fakeLegacyCfg -Algorithm SHA256).Hash
    $fakeOtherHash1 = (Get-FileHash -LiteralPath $fakeOtherDb -Algorithm SHA256).Hash
    $sentinelBeforeUpgrade = Invoke-DbQuery 'deep_row' ([string]$okRes.snapshot_id)
    $summaryBeforeUpgrade = Invoke-DbQuery 'summary'

    # 触发升级/重启，同时故意再传一个自定义 --db 验证 SCM 服务固定库不可被改变
    $up3 = Invoke-NativeExe @('service-install-start', '--db', $decoyDb)
    Write-Host $up3.Output
    Assert-True ($up3.ExitCode -eq 0) "场景3 升级 service-install-start 失败: $($up3.Output)"
    Assert-ServiceHealthy -ExpectedExe $serviceCopy -ExpectedHash $srcHash | Out-Null
    Assert-True (Test-Path -LiteralPath $fakeLegacyDb) '伪造旧库（服务 EXE 目录）不得被删除'
    Assert-True ((Get-FileHash -LiteralPath $fakeLegacyDb -Algorithm SHA256).Hash -eq $fakeDbHash1) '伪造旧库内容哈希不得改变（不搜索/不拷贝/不清库）'
    Assert-True (Test-Path -LiteralPath $fakeLegacyCfg) '伪造 config.toml 不得被删除'
    Assert-True ((Get-FileHash -LiteralPath $fakeLegacyCfg -Algorithm SHA256).Hash -eq $fakeCfgHash1) 'config.toml 不得被修改'
    Assert-True ((Get-FileHash -LiteralPath $fakeOtherDb -Algorithm SHA256).Hash -eq $fakeOtherHash1) 'config 指向的伪造旧库内容不得改变'
    Assert-True (-not (Test-Path -LiteralPath $decoyDb)) '传入自定义 --db 也不得生成自定义库'
    $sentinelAfterUpgrade = Invoke-DbQuery 'deep_row' ([string]$okRes.snapshot_id)
    Assert-True ($sentinelAfterUpgrade -eq $sentinelBeforeUpgrade) "固定库哨兵记录升级前后不一致（$sentinelBeforeUpgrade vs $sentinelAfterUpgrade）"
    $sumAfter = (Invoke-DbQuery 'summary').Split('|')
    Assert-True ($sumAfter[0] -eq 'ok') '升级后固定库 integrity_check 非 ok'
    Assert-True ([int]$sumAfter[2] -ge [int]($summaryBeforeUpgrade.Split('|')[2])) '升级后固定库行数不得减少'
    Assert-FixedDbAcl -ExpectedOwnerSid $ownerSid
    Assert-NoLeftoverBackups '场景3成功升级'

    # 移除伪造 config.toml / 旧库（仅清理测试布置的文件）
    Remove-Item -LiteralPath $fakeLegacyDb, $fakeLegacyCfg, $fakeOtherDb -Force -ErrorAction SilentlyContinue

    # ================= 场景 4：回滚真实有效 + 防安全降级 + owner 不转移 =================
    Write-Host '--- 场景 4：回滚真实有效与 owner 不转移 ---'
    $hashBefore = (Get-FileHash -LiteralPath $serviceCopy -Algorithm SHA256).Hash
    $ownerHashBefore = (Get-FileHash -LiteralPath $ownerFile -Algorithm SHA256).Hash
    $scBefore = (Get-CimInstance Win32_Service -Filter "Name='FindStutter'").PathName

    $upgrade = Join-Path $workDir 'upgrade.exe'
    Copy-Item -LiteralPath $ExePath -Destination $upgrade
    [IO.File]::AppendAllText($upgrade, 'CI distinct PE overlay')
    Assert-True ((Get-FileHash $upgrade).Hash -ne $hashBefore) '升级夹具与旧版相同'
    $pidBefore = (Get-CimInstance Win32_Service -Filter "Name='FindStutter'").ProcessId
    Set-Service FindStutter -StartupType Manual
    # 4b-i：升级替换后注入失败 -> 真实回滚恢复旧 EXE/SCM 并验证旧服务 Running 与心跳
    $env:FIND_STUTTER_TEST_FAIL_AFTER_REPLACE = '1'
    $r41 = Invoke-NativeExe @('service-install-start') -Binary $upgrade
    Remove-Item Env:\FIND_STUTTER_TEST_FAIL_AFTER_REPLACE -ErrorAction SilentlyContinue
    Write-Host $r41.Output
    Assert-True ($r41.Output -match 'FIND_STUTTER_TEST_FAIL_AFTER_REPLACE' -and $r41.Output -match '已自动回滚') '没有完成故障注入和回滚'
    $rolled = Get-CimInstance Win32_Service -Filter "Name='FindStutter'"
    Assert-True ($rolled.StartMode -eq 'Manual' -and $rolled.ProcessId -ne $pidBefore) '旧启动类型或运行身份未恢复'
    Assert-True ($r41.ExitCode -ne 0) '注入升级失败时必须返回非零退出码，不得假装成功'
    Assert-True ((Get-FileHash -LiteralPath $serviceCopy -Algorithm SHA256).Hash -eq $hashBefore) '回滚后服务 EXE 必须恢复旧版哈希'
    $scAfter41 = (Get-CimInstance Win32_Service -Filter "Name='FindStutter'").PathName
    Assert-True ($scAfter41 -eq $scBefore) "回滚后 SCM PathName 必须恢复一致（$scBefore vs $scAfter41）"
    Assert-ServiceHealthy -ExpectedExe $serviceCopy -ExpectedHash $srcHash | Out-Null
    Assert-True ((Invoke-DbQuery 'deep_row' ([string]$okRes.snapshot_id)) -eq $sentinelBeforeUpgrade) '回滚后固定库哨兵数据仍在'
    Assert-True ((Get-FileHash -LiteralPath $ownerFile -Algorithm SHA256).Hash -eq $ownerHashBefore) '回滚不得改变 owner SID'
    Assert-NoLeftoverBackups '4b-i 成功回滚'

    # 4b-ii：模拟回滚本身 change_config 失败 -> 非零退出 + 保留备份目录 + 明确报错，绝不报假成功
    $env:FIND_STUTTER_TEST_FAIL_AFTER_REPLACE = '1'
    $env:FIND_STUTTER_TEST_FAIL_ROLLBACK = '1'
    $r42 = Invoke-NativeExe @('service-install-start') -Binary $upgrade
    Remove-Item Env:\FIND_STUTTER_TEST_FAIL_AFTER_REPLACE -ErrorAction SilentlyContinue
    Remove-Item Env:\FIND_STUTTER_TEST_FAIL_ROLLBACK -ErrorAction SilentlyContinue
    Write-Host $r42.Output
    $failed = Get-CimInstance Win32_Service -Filter "Name='FindStutter'"
    Assert-True ($failed.StartMode -eq 'Disabled' -and $failed.State -eq 'Stopped' -and $r42.Output -match 'FIND_STUTTER_TEST_FAIL_ROLLBACK') '回滚失败未禁用停服'
    Assert-True ($r42.ExitCode -ne 0) '回滚注入失败时必须返回非零退出码'
    Assert-True ($r42.Output -match '回滚|备份') "回滚失败错误信息必须说明回滚/备份路径: $($r42.Output)"
    $retained = @(Get-ChildItem -LiteralPath $backupRoot -Directory -ErrorAction SilentlyContinue)
    Assert-True ($retained.Count -ge 1) '回滚失败时备份目录必须被保留'
    Assert-True (Test-Path -LiteralPath (Join-Path $retained[0].FullName 'stage.txt')) '保留的备份目录必须含阶段标记'

    Assert-True ((Get-FileHash (Join-Path $retained[0].FullName 'find-stutter-service.exe')).Hash -eq $hashBefore) '旧版备份损坏'
    # 下一次正常安装先自动恢复遗留备份（崩溃恢复路径），再完成安装并清理干净
    $rRec = Invoke-NativeExe @('service-install-start')
    Write-Host $rRec.Output
    Assert-True ($rRec.ExitCode -eq 0) "遗留备份自动恢复后重新安装应成功: $($rRec.Output)"
    Assert-ServiceHealthy -ExpectedExe $serviceCopy -ExpectedHash $srcHash | Out-Null
    Assert-NoLeftoverBackups '遗留备份恢复后安装'

    # 4c：首次安装（升级前无旧服务注册）注入失败 -> 清理服务注册和进程，固定库不误删
    Remove-FindStutterService
    Assert-True (-not (Get-CimInstance Win32_Service -Filter "Name='FindStutter'" -ErrorAction SilentlyContinue)) '前置条件：无旧服务注册'
    $env:FIND_STUTTER_TEST_FAIL_AFTER_REPLACE = '1'
    $r43 = Invoke-NativeExe @('service-install-start')
    Remove-Item Env:\FIND_STUTTER_TEST_FAIL_AFTER_REPLACE -ErrorAction SilentlyContinue
    Write-Host $r43.Output
    Assert-True ($r43.ExitCode -ne 0) '首次安装注入失败必须返回非零退出码'
    Assert-True (-not (Get-CimInstance Win32_Service -Filter "Name='FindStutter'" -ErrorAction SilentlyContinue)) '首次安装失败后服务注册必须清理干净'
    $leftProc = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -and $_.ExecutablePath -ieq $serviceCopy })
    Assert-True ($leftProc.Count -eq 0) '首次安装失败后不得残留服务运行进程'
    Assert-True (Test-Path -LiteralPath $fixedDb) '首次安装失败不得删除已存在的固定库'
    $sum4c = (Invoke-DbQuery 'summary').Split('|')
    Assert-True ($sum4c[0] -eq 'ok') '首次安装失败后固定库完整性必须 ok'
    Assert-True ((Invoke-DbQuery 'deep_row' ([string]$okRes.snapshot_id)) -eq $sentinelBeforeUpgrade) '首次安装失败固定库哨兵数据不得丢失'

    # 4d：已有 owner 的固定库再次以不同 --owner-sid 升级 -> owner 不转移
    $r44a = Invoke-NativeExe @('service-install-start', '--owner-sid', $ownerSid)
    Assert-True ($r44a.ExitCode -eq 0) "4d 首次恢复安装失败: $($r44a.Output)"
    Assert-ServiceHealthy -ExpectedExe $serviceCopy -ExpectedHash $srcHash | Out-Null
    Assert-True ((Get-Content -LiteralPath $ownerFile -Raw).Trim() -eq $ownerSid) 'owner 文件记录正确 owner'

    $r44b = Invoke-NativeExe @('service-install-start', '--owner-sid', $otherSid)
    Assert-True ($r44b.ExitCode -eq 0) "4d 以其它 owner-sid 升级失败: $($r44b.Output)"
    Assert-ServiceHealthy -ExpectedExe $serviceCopy -ExpectedHash $srcHash | Out-Null
    Assert-True ((Get-Content -LiteralPath $ownerFile -Raw).Trim() -eq $ownerSid) "升级传入其它 --owner-sid 不得改变已有 owner（期望 $ownerSid，实际 $(Get-Content -LiteralPath $ownerFile -Raw)）"
    Assert-FixedDbAcl -ExpectedOwnerSid $ownerSid
    $pipeLeaf = Get-PipeLeaf
    Assert-True (-not [string]::IsNullOrEmpty($pipeLeaf)) '当前服务未创建管道'
    Invoke-UserCheck -UserName $ownerUser -UserSid $ownerSid -Password $ownerPass -ExpectOwnerRead $true -PipeLeaf $pipeLeaf | Out-Null
    Invoke-UserCheck -UserName $otherUser -UserSid $otherSid -Password $otherPass -ExpectOwnerRead $false -PipeLeaf $pipeLeaf | Out-Null

    # C1: 无安全摘要的旧服务禁止回滚，但允许下一次重新安装并保留故障现场。
    $proof = Join-Path $programDataRoot 'verified-service-v1.sha256'
    Move-Item -LiteralPath $proof -Destination (Join-Path $programDataRoot 'ci-previous-proof')
    $env:FIND_STUTTER_TEST_FAIL_AFTER_REPLACE = '1'
    $legacyFail = Invoke-NativeExe @('service-install-start') -Binary $upgrade
    Remove-Item Env:\FIND_STUTTER_TEST_FAIL_AFTER_REPLACE
    $disabled = Get-CimInstance Win32_Service -Filter "Name='FindStutter'"
    Assert-True ($legacyFail.ExitCode -ne 0 -and $legacyFail.Output -match 'FIND_STUTTER_TEST_FAIL_AFTER_REPLACE' -and $disabled.StartMode -eq 'Disabled' -and $disabled.State -eq 'Stopped') '旧服务未被安全隔离'
    $held = @(Get-ChildItem -LiteralPath $backupRoot -Directory)
    Assert-True ($held.Count -eq 1) '缺少隔离备份'
    $marker = Join-Path $held[0].FullName 'stage.txt'
    Assert-True ((Get-Content $marker -Raw).Trim() -eq 'quarantined') '未持久化隔离状态'
    $retry = Invoke-NativeExe @('service-install-start')
    Assert-True ($retry.ExitCode -eq 0) "重试安装失败 $($retry.Output)"
    Assert-ServiceHealthy -ExpectedExe $serviceCopy -ExpectedHash $srcHash | Out-Null
    Assert-True ((Get-Content $marker -Raw).Trim() -eq 'quarantined' -and (Get-Content $proof -Raw) -eq $srcHash) '重试未保留现场或重建摘要'

    # C1: 无持久化 owner 时服务仍采集，不能自动认领或开放 IPC。
    Stop-Service FindStutter -ErrorAction Stop
    $savedOwner = Join-Path $programDataRoot 'ci-saved-owner.sid'
    Move-Item -LiteralPath $ownerFile -Destination $savedOwner
    try {
        Start-Service FindStutter -ErrorAction Stop
        Start-Sleep -Seconds 5
        Assert-ServiceHealthy -ExpectedExe $serviceCopy -ExpectedHash $srcHash | Out-Null
        Assert-True (-not (Test-Path -LiteralPath $ownerFile)) '无 owner 时自动认领'
        foreach ($attempt in 1..5) {
            $unexpected = @(Get-ChildItem '\\.\pipe\' -ErrorAction Stop | Where-Object Name -Match '^FindStutter(Data|Desktop)V1-')
            Assert-True ($unexpected.Count -eq 0) '无 owner 时仍存在数据或桌面管道'
            Start-Sleep -Milliseconds 400
        }
    } finally {
        Stop-Service FindStutter -ErrorAction Stop
        Move-Item -LiteralPath $savedOwner -Destination $ownerFile
    }
    Write-Host '================ 全部 4 个真实产品边界场景通过 ================' -ForegroundColor Green
} catch {
    Write-Host "产品边界验收失败: $($_.Exception.Message)" -ForegroundColor Red
    Show-Install-Diagnostics
    throw
} finally {
    Remove-Item Env:\FIND_STUTTER_TEST_FAIL_AFTER_REPLACE -ErrorAction SilentlyContinue
    Remove-Item Env:\FIND_STUTTER_TEST_FAIL_ROLLBACK -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $fakeLegacyDb, $fakeLegacyCfg, $fakeOtherDb -Force -ErrorAction SilentlyContinue
    try { Remove-FindStutterService } catch {}
    foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -and $_.ExecutablePath -ieq $serviceCopy })) {
        try { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue } catch {}
    }
    foreach ($u in $createdUsers) {
        try { Remove-LocalUser -Name $u -ErrorAction SilentlyContinue } catch {}
    }
    Remove-Item $workDir, $outDir -Recurse -Force -ErrorAction SilentlyContinue
}

exit 0
