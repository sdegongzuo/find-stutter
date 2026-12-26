# 真实产品边界验收：用构建出的单文件 exe 安装并运行 FindStutter 服务，验证 SCM 注册、运行身份、数据库 ACL、历史库迁移与数据管道隔离。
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

if (-not (Test-Elevated)) {
    throw '需要管理员身份运行（GitHub windows-latest 默认已提权）'
}

$ExePath = (Resolve-Path $ExePath).Path
if (-not (Test-Path -LiteralPath $ExePath)) { throw "找不到待测 exe: $ExePath" }
$exeDir = Split-Path -Parent $ExePath
$serviceCopy = Join-Path $env:ProgramFiles 'FindStutter\bin\find-stutter-service.exe'
$programDataRoot = Join-Path $env:ProgramData 'FindStutter'
$diagLog = Join-Path (Split-Path -Parent $serviceCopy) 'find-stutter-service.diag.log'
$dbOwner = Join-Path $programDataRoot 'ci-owner\stutter.db'
$dbPipe = Join-Path $programDataRoot 'ci-pipe\stutter.db'
$dbMigrate = Join-Path $programDataRoot 'ci-migrate\stutter.db'
$dbRollback = Join-Path $programDataRoot 'ci-rollback\stutter.db'
$legacyPath = Join-Path $exeDir 'stutter.db'
$ownerUser = 'fs_ci_prod_owner'
$otherUser = 'fs_ci_prod_other'
$workDir = 'C:\Temp\fs_ci_product'
$outDir = 'C:\Temp\fs_ci_product_out'
$ownerPass = 'Fs!' + [guid]::NewGuid().ToString('N').Substring(0, 18) + 'aA1'
$otherPass = 'Fs!' + [guid]::NewGuid().ToString('N').Substring(0, 18) + 'bB2'
$createdUsers = New-Object System.Collections.Generic.List[string]
$ownerSid = $null
$otherSid = $null

function Remove-FindStutterService {
    $svc = Get-Service -Name FindStutter -ErrorAction SilentlyContinue
    if (-not $svc) { return }
    if ($svc.Status -ne 'Stopped') {
        try { Stop-Service -Name FindStutter -Force -ErrorAction SilentlyContinue } catch {}
        $deadline = (Get-Date).AddSeconds(20)
        while ((Get-Service -Name FindStutter -ErrorAction SilentlyContinue) -and (Get-Service -Name FindStutter).Status -ne 'Stopped' -and (Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 250
        }
    }
    & $ExePath service-uninstall *> $null
    $deadline = (Get-Date).AddSeconds(15)
    while ((Get-Service -Name FindStutter -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 250
    }
    Assert-True (-not (Get-Service -Name FindStutter -ErrorAction SilentlyContinue)) '服务卸载后仍存在'
}

function Get-Python {
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $cmd = Get-Command py -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source + ' -3' }
    throw '找不到 Python（需要用于创建/校验 SQLite 测试库）'
}

function Show-Install-Diagnostics {
    if (Test-Path -LiteralPath $diagLog) {
        Write-Host '--- find-stutter-service.diag.log ---'
        Get-Content -LiteralPath $diagLog -Tail 60 | ForEach-Object { Write-Host $_ }
    } else {
        Write-Host '--- 诊断日志不存在 ---'
    }
    if (Test-Path -LiteralPath $programDataRoot) {
        Write-Host '--- ProgramData 目录 ---'
        Get-ChildItem -LiteralPath $programDataRoot -Force -Recurse -ErrorAction SilentlyContinue | Select-Object FullName, Length | Format-Table -AutoSize | Out-String | ForEach-Object { Write-Host $_ }
    }
    $s = Get-Service -Name FindStutter -ErrorAction SilentlyContinue
    if ($s) { Write-Host ('service state: ' + $s.Status) }
}

function Invoke-Python([string]$python, [string]$code) {
    if ($python -like '* -3') {
        $file = $python -replace ' -3$', ''
        $out = & $file -3 -c $code 2>&1
    } else {
        $out = & $python -c $code 2>&1
    }
    if ($LASTEXITCODE -ne 0) { throw "Python 失败: $out" }
    return ($out | Out-String).Trim()
}

$checkTemplate = @'
$ErrorActionPreference = 'Continue'
$res = [ordered]@{}
function Try-ReadBytes([string]$path) {
    try {
        $fs = [System.IO.File]::Open($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $buf = New-Object byte[] 16
        $n = $fs.Read($buf, 0, 16)
        $fs.Close()
        return ($n -gt 0)
    } catch { return $false }
}
function Try-OpenWrite([string]$path) {
    try {
        $fs = [System.IO.File]::Open($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
        $fs.Close()
        return $true
    } catch { return $false }
}
$res.db_read = Try-ReadBytes '__DB__'
$res.db_write = Try-OpenWrite '__DB__'
try { Remove-Item -LiteralPath '__DB__' -Force -ErrorAction Stop; $res.db_delete = $true } catch { $res.db_delete = $false }
try {
    [System.IO.File]::WriteAllText((Join-Path (Split-Path -Parent '__DB__') 'evil.txt'), 'evil')
    $res.dir_write = $true
} catch { $res.dir_write = $false }
$res.copy_read = Try-ReadBytes '__COPY__'
$res.copy_write = Try-OpenWrite '__COPY__'
try { Remove-Item -LiteralPath '__COPY__' -Force -ErrorAction Stop; $res.copy_delete = $true } catch { $res.copy_delete = $false }
$res.owner_file_read = Try-ReadBytes '__OWNER_FILE__'
$res.pipe_connect = $false
if ('__PIPE__' -ne '') {
    try {
        $c = New-Object System.IO.Pipes.NamedPipeClientStream('.', '__PIPE__', [System.IO.Pipes.PipeDirection]::InOut)
        $c.Connect(1500)
        $c.Dispose()
        $res.pipe_connect = $true
    } catch { $res.pipe_connect = $false }
}
try {
    $p = Start-Process -FilePath 'sc.exe' -ArgumentList 'config', 'FindStutter', 'start=', 'demand' -Wait -PassThru -WindowStyle Hidden
    $res.sc_config_denied = ($p.ExitCode -ne 0)
} catch { $res.sc_config_denied = $true }
$res | ConvertTo-Json | Set-Content -Path '__RESULT__' -Encoding utf8
'@

function Invoke-UserCheck {
    param([string]$User, [string]$Pass, [string]$Tag, [string]$Db, [string]$Pipe = '', [bool]$ExpectOwnerRead)
    $scriptPath = Join-Path $workDir ($Tag + '.ps1')
    $resultPath = Join-Path $outDir ($Tag + '.json')
    $body = $checkTemplate.Replace('__DB__', $Db).Replace('__COPY__', $serviceCopy).Replace('__OWNER_FILE__', (Join-Path (Split-Path -Parent $Db) 'service_owner.sid')).Replace('__PIPE__', $Pipe).Replace('__RESULT__', $resultPath)
    Set-Content -Path $scriptPath -Value $body -Encoding utf8
    & icacls $scriptPath /grant '*S-1-5-32-545:R' | Out-Null
    $secure = ConvertTo-SecureString $Pass -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential($User, $secure)
    $pwsh = (Get-Process -Id $PID).Path
    $proc = Start-Process -FilePath $pwsh -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $scriptPath -Credential $cred -LoadUserProfile -PassThru -WindowStyle Hidden
    if (-not $proc.WaitForExit(90000)) {
        try { $proc.Kill() } catch {}
        throw "用户检查脚本超时: $Tag"
    }
    if (-not (Test-Path -LiteralPath $resultPath)) {
        throw "用户检查脚本没有产出结果: $Tag (exit=$($proc.ExitCode))"
    }
    $res = Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json
    Write-Host ($Tag + ': ' + ($res | ConvertTo-Json -Compress))
    if ($ExpectOwnerRead) {
        Assert-True ($res.db_read -eq $true) "$Tag 应能只读打开数据库"
    } else {
        Assert-True ($res.db_read -eq $false) "$Tag 不应能读取数据库"
    }
    Assert-True ($res.db_write -eq $false) "$Tag 不应能写入数据库"
    Assert-True ($res.db_delete -eq $false) "$Tag 不应能删除数据库"
    Assert-True ($res.dir_write -eq $false) "$Tag 不应能在数据目录创建文件"
    Assert-True ($res.copy_read -eq $true) "$Tag 应能读取服务副本"
    Assert-True ($res.copy_write -eq $false) "$Tag 不应能写入服务副本"
    Assert-True ($res.copy_delete -eq $false) "$Tag 不应能删除服务副本"
    Assert-True ($res.owner_file_read -eq $false) "$Tag 不应能读取数据所有者记录"
    Assert-True ($res.pipe_connect -eq $false) "$Tag 不应能连接数据管道"
    Assert-True ($res.sc_config_denied -eq $true) "$Tag 不应能修改服务注册配置"
    return $res
}

try {
    Remove-FindStutterService
    if (Test-Path -LiteralPath $legacyPath) { Remove-Item -LiteralPath $legacyPath -Force }

    foreach ($u in @($ownerUser, $otherUser)) {
        if (Get-LocalUser -Name $u -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $u }
    }
    New-LocalUser -Name $ownerUser -Password (ConvertTo-SecureString $ownerPass -AsPlainText -Force) -PasswordNeverExpires -AccountNeverExpires | Out-Null
    $createdUsers.Add($ownerUser)
    New-LocalUser -Name $otherUser -Password (ConvertTo-SecureString $otherPass -AsPlainText -Force) -PasswordNeverExpires -AccountNeverExpires | Out-Null
    $createdUsers.Add($otherUser)
    Add-LocalGroupMember -Group 'Users' -Member $ownerUser
    Add-LocalGroupMember -Group 'Users' -Member $otherUser
    $ownerSid = (New-Object System.Security.Principal.NTAccount($ownerUser)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    $otherSid = (New-Object System.Security.Principal.NTAccount($otherUser)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    Write-Host "owner=$ownerUser ($ownerSid) other=$otherUser ($otherSid)"

    Remove-Item $workDir, $outDir -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force $workDir, $outDir | Out-Null
    & icacls $workDir /grant '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    & icacls $outDir /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null

    $python = Get-Python
    $srcHash = (Get-FileHash -LiteralPath $ExePath -Algorithm SHA256).Hash

    # 场景 1：指定普通用户为数据所有者，验证 SCM 注册、SYSTEM 运行身份与文件 ACL 行为
    $dbOwnerDir = Split-Path -Parent $dbOwner
    Remove-Item $dbOwnerDir -Recurse -Force -ErrorAction SilentlyContinue
    & $ExePath service-install-start --db $dbOwner --owner-sid $ownerSid 2>&1 | ForEach-Object { Write-Host $_ }
    $installExit = $LASTEXITCODE
    if ($installExit -ne 0) { Show-Install-Diagnostics }
    Assert-True ($installExit -eq 0) "service-install-start 失败 (exit=$installExit)"
    & $ExePath service-status *> $null
    Assert-True ($LASTEXITCODE -eq 0) 'service-status 应返回 0（Running）'
    $svc = Get-CimInstance Win32_Service -Filter "Name='FindStutter'"
    Assert-True ($null -ne $svc) '未查询到 FindStutter 服务'
    Assert-True ($svc.State -eq 'Running') "服务状态应为 Running，实际 $($svc.State)"
    Assert-True ($svc.StartName -ieq 'LocalSystem') "服务账户应为 LocalSystem，实际 $($svc.StartName)"
    Assert-True ($svc.PathName -like '*find-stutter-service.exe*service-scm --db*' -and $svc.PathName -like "*$dbOwner*") "SCM 注册路径不符合预期: $($svc.PathName)"
    Assert-True (Test-Path -LiteralPath $serviceCopy) '服务副本不存在'
    Assert-True ((Get-FileHash -LiteralPath $serviceCopy -Algorithm SHA256).Hash -eq $srcHash) '服务副本与构建产物不一致'
    $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$($svc.ProcessId)"
    Assert-True ($null -ne $proc) '运行中的服务进程不存在'
    Assert-True ($proc.ExecutablePath -ieq $serviceCopy) "运行服务进程路径不匹配: $($proc.ExecutablePath)"
    $procOwner = (Invoke-CimMethod -InputObject $proc -MethodName GetOwner)
    Assert-True ($procOwner.User -ieq 'SYSTEM') "运行服务进程用户应为 SYSTEM，实际 $($procOwner.Domain)\$($procOwner.User)"
    Assert-True (Test-Path -LiteralPath $dbOwner) '数据库文件未创建'
    Assert-True ((Get-Item -LiteralPath $dbOwner).Length -gt 0) '数据库文件为空'
    $dbAcl = (Get-Acl -LiteralPath $dbOwner).Sddl
    $dirAcl = (Get-Acl -LiteralPath $dbOwnerDir).Sddl
    Write-Host "db sddl: $dbAcl"
    foreach ($aclText in @($dbAcl, $dirAcl)) {
        Assert-True ($aclText -notmatch 'S-1-5-32-545') "ACL 不应授权整个 Users 组: $aclText"
        Assert-True ($aclText -notmatch ';BU\)') "ACL 不应包含 BU 别名: $aclText"
        Assert-True ($aclText -match 'S-1-5-18|;SY\)') "ACL 缺少 SYSTEM: $aclText"
        Assert-True ($aclText -match 'S-1-5-32-544|;BA\)') "ACL 缺少 Administrators: $aclText"
        Assert-True ($aclText.Contains($ownerSid)) ("ACL 缺少所有者 SID " + $ownerSid + ': ' + $aclText)
    }
    $hb = Invoke-Python $python "import sqlite3; c=sqlite3.connect(r'$dbOwner'); print(c.execute('SELECT COUNT(*) FROM service_heartbeat').fetchone()[0])"
    Assert-True ([int]$hb -gt 0) "运行服务未写入数据库心跳: $hb"

    Invoke-UserCheck -User $ownerUser -Pass $ownerPass -Tag 'owner' -Db $dbOwner -ExpectOwnerRead $true | Out-Null
    Invoke-UserCheck -User $otherUser -Pass $otherPass -Tag 'other' -Db $dbOwner -ExpectOwnerRead $false | Out-Null
    Write-Host '场景 1 通过：SCM 注册、SYSTEM 运行身份、单一授权用户只读与不可篡改边界均正确。'

    # 场景 2：不指定所有者（当前交互管理员用户），验证数据管道仅授权所有者的创建与连接隔离
    Remove-FindStutterService
    $dbPipeDir = Split-Path -Parent $dbPipe
    Remove-Item $dbPipeDir -Recurse -Force -ErrorAction SilentlyContinue
    & $ExePath service-install-start --db $dbPipe 2>&1 | ForEach-Object { Write-Host $_ }
    $installExit = $LASTEXITCODE
    if ($installExit -ne 0) { Show-Install-Diagnostics }
    Assert-True ($installExit -eq 0) "场景 2 service-install-start 失败 (exit=$installExit)"
    $pipeLeaf = $null
    $deadline = (Get-Date).AddSeconds(20)
    while (-not $pipeLeaf -and (Get-Date) -lt $deadline) {
        $pipesFound = [System.IO.Directory]::GetFiles('\\.\pipe\') | Where-Object { $_ -like '*\FindStutterDataV1-*' } | Select-Object -First 1
        if ($pipesFound) { $pipeLeaf = Split-Path -Leaf $pipesFound }
        if (-not $pipeLeaf) { Start-Sleep -Milliseconds 250 }
    }
    Assert-True ($null -ne $pipeLeaf) '数据管道未在 20 秒内创建（当前交互用户与服务所有者不一致？）'
    Write-Host "data pipe: $pipeLeaf"
    $adminConnect = $false
    try {
        $c = New-Object System.IO.Pipes.NamedPipeClientStream('.', $pipeLeaf, [System.IO.Pipes.PipeDirection]::InOut)
        $c.Connect(2000)
        $c.Dispose()
        $adminConnect = $true
    } catch { $adminConnect = $false }
    Assert-True $adminConnect '授权用户应能连接数据管道'
    Invoke-UserCheck -User $ownerUser -Pass $ownerPass -Tag 'pipe-owner-user' -Db $dbPipe -Pipe $pipeLeaf -ExpectOwnerRead $false | Out-Null
    Invoke-UserCheck -User $otherUser -Pass $otherPass -Tag 'pipe-other-user' -Db $dbPipe -Pipe $pipeLeaf -ExpectOwnerRead $false | Out-Null
    Write-Host '场景 2 通过：数据管道只对授权用户开放，其他用户无法读取数据库或连接管道。'

    # 场景 3：旧版便携数据库迁移（带备份与行数校验，成功后清理旧库并保留备份）
    Remove-FindStutterService
    $dbMigrateDir = Split-Path -Parent $dbMigrate
    Remove-Item $dbMigrateDir -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $legacyPath) { Remove-Item -LiteralPath $legacyPath -Force }
    $null = Invoke-Python $python "import sqlite3; c=sqlite3.connect(r'$legacyPath'); c.execute('CREATE TABLE legacy_sentinel(id INTEGER PRIMARY KEY, note TEXT)'); c.executemany('INSERT INTO legacy_sentinel(note) VALUES(?)', [('a',),('b',),('c',)]); c.commit(); c.close()"
    & $ExePath service-install-start --db $dbMigrate 2>&1 | ForEach-Object { Write-Host $_ }
    $installExit = $LASTEXITCODE
    if ($installExit -ne 0) { Show-Install-Diagnostics }
    Assert-True ($installExit -eq 0) "场景 3 迁移安装失败 (exit=$installExit)"
    Assert-True (Test-Path -LiteralPath $dbMigrate) '迁移后目标数据库不存在'
    Assert-True (-not (Test-Path -LiteralPath $legacyPath)) '迁移成功后旧位置数据库应被清理'
    $migTarget = Invoke-Python $python "import sqlite3; c=sqlite3.connect(r'$dbMigrate'); print(c.execute('SELECT COUNT(*) FROM legacy_sentinel').fetchone()[0])"
    Assert-True ([int]$migTarget -eq 3) "迁移后目标库历史行数不正确: $migTarget"
    $migHb = Invoke-Python $python "import sqlite3; c=sqlite3.connect(r'$dbMigrate'); print(c.execute('SELECT COUNT(*) FROM service_heartbeat').fetchone()[0])"
    Assert-True ([int]$migHb -gt 0) '迁移后服务心跳为空'
    $backupDirs = @(Get-ChildItem -LiteralPath (Join-Path $dbMigrateDir 'backups') -Directory -Filter 'migration-*' -ErrorAction SilentlyContinue)
    Assert-True ($backupDirs.Count -ge 1) '迁移备份目录不存在'
    $backupDb = Join-Path $backupDirs[0].FullName 'stutter.db'
    Assert-True (Test-Path -LiteralPath $backupDb) '迁移备份数据库不存在'
    $migBackup = Invoke-Python $python "import sqlite3; c=sqlite3.connect(r'$backupDb'); print(c.execute('SELECT COUNT(*) FROM legacy_sentinel').fetchone()[0])"
    Assert-True ([int]$migBackup -eq 3) "迁移备份行数不正确: $migBackup"
    Write-Host '场景 3 通过：旧库迁移保留历史行数与备份，校验后清理旧库。'

    # 场景 4：损坏旧库迁移失败时回滚，旧库原位保留且不残留目标库/服务
    Remove-FindStutterService
    $dbRollbackDir = Split-Path -Parent $dbRollback
    Remove-Item $dbRollbackDir -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $legacyPath) { Remove-Item -LiteralPath $legacyPath -Force }
    Set-Content -LiteralPath $legacyPath -Value 'not a sqlite database' -Encoding ascii
    & $ExePath service-install-start --db $dbRollback 2>&1 | ForEach-Object { Write-Host $_ }
    $failedExit = $LASTEXITCODE
    Assert-True ($failedExit -ne 0) '损坏旧库的安装应失败'
    Assert-True (Test-Path -LiteralPath $legacyPath) '迁移失败后旧库必须原位保留'
    Assert-True ((Get-Content -LiteralPath $legacyPath -Raw).Trim() -eq 'not a sqlite database') '迁移失败后旧库内容被改动'
    Assert-True (-not (Test-Path -LiteralPath $dbRollback)) '迁移失败后目标数据库不得残留'
    Assert-True ($null -eq (Get-Service -Name FindStutter -ErrorAction SilentlyContinue)) '迁移失败后不应残留已注册服务'
    Write-Host '场景 4 通过：损坏旧库迁移失败回滚，旧库保留且不残留目标库或服务。'

    Write-Host '真实产品边界验收全部通过。'
} finally {
    try { Remove-FindStutterService } catch { Write-Warning "清理服务失败: $_" }
    if (Test-Path -LiteralPath $legacyPath) { Remove-Item -LiteralPath $legacyPath -Force -ErrorAction SilentlyContinue }
    foreach ($dir in @($dbOwner, $dbPipe, $dbMigrate, $dbRollback)) {
        try { Remove-Item (Split-Path -Parent $dir) -Recurse -Force -ErrorAction SilentlyContinue } catch {}
    }
    foreach ($u in $createdUsers) {
        try { Remove-LocalUser -Name $u -ErrorAction SilentlyContinue } catch {}
    }
    try { Remove-Item $workDir, $outDir -Recurse -Force -ErrorAction SilentlyContinue } catch {}
}
exit 0
