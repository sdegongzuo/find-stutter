# 双身份安全边界验证：管理员创建受保护目录与高权限测试进程，普通用户验证只读/无法替换/无法结束
$ErrorActionPreference = 'Stop'

function Test-Elevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Elevated)) {
    Write-Error '需要管理员身份运行（GitHub windows-latest 默认已提权）'
    exit 1
}

$user = 'fs_ci_standard'
$pass = 'Fs!' + [guid]::NewGuid().ToString('N').Substring(0, 18) + 'aA1'
$protectedDir = 'C:\ProgramData\FindStutterCiAcl'
$workDir = 'C:\Temp\fs_ci_security'
$outDir = 'C:\Temp\fs_ci_security_out'
$protectedFile = Join-Path $protectedDir 'protected.db'
$victim = $null
$createdUser = $false

try {
    if (Get-LocalUser -Name $user -ErrorAction SilentlyContinue) {
        Remove-LocalUser -Name $user
    }
    $secure = ConvertTo-SecureString $pass -AsPlainText -Force
    New-LocalUser -Name $user -Password $secure -PasswordNeverExpires -AccountNeverExpires | Out-Null
    $createdUser = $true
    Add-LocalGroupMember -Group 'Users' -Member $user

    Remove-Item $protectedDir -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force $protectedDir | Out-Null
    & icacls $protectedDir /inheritance:r | Out-Null
    & icacls $protectedDir /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    & icacls $protectedDir /setowner '*S-1-5-32-544' | Out-Null
    Set-Content -Path $protectedFile -Value 'protected-data' -Encoding ascii
    & icacls $protectedFile /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' '*S-1-5-32-545:R' | Out-Null
    & icacls $protectedFile /setowner '*S-1-5-32-544' | Out-Null

    Remove-Item $workDir, $outDir -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force $workDir, $outDir | Out-Null

    # 管理员启动一个高权限测试进程，普通用户不得结束它
    $pwshPath = (Get-Process -Id $PID).Path
    $victim = Start-Process -FilePath $pwshPath -ArgumentList '-NoProfile', '-Command', 'Start-Sleep -Seconds 300' -PassThru -WindowStyle Hidden

    $resultFile = Join-Path $outDir 'result.json'
    $checkScript = Join-Path $workDir 'check.ps1'
    @"
`$ErrorActionPreference = 'Continue'
`$dir = '$protectedDir'
`$file = '$protectedFile'
`$victimPid = $($victim.Id)
`$resultFile = '$resultFile'
`$res = [ordered]@{}
`$res.write_denied = `$false
try { Set-Content -Path (Join-Path `$dir 'evil.txt') -Value 'evil' -ErrorAction Stop; `$res.write_denied = `$false } catch { `$res.write_denied = `$true }
`$res.modify_denied = `$false
try { Set-Content -Path `$file -Value 'tampered' -ErrorAction Stop; `$res.modify_denied = `$false } catch { `$res.modify_denied = `$true }
`$res.delete_denied = `$false
try { Remove-Item -Path `$file -Force -ErrorAction Stop; `$res.delete_denied = `$false } catch { `$res.delete_denied = `$true }
`$res.read_ok = `$false
try { `$content = Get-Content -Path `$file -Raw -ErrorAction Stop; `$res.read_ok = (`$content -match 'protected-data') } catch { `$res.read_ok = `$false }
`$killExit = -1
try {
    `$p = Start-Process -FilePath 'taskkill.exe' -ArgumentList '/PID', `$victimPid, '/F' -Wait -PassThru -WindowStyle Hidden
    `$killExit = `$p.ExitCode
} catch { `$killExit = -2 }
`$res.kill_denied = (`$killExit -ne 0)
`$res.victim_still_running = [bool](Get-Process -Id `$victimPid -ErrorAction SilentlyContinue)
`$res | ConvertTo-Json | Set-Content -Path `$resultFile -Encoding utf8
if (`$res.write_denied -and `$res.modify_denied -and `$res.delete_denied -and `$res.read_ok -and `$res.kill_denied -and `$res.victim_still_running) { exit 0 }
exit 2
"@ | Set-Content -Path $checkScript -Encoding utf8
    & icacls $workDir /grant '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    & icacls $checkScript /grant '*S-1-5-32-545:R' | Out-Null
    & icacls $outDir /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null

    $cred = New-Object System.Management.Automation.PSCredential($user, $secure)
    $proc = Start-Process -FilePath $pwshPath -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $checkScript -Credential $cred -LoadUserProfile -PassThru -WindowStyle Hidden
    if (-not $proc.WaitForExit(90000)) {
        try { $proc.Kill() } catch {}
        throw '普通用户验证脚本超时'
    }
    if (-not (Test-Path $resultFile)) {
        throw "普通用户验证没有产出结果（exit=$($proc.ExitCode)）"
    }
    $res = Get-Content -Path $resultFile -Raw | ConvertFrom-Json
    Write-Host "standard-user boundary result: $($res | ConvertTo-Json -Compress)"
    if ($proc.ExitCode -ne 0 -or -not $res.write_denied -or -not $res.modify_denied -or -not $res.delete_denied -or -not $res.read_ok -or -not $res.kill_denied -or -not $res.victim_still_running) {
        throw "普通用户安全边界验证失败（exit=$($proc.ExitCode)）"
    }
    Write-Host '双身份边界验证通过：普通用户只能读取受保护数据，无法替换/删除，也无法结束管理员进程。'
} finally {
    if ($victim) { try { Stop-Process -Id $victim.Id -Force -ErrorAction SilentlyContinue } catch {} }
    if ($createdUser) { try { Remove-LocalUser -Name $user -ErrorAction SilentlyContinue } catch {} }
    Remove-Item $protectedDir, $workDir, $outDir -Recurse -Force -ErrorAction SilentlyContinue
}
