#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$Agent,
    [string]$Wintun,
    [string]$Ca,
    [uri]$Server,
    [uri]$Grpc,
    [string]$Employee,
    [string]$Desktop,
    [ValidateSet('Install', 'Stop', 'Uninstall')][string]$Operation = 'Install'
)

$ErrorActionPreference = 'Stop'
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (!$Agent) { $Agent = Join-Path $scriptDir '..\service\meshtern.exe' }
if (!$Wintun) { $Wintun = Join-Path $scriptDir '..\service\wintun.dll' }
if (!$Desktop) { $Desktop = Join-Path $scriptDir '..\desktop' }
$root = Join-Path $env:ProgramData 'MeshTern'
$program = Join-Path $env:ProgramW6432 'MeshTern\service'
$service = Join-Path $root 'service'
$ipc = Join-Path $root 'ipc'
$existing = Get-CimInstance Win32_Service -Filter "Name='MeshTern'"
if ($Operation -ne 'Install') {
    if (!$existing -or !$PSCmdlet.ShouldProcess('MeshTern', $Operation)) { return }
    Stop-Service -Name MeshTern
    if ($Operation -eq 'Uninstall') {
        & "$env:SystemRoot\System32\sc.exe" delete MeshTern
        if ($LASTEXITCODE -ne 0) { throw 'Could not remove the MeshTern service.' }
        foreach ($proto in @('UDP', 'TCP')) {
            & "$env:SystemRoot\System32\netsh.exe" advfirewall firewall delete rule name="MeshTern Service ($proto)" | Out-Null
        }
    }
    return
}

if (!$Employee) {
    $session = (Get-Process -Id $PID).SessionId
    $explorers = @(Get-Process -Name explorer -IncludeUserName -ErrorAction SilentlyContinue)
    $Employee = ($explorers | Where-Object SessionId -eq $session | Select-Object -First 1 -ExpandProperty UserName)
    if (!$Employee) {
        $Employee = ($explorers | Select-Object -First 1 -ExpandProperty UserName)
    }
    if (!$Employee) { throw 'Supply the Windows account with -Employee.' }
}
$employeeSid = ([System.Security.Principal.NTAccount]$Employee).Translate([System.Security.Principal.SecurityIdentifier])
if ($root -ne 'C:\ProgramData\MeshTern') {
    $manifest = Join-Path $Desktop 'nsh\capabilities.json'
    $capabilities = Get-Content -LiteralPath $manifest -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($capabilities.process.env -notcontains 'ProgramData' -or $capabilities.fs.read.Count -ne 1) {
        throw 'Supply the extracted MeshTern desktop package with -Desktop.'
    }
    $capabilities.fs.read = @($ipc.Replace('\','/'))
}
foreach ($endpoint in @($Server, $Grpc)) {
    if (!$endpoint) { continue }
    if ($endpoint.Scheme -ne 'https' -or $endpoint.PathAndQuery -ne '/' -or
        $endpoint.UserInfo -or $endpoint.Fragment) {
        throw 'Supply HTTPS origins including the control ports.'
    }
}

$sourceAgent = Get-Item -LiteralPath $Agent
$driver = Get-Item -LiteralPath $Wintun
if ($Ca) { $certificate = Get-Item -LiteralPath $Ca }
if (!$PSCmdlet.ShouldProcess($root, "Install the MeshTern service for $Employee")) { return }
if ($existing) { Stop-Service -Name MeshTern }

if ($manifest) {
    [System.IO.File]::WriteAllText($manifest, ($capabilities | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))
}

$private = [System.Security.AccessControl.DirectorySecurity]::new()
$private.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
$access = [System.Security.AccessControl.DirectorySecurity]::new()
$access.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;$employeeSid)")
$parent = [System.Security.AccessControl.DirectorySecurity]::new()
$parent.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;GX;;;$employeeSid)")
foreach ($entry in @(
    @{Path = $root; Security = $parent},
    @{Path = $service; Security = $private},
    @{Path = $ipc; Security = $access}
)) {
    $folder = [System.IO.DirectoryInfo]::new($entry.Path)
    if ($folder.Exists) {
        $owner = (Get-Acl -LiteralPath $folder.FullName).GetOwner([System.Security.Principal.SecurityIdentifier])
        if ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint -or
            $owner.Value -notin @('S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)) {
            throw "Untrusted directory: $folder"
        }
        Set-Acl -LiteralPath $folder.FullName -AclObject $entry.Security
        continue
    }
    if ($PSVersionTable.PSEdition -eq 'Core') {
        [System.IO.FileSystemAclExtensions]::Create($folder, $entry.Security)
        continue
    }
    $folder.Create($entry.Security)
}

[System.IO.Directory]::CreateDirectory($program) | Out-Null
foreach ($item in @(
    @{Source = $sourceAgent; Destination = "$program\meshtern.exe"},
    @{Source = $driver; Destination = "$program\wintun.dll"},
    @{Source = $certificate; Destination = "$service\ca.pem"}
)) {
    if ($item.Source -and $item.Source.FullName -ne $item.Destination) {
        Copy-Item -LiteralPath $item.Source.FullName -Destination $item.Destination -Force
    }
}

$commandLine = '"{0}\meshtern.exe" --home "{1}" desktop --windows-service --ipc "{2}"' -f $program, $service, $ipc
foreach ($option in @('server','grpc')) {
    $uri = Get-Variable -Name $option -ValueOnly
    if ($uri) {
        $commandLine += ' --{0} "{1}"' -f $option, $uri.GetLeftPart('Authority')
        continue
    }
    if ($option -eq 'grpc' -and $Server) { continue }
    if ($existing -and $existing.PathName -match (' --' + $option + ' "https://[^"]+"')) {
        $commandLine += $Matches[0]
    }
}
if ($existing) {
    $result = Invoke-CimMethod -InputObject $existing -MethodName Change -Arguments @{
        PathName = $commandLine
        StartMode = 'Automatic'
    }
    if ($result.ReturnValue -ne 0) { throw "Service update failed ($($result.ReturnValue))." }
}
if (!$existing) {
    New-Service -Name MeshTern -BinaryPathName $commandLine -DisplayName 'MeshTern' -StartupType Automatic
}
if ($Server -and !$Ca -and (Test-Path -LiteralPath "$service\ca.pem")) {
    Remove-Item -LiteralPath "$service\ca.pem" -Force
}
$exePath = "$program\meshtern.exe"
foreach ($proto in @('UDP', 'TCP')) {
    $ruleName = "MeshTern Service ($proto)"
    & "$env:SystemRoot\System32\netsh.exe" advfirewall firewall delete rule name="$ruleName" | Out-Null
    & "$env:SystemRoot\System32\netsh.exe" advfirewall firewall add rule name="$ruleName" dir=in action=allow program="$exePath" protocol=$proto enable=yes profile=any | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not configure Windows Firewall rule: $ruleName." }
}
Start-Service -Name MeshTern
