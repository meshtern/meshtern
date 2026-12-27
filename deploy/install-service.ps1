#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$Agent,
    [Parameter(Mandatory)][string]$Wintun,
    [Parameter(Mandatory)][string]$Ca,
    [Parameter(Mandatory)][uri]$Server,
    [Parameter(Mandatory)][uri]$Grpc,
    [Parameter(Mandatory)][string]$Employee,
    [string]$Desktop = (Join-Path $PSScriptRoot '..\desktop')
)

$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramData 'MeshTern'
$program = Join-Path $env:ProgramFiles 'MeshTern'
$service = Join-Path $root 'service'
$ipc = Join-Path $root 'ipc'
if ($root -ne 'C:\ProgramData\MeshTern') {
    $manifest = Join-Path $Desktop 'nsh\capabilities.json'
    $capabilities = Get-Content -LiteralPath $manifest -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($capabilities.process.env -notcontains 'ProgramData' -or $capabilities.fs.read.Count -ne 1) {
        throw 'Supply the extracted MeshTern desktop package with -Desktop.'
    }
    $capabilities.fs.read = @($ipc.Replace('\','/'))
}
foreach ($endpoint in @($Server, $Grpc)) {
    if ($endpoint.Scheme -ne 'https' -or $endpoint.PathAndQuery -ne '/' -or
        $endpoint.UserInfo -or $endpoint.Fragment) {
        throw 'Supply HTTPS origins including the control ports.'
    }
}
if ((Test-Path -LiteralPath $root) -or (Test-Path -LiteralPath $program) -or
    (Get-Service -Name MeshTern -ErrorAction SilentlyContinue)) {
    throw 'This installer is for a new deployment. Existing state was left intact.'
}
$employeeSid = ([System.Security.Principal.NTAccount]$Employee).Translate([System.Security.Principal.SecurityIdentifier])
$sourceAgent = Get-Item -LiteralPath $Agent
$driver = Get-Item -LiteralPath $Wintun
$certificate = Get-Item -LiteralPath $Ca
if (-not $PSCmdlet.ShouldProcess($root, "Install the MeshTern service for $Employee")) { return }

if ($root -ne 'C:\ProgramData\MeshTern') {
    [System.IO.File]::WriteAllText($manifest, ($capabilities | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))
}

# Set the inheritable ACL when the directory is created, before any keys exist.
$private = [System.Security.AccessControl.DirectorySecurity]::new()
$private.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
$access = [System.Security.AccessControl.DirectorySecurity]::new()
$access.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;$employeeSid)")
$parent = [System.Security.AccessControl.DirectorySecurity]::new()
$parent.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;GX;;;$employeeSid)")
foreach ($entry in @(
    @{Path = $root; Security = $parent},
    @{Path = $service; Security = $private},
    @{Path = $ipc; Security = $access},
    @{Path = $program; Security = $access}
)) {
    $folder = [System.IO.DirectoryInfo]::new($entry.Path)
    if ($PSVersionTable.PSEdition -eq 'Core') {
        [System.IO.FileSystemAclExtensions]::Create($folder, $entry.Security)
        continue
    }
    $folder.Create($entry.Security)
}

Copy-Item -LiteralPath $sourceAgent.FullName -Destination "$program\meshtern.exe"
Copy-Item -LiteralPath $driver.FullName -Destination "$program\wintun.dll"
Copy-Item -LiteralPath $certificate.FullName -Destination "$service\ca.pem"
$commandLine = '"{0}\meshtern.exe" --home "{1}" desktop --windows-service --ipc "{2}" --server "{3}" --grpc "{4}"' -f
    $program, $service, $ipc, $Server.GetLeftPart('Authority'), $Grpc.GetLeftPart('Authority')
New-Service -Name MeshTern -BinaryPathName $commandLine -DisplayName 'MeshTern' -StartupType Automatic
Start-Service -Name MeshTern
