[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('up', 'down')][string]$Action,
    [Parameter(Mandatory)][ValidatePattern('^(?=.{1,253}$)[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$')]
    [string[]]$Zone
)

$ErrorActionPreference = 'Stop'
$server = '127.77.0.53'
$rules = @(Get-DnsClientNrptRule)
foreach ($domain in ($Zone | Sort-Object -Unique)) {
    $label = "MeshTern split DNS / $domain"
    $names = @($domain, ".$domain")
    $matchesForZone = @($rules | Where-Object {
        $_.Namespace -contains $domain -or $_.Namespace -contains ".$domain"
    })
    $owned = @($matchesForZone | Where-Object {
        $_.Comment -eq $label -and $_.Namespace.Count -eq 2 -and
        $_.Namespace -contains $domain -and $_.Namespace -contains ".$domain" -and
        $_.NameServers.Count -eq 1 -and $_.NameServers -contains $server
    })
    if ($Action -eq 'down') {
        foreach ($rule in $owned) {
            if ($PSCmdlet.ShouldProcess($domain, 'Remove the MeshTern DNS rule')) {
                Remove-DnsClientNrptRule -Name $rule.Name -Force
            }
        }
        continue
    }
    if ($matchesForZone.Count -ne $owned.Count) {
        throw "An existing DNS rule already handles $domain."
    }
    if (!$owned.Count -and $PSCmdlet.ShouldProcess($domain, "Route DNS to $server")) {
        Add-DnsClientNrptRule -Namespace $names -NameServers $server -DisplayName $label -Comment $label
    }
}
