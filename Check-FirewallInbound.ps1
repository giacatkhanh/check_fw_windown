<#
.SYNOPSIS
    Liệt kê các firewall rule inbound đang bật, áp dụng cho Domain profile, protocol TCP.

.DESCRIPTION
    Parse output của "netsh advfirewall firewall show rule name=all" thành object
    có cấu trúc (Name, Group, LocalPort, RemotePort, Action) thay vì block text thô.
    Hữu ích trong pentest/AD assessment để nhanh chóng phát hiện rule tùy chỉnh
    (không có Grouping) — thường là dấu hiệu bị admin mở port thủ công, sai cấu hình.

.PARAMETER OnlyCustom
    Chỉ hiển thị rule không có Grouping (rule không phải mặc định của Windows Feature).

.EXAMPLE
    .\Check-FirewallInbound.ps1

.EXAMPLE
    .\Check-FirewallInbound.ps1 -OnlyCustom

.NOTES
    Không cần quyền admin — chỉ dùng netsh (khác với Get-NetFirewallRule cần CIM/WMI
    access, thường bị chặn với user không phải local admin).
#>

[CmdletBinding()]
param(
    [switch]$OnlyCustom
)

function Get-InboundDomainTcpRules {
    $raw = netsh advfirewall firewall show rule name=all | Out-String

    # Split theo block trống — không phụ thuộc có dòng "" ở cuối output hay không
    $blocks = $raw -split "`r?`n`r?`n"

    $blocks |
        Where-Object {
            $_ -match "Enabled:\s+Yes" -and
            $_ -match "Direction:\s+In\b" -and
            $_ -match "Profiles:\s+.*Domain" -and
            $_ -match "Protocol:\s+TCP"
        } |
        ForEach-Object {
            $block = $_

            $name = if ($block -match "Rule Name:\s+(.+)")   { $matches[1].Trim() } else { $null }
            $group = if ($block -match "Grouping:\s*(.*)")   { $matches[1].Trim() } else { $null }
            $localPort = if ($block -match "LocalPort:\s+(.+)")   { $matches[1].Trim() } else { $null }
            $remotePort = if ($block -match "RemotePort:\s+(.+)") { $matches[1].Trim() } else { $null }
            $action = if ($block -match "Action:\s+(.+)")    { $matches[1].Trim() } else { $null }

            [PSCustomObject]@{
                Name       = $name
                Group      = $group
                LocalPort  = $localPort
                RemotePort = $remotePort
                Action     = $action
            }
        } |
        Sort-Object {
            if ($_.LocalPort -match '^\d+') { [int]$matches[0] } else { 99999 }
        }
}

$results = Get-InboundDomainTcpRules

if ($OnlyCustom) {
    $results = $results | Where-Object { [string]::IsNullOrWhiteSpace($_.Group) }
}

$results | Format-Table -AutoSize
