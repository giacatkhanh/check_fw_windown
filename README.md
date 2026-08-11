
Script này parse output của `netsh` (không cần quyền admin) thành object có cấu trúc, lọc sẵn theo:
- `Enabled: Yes`
- `Direction: In`
- `Profiles` có chứa `Domain`
- `Protocol: TCP`

## Cách dùng

```powershell
# Xem toàn bộ rule khớp filter, sort theo LocalPort
.\Check-FirewallInbound.ps1

# Chỉ xem rule "lạ" — không thuộc nhóm mặc định Windows (đáng nghi nhất)
.\Check-FirewallInbound.ps1 -OnlyCustom
```

## Output mẫu

```
Name                                    Group                          LocalPort   RemotePort   Action
----                                    -----                          ---------   ----------   ------
OpenSSH SSH Server (sshd)               OpenSSH Server                 22          Any          Allow
Kerberos Key Distribution Center        Kerberos Key Distribution...   88          Any          Allow
Custom Block TCP                                                       389,636,... Any          Block
Custom TCP Allow                                                       8000-9000   Any          Allow
```

## Vì sao cột `Group` quan trọng

Rule mặc định của Windows Feature (AD DS, DNS, RPC, WinRM...) luôn có `Grouping` không rỗng. Rule do admin tự thêm tay (`netsh advfirewall firewall add rule ...` không kèm `group=`) thì `Grouping` để trống — đây là dấu hiệu đáng chú ý nhất để tìm port bị mở/chặn tùy tiện, dễ là điểm sơ hở trong cấu hình.

Chạy với `-OnlyCustom` để lọc thẳng ra các rule này.

