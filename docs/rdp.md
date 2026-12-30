# 浏览器远程桌面（实验功能）

在「主机总览」添加主机，连接协议选择 **RDP · 远程桌面**，填写名称、公网 IP 或域名、端口（默认 3389）和 Windows 用户名。用户名可用本地账号或 `DOMAIN\user`。保存后点 **桌面** 打开新标签页。

Windows 端使用已有的远程桌面服务，无需安装 EdgeSSH 代理。服务器须允许该账号远程登录，支持 NLA 和 TLS 1.2 或 1.3，且 Worker 能直连其 TCP 端口。此版本不走 SSH 跳板、Cloudflare Tunnel 或 RD Gateway。只有内网地址或不具备安全访问路径时，先保留现有的接入方式。**不要为了测试把 RDP 端口对全网开放。** [Cloudflare TCP 出站限制](https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/)

## 首次连接时核对证书

1. 在云厂商控制台等可信通道进入目标 Windows 服务器，用 PowerShell 执行下面的只读命令。它从 RDP 侦听器找到绑定的证书，显示证书原始数据的 SHA-256。Windows 管理器通常显示 SHA-1，无法直接比对。[微软的侦听器证书说明](https://learn.microsoft.com/en-us/troubleshoot/windows-server/remote/remote-desktop-listener-certificate-configurations)

```powershell
$listener = Get-CimInstance -Namespace root/cimv2/TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'"
$cert = Get-ChildItem 'Cert:\LocalMachine\Remote Desktop','Cert:\LocalMachine\My' -ErrorAction SilentlyContinue |
  Where-Object { $_.Thumbprint -eq $listener.SSLCertificateSHA1Hash } |
  Select-Object -First 1
if (-not $cert) { throw 'No matching listener certificate. Verify it with the server administrator.' }
$sha = [System.Security.Cryptography.SHA256]::Create()
try { [BitConverter]::ToString($sha.ComputeHash($cert.RawData)).Replace('-', ':') }
finally { $sha.Dispose() }
```

2. 对照页面的完整指纹。一致时勾选信任，选择分辨率，输入密码并连接。如果没有找到证书，或指纹不同，请停止连接并向管理员核实。
3. 此浏览器会按主机记录、地址和端口记住指纹。证书更换会阻止登录。确认管理员换证后，移除旧指纹，再独立核对新证书。探测和实际登录使用两个连接，正式连接会再次验证证书。
4. 点击桌面后使用键盘和鼠标。工具栏可发送 Ctrl + Alt + Del、全屏或断开连接。断开不会主动注销 Windows 用户。

## 连接与会话

- 站点原有登录仍然生效。RDP 主机信息随工作区加密保存，不保存 Windows 密码。浏览器经同源 WebSocket 和 Durable Object 连接已保存的主机。在浏览器内完成 TLS 证书验证和 CredSSP 登录。
- 每 20 秒发送一次心跳。登录凭据到期、网络中断、长时间挂起标签页或平台重启都可能导致连接关闭。重新验证后从主机列表打开桌面。[Cloudflare WebSocket 说明](https://developers.cloudflare.com/network/websockets/)
- 建议使用桌面版 Chromium。当前版本以画面、键盘和鼠标为主，未提供剪贴板、音频和磁盘重定向。企业域策略、特殊登录要求及真实 Windows 版本兼容性须按目标环境验证。
- 客户端使用 [IronRDP](https://github.com/Devolutions/IronRDP) 的 @devolutions/iron-remote-desktop-rdp 0.9.0，按 [Apache-2.0](../LICENSE) 使用。构建时将内嵌 Wasm 拆成同源资源，并在客户端模块内接入 EdgeSSH WebSocket 适配器。浏览器 TLS 模块的源码、构建和测试见 [rdp-tls](../rdp-tls/README.md)。

## 选择图形模式

- **经典位图**为默认选项。如果进入桌面后断开，可在重新连接时试用「现代图形（RDPGFX）」。
- **现代图形（RDPGFX）**会与服务器协商图形能力，保持 H.264 关闭。
- **流畅优先（H.264）**适合频繁滚动或拖动窗口。建议先用 1280 × 720。浏览器支持相应的 WebCodecs 解码配置时，客户端才向服务器提供 H.264（AVC420）选项。双方未选用 H.264 时仍可使用常规图形。若文字不够清晰或显示异常，可手动换回前两种模式。

选择模式不会更改 Windows 设置。页面不会自动重试 Windows 登录。

## 连接后画面闪退

如果仍然失败，请只反馈页面显示的诊断码。例子中，`DISPLAY_TLS_INPUT` 表示桌面建立后读取加密数据失败，`DISPLAY_RDP_GRAPHICS` 表示图形处理出错，`NLA_WIN_LOCKED` 表示 Windows 明确返回账号已锁定。看到账号锁定提示时请停止重试。诊断码不会包含用户名、地址、密码或服务器返回的原始错误文本。
