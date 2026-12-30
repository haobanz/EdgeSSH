// No server-controlled error text, backtrace, username, URL or byte dump enters the UI.
const stages = {
  HOSTS: '读取主机',
  LOAD: '加载桌面组件',
  PROBE: '读取证书',
  WS: '连接中继',
  X224: '协商远程桌面',
  TLS: '验证加密连接',
  NLA: 'Windows 身份验证',
  SETUP: '建立桌面会话',
  DISPLAY: '显示远程桌面',
};

const messages = {
  TLS_CERT_INVALID: '证书无效或已过期，请检查服务器证书和本机时间。',
  TLS_CERT_REJECTED: '连接时服务器证书发生变化，已阻止登录。请重新核对指纹。',
  PROOF: '服务器证书验证失败，已阻止登录。',
  TLS_RECORD: '收到无效的 TLS 数据记录。',
  TLS_INPUT: '桌面加密数据读取失败。',
  TLS_PACKET: 'TLS 握手或加密记录校验失败，连接已停止。',
  TLS_READ: '桌面加密数据流意外结束。',
  TLS_WRITE: '无法写入加密连接。',
  TLS_INTERNAL: '加密组件无法继续处理数据。',
  NLA_REQUIRED: '服务器未协商兼容的网络级别身份验证（NLA）。',
  TIMEOUT: '当前步骤超时，请检查网络和服务器状态。',
  NETWORK: '浏览器与中继的连接失败，请检查站点登录状态和网络。',
  TCP_FAILED: '中继连接远程桌面服务失败，请核对端口和服务状态。',
  HEARTBEAT: '未收到心跳响应，连接已中断。',
  EXPIRED: '站点登录已过期，请返回主机列表重新验证。',
  REMOTE_CLOSED: '对端已关闭连接。如已看到桌面，请核对 Windows 会话和网络状态。',
  THROTTLE: '桌面连接发送积压过多，已停止传输。',
  PROTOCOL: '桌面连接收到意外的数据格式。',
  PATH_INVALID: '无法解析远程桌面协商信息。',
  RDP_INIT: '无法加载 RDP 组件，请刷新页面并检查浏览器的 WebAssembly 支持。',
  RDP_CONNECT_1: 'Windows 报告密码错误。请核实后再连接。',
  RDP_CONNECT_2: 'Windows 登录失败，请核对用户名、域和密码。',
  RDP_CONNECT_3: 'Windows 拒绝访问，请检查账号和远程登录权限。',
  RDP_CONNECT_4: '远程桌面客户端与中继协商失败。',
  RDP_CONNECT_5: '远程桌面客户端无法建立中继连接。',
  RDP_CONNECT_6: 'RDP 协议协商失败，请检查服务器的 NLA 和 TLS 设置。',
  RDP_CERT_PARSE: '远程桌面客户端无法解析服务器证书。',
  RDP_NLA: 'Windows 网络级别身份验证未完成，请核对登录格式或域策略。',
  RDP_CREDSSP: '无法解析服务器返回的 CredSSP 身份验证消息。',
  RDP_LICENSE: '远程桌面许可协商失败，请管理员检查 Windows 许可配置。',
  RDP_REDIRECT: '服务器要求重定向到另一台主机。此客户端仅连接已保存的目标。',
  RDP_REACTIVATE: 'Windows 切换桌面时无法恢复会话，请尝试切换图形模式。',
  RDP_CANVAS: '浏览器无法初始化桌面画布，请降低分辨率或更换浏览器。',
  RDP_GRAPHICS: '远程画面解码失败，请尝试切换图形模式。',
  RDP_FRAME: '读取远程桌面数据帧失败，请检查网络或切换图形模式。',
  RDP_STREAM: '远程桌面会话已建立，随后数据流发生错误。可尝试切换图形模式。',
  RDP_INPUT: '浏览器无法初始化桌面输入，请更新浏览器后重试。',
  RDP_CONNECT: '客户端未能完成远程桌面连接。',
  WIN_LOCKED: 'Windows 账号已锁定，请停止重试并联系管理员。',
  WIN_DISABLED: 'Windows 账号已禁用，请联系管理员。',
  WIN_EXPIRED: 'Windows 账号已过期，请联系管理员。',
  WIN_PASSWORD_EXPIRED: 'Windows 密码已过期，请先通过可信渠道更改密码。',
  WIN_PASSWORD_CHANGE: 'Windows 要求先更改密码，请先通过可信渠道完成更改。',
  WIN_USER: 'Windows 未找到此账号，请核对用户名和域。',
  WIN_POLICY: 'Windows 账号受到登录策略限制，请联系管理员。',
  WIN_LOGON_RIGHT: 'Windows 未授予该账号所需的登录权限，请联系管理员。',
  WIN_TIME: 'Windows 报告时间不同步，请核对系统时间和域时间。',
  WIN_DOMAIN: 'Windows 无可用的登录服务器，请管理员检查域连接。',
  WASM: '无法加载 TLS 组件，请刷新页面并检查浏览器的 WebAssembly 支持。',
  STORAGE: '浏览器禁止存储证书指纹，请允许本站使用本地存储后重试。',
  HOST: '未找到这台 RDP 主机，请返回主机列表重新选择。',
  UNEXPECTED: '当前步骤意外中断，请反馈下方诊断码。',
};

const windows = {
  c000006a: 'RDP_CONNECT_1',
  c000006d: 'RDP_CONNECT_2',
  c0000022: 'RDP_CONNECT_3',
  '8009030c': 'RDP_CONNECT_2',
  c0000064: 'WIN_USER',
  c0000234: 'WIN_LOCKED',
  c0000072: 'WIN_DISABLED',
  c0000193: 'WIN_EXPIRED',
  c0000071: 'WIN_PASSWORD_EXPIRED',
  c0000224: 'WIN_PASSWORD_CHANGE',
  c000006e: 'WIN_POLICY',
  c000015b: 'WIN_LOGON_RIGHT',
  c0000155: 'WIN_LOGON_RIGHT',
  c0000133: 'WIN_TIME',
  c000005e: 'WIN_DOMAIN',
};

export function classifyIronError(error, stage = 'CONNECT') {
  if (stage === 'INIT') return 'RDP_INIT';
  let kind,
    detail = '';
  try {
    kind = error?.kind?.();
    const trace = error?.backtrace?.();
    if (typeof trace === 'string') detail = trace.slice(0, 4096);
  } catch {
    /* An interrupted Wasm module can no longer provide error metadata. */
  }
  if (stage === 'CONNECT') {
    const status = /status is (?:STATUS_[A-Z_]+ \[|NSTATUS code )0x([a-f0-9]{8})\b/i.exec(detail);
    if (status && windows[status[1].toLowerCase()]) return windows[status[1].toLowerCase()];
    if (Number.isInteger(kind) && kind >= 1 && kind <= 6) return 'RDP_CONNECT_' + kind;
    if (/x509 certificate|subject public key BIT STRING|server cert chain missing/i.test(detail))
      return 'RDP_CERT_PARSE';
    if (/TsRequest.*invalid integer len/i.test(detail)) return 'RDP_CREDSSP';
    if (/CredSSP|TsRequest|EarlyUserAuthResult|NTLM|SPNEGO|Kerberos/i.test(detail)) return 'RDP_NLA';
    if (/licens(e|ing)/i.test(detail)) return 'RDP_LICENSE';
    if (/RDCleanPath|X224/i.test(detail)) return 'RDP_CONNECT_4';
  }
  if (/server redirection/i.test(detail)) return 'RDP_REDIRECT';
  if (/invalid static channel chunk size|reactivation|deactivate all/i.test(detail))
    return 'RDP_REACTIVATE';
  if (/canvas initialization|framebuffer|desktop (width|height) is zero/i.test(detail))
    return 'RDP_CANVAS';
  if (
    /bitmap|graphics|RDPGFX|RemoteFX|codec|pointer PNG|surface command|fast.?path update/i.test(detail)
  )
    return 'RDP_GRAPHICS';
  if (/read frame/i.test(detail)) return 'RDP_FRAME';
  return stage === 'STREAM' ? 'RDP_STREAM' : 'RDP_CONNECT';
}

export function relayError(reason) {
  switch (reason) {
    case 'Session expired':
      return 'EXPIRED';
    case 'Timeout':
      return 'TIMEOUT';
    case 'NLA required':
      return 'NLA_REQUIRED';
    case 'RDP connection failed':
      return 'TCP_FAILED';
    case 'Bad TLS record':
      return 'TLS_RECORD';
    case 'Bad RDP response':
    case 'Bad RDP request':
      return 'PATH_INVALID';
    case 'Invalid frame':
      return 'PROTOCOL';
    default:
      return 'REMOTE_CLOSED';
  }
}

export function describeError(stage, code) {
  const step = Object.hasOwn(stages, stage) ? stage : 'UNKNOWN';
  const id = typeof code === 'string' && Object.hasOwn(messages, code) ? code : 'UNEXPECTED';
  return (stages[step] ?? '远程桌面') + ' · ' + messages[id] + '\n诊断码 ' + step + '_' + id;
}
