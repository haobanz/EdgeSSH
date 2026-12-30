import type { WorkspaceSession } from '../accounts/auth';
import { readRdpHost } from '../accounts/hosts';
import { hasValidWebSocketOrigin, jsonError } from '../http-security';
import type { Env } from '../types';
import { assertPublicTarget } from './security';
import { rdpTarget } from './rdp-target';

const HOST_ID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;

export async function rdpUpgrade(request: Request, env: Env, session: WorkspaceSession): Promise<Response> {
  if (request.method !== 'GET') return jsonError('Method not allowed', 405);
  if (request.headers.get('Upgrade')?.toLowerCase() !== 'websocket') return jsonError('WebSocket upgrade required', 426);
  if (!hasValidWebSocketOrigin(request)) return jsonError('WebSocket origin is not allowed', 403);
  const params = new URL(request.url).searchParams;
  const id = params.get('host') ?? '';
  const version = params.get('updatedAt') ?? '';
  if (request.headers.has('Sec-WebSocket-Protocol') || params.size !== 2 || !HOST_ID.test(id)
    || !/^[1-9]\d{0,15}$/.test(version) || !Number.isSafeInteger(Number(version))) {
    return jsonError('请选择已保存的 RDP 主机。', 400);
  }
  const { host, port } = await readRdpHost(env, session.account.id, id, Number(version));
  let addresses: string[];
  try {
    // 在解析后再次验证每个 IP。只把固定的数字地址交给 DO，避免连接时二次解析。
    addresses = (await assertPublicTarget(host)).map(address => rdpTarget(address, port).host);
  } catch { return jsonError('RDP 目标地址不可用。', 400); }
  if (session.expiresAt <= Date.now()) return jsonError('登录已过期。', 401);
  const stub = env.SSH_SESSIONS.get(env.SSH_SESSIONS.newUniqueId());
  return stub.fetch(new Request('https://session.internal/rdp', {
    headers: {
      Upgrade: 'websocket', 'x-account-id': session.account.id, 'x-rdp-address': addresses[0],
      'x-rdp-port': String(port), 'x-rdp-expiry': String(session.expiresAt),
    },
  }));
}
