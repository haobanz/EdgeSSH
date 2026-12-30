import { APIError } from '../accounts/http';
import { isValidHost } from '../types';
import { isPrivateAddress, toSocketHostname } from './security';

export function rdpTarget(input: unknown, port: unknown): { host: string; port: number } {
  if (typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65535 || port === 25) {
    throw new APIError('请检查 RDP 端口。');
  }
  const invalid = new APIError('请使用公网 IP 地址或域名。');
  if (typeof input !== 'string') throw invalid;
  let host = input.trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']') && host.includes(':')) host = host.slice(1, -1);
  if (!/^[a-z0-9.:-]{1,253}$/.test(host) || !isValidHost(host)) throw invalid;
  let canonical: string;
  try {
    canonical = new URL(`http://${toSocketHostname(host)}`).hostname.replace(/^\[|\]$/g, '');
  } catch { throw invalid; }
  if (host.includes(':')) {
    // 仅允许全球单播，排除 IPv4 映射、转换和隧道地址。
    if (!/^[23][0-9a-f]{3}:/.test(canonical) || /^(2002:|2001:0:|2001::|3fff:)/.test(canonical)) throw invalid;
  } else if (!host.includes('.') || canonical !== host) {
    // 拒绝解析器会自动改写的非标准 IPv4 表示。
    throw invalid;
  }
  if (isPrivateAddress(canonical)) throw invalid;
  return { host: canonical, port };
}
