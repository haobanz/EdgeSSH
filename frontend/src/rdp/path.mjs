// This adapter accepts only the selected host's RDCleanPath request. URLs do not select the TCP peer.
const check = (ok) => {
  if (!ok) throw new Error('PATH_INVALID');
};
export function join(...parts) {
  const result = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) {
    result.set(p, i);
    i += p.length;
  }
  return result;
}
const bytes = (...n) => Uint8Array.from(n);
function tlv(tag, body) {
  const n = body.length;
  check(n <= 65535);
  const length = n < 128 ? bytes(n) : n < 256 ? bytes(129, n) : bytes(130, n >> 8, n & 255);
  return join(bytes(tag), length, body);
}
function read(b, start, expected) {
  let i = start;
  const tag = b[i++];
  check(tag === expected && i < b.length);
  let n = b[i++];
  if (n >= 128) {
    const count = n & 127;
    check((count === 1 || count === 2) && i + count <= b.length && b[i] !== 0);
    n = b[i++];
    if (count === 2) n = 256 * n + b[i++];
    check(n >= 128);
  }
  check(i + n <= b.length);
  return { value: b.subarray(i, i + n), end: i + n };
}
function single(b, tag) {
  const r = read(b, 0, tag);
  check(r.end === b.length);
  return r.value;
}
export function getRequest(b, destination) {
  const seq = single(b, 0x30);
  let offset = 0;
  function field(number, tag) {
    const r = read(seq, offset, 0xa0 + number);
    offset = r.end;
    return single(r.value, tag);
  }
  const ver = field(0, 2);
  check(ver.length === 2 && ver[0] === 13 && ver[1] === 62);
  const dest = new TextDecoder('utf-8', { fatal: true }).decode(field(2, 12));
  check(dest === destination || dest === destination + ':3389');
  field(3, 12); // Nothing from proxy_auth goes on the wire.
  const req = field(6, 4);
  check(
    offset === seq.length &&
      req.length >= 19 &&
      req[0] === 3 &&
      req[1] === 0 &&
      req[5] === 224 &&
      req.length === req[2] * 256 + req[3],
  );
  return req;
}
export function checkConfirm(pdu) {
  check(
    pdu.length === 19 &&
      pdu[0] === 3 &&
      pdu[1] === 0 &&
      pdu[2] === 0 &&
      pdu[3] === 19 &&
      pdu[4] === 14 &&
      pdu[5] === 208,
  );
  check(pdu[11] === 2 && pdu[13] === 8 && pdu[14] === 0);
  const protocol = new DataView(pdu.buffer, pdu.byteOffset, pdu.length).getUint32(15, true);
  if (protocol !== 2 && protocol !== 8) throw Error('NLA_REQUIRED');
  return protocol;
}
export function response(confirm, cert, host) {
  checkConfirm(confirm);
  check(cert.length > 0);
  return tlv(
    48,
    join(
      tlv(160, tlv(2, bytes(13, 62))),
      tlv(166, tlv(4, confirm)),
      tlv(167, tlv(48, tlv(4, cert))),
      tlv(169, tlv(12, new TextEncoder().encode(host))),
    ),
  );
}
