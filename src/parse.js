// Turns one line of QuizArena output into a security event, or null.
//
// QuizArena writes one JSON line per security event, for example:
//   {"log":"security","time":"2026-11-05T15:58:52.258Z","type":"code_guessing","serverId":"server1","ip":"::ffff:10.0.0.7",...}
// Docker adds a prefix such as "server1-1  | ", so everything before the first "{" is ignored.

export const EVENT_TYPES = new Set([
  'origin_blocked',
  'too_many_connections',
  'connecting_too_fast',
  'rate_limited',
  'code_guessing',
]);

export function parseLine(line) {
  const start = line.indexOf('{');
  if (start === -1) return null;
  let data;
  try {
    data = JSON.parse(line.slice(start));
  } catch {
    return null;
  }
  if (!data || data.log !== 'security' || !EVENT_TYPES.has(data.type)) return null;
  const at = Date.parse(data.time);
  if (Number.isNaN(at)) return null;
  return { ...data, at, ip: normalizeIp(data.ip) };
}

// "::ffff:10.0.0.7" and "10.0.0.7" are the same IPv4 address.
export function normalizeIp(ip) {
  if (typeof ip !== 'string' || !ip) return 'unknown';
  return ip.startsWith('::ffff:') ? ip.slice(7) : ip;
}
