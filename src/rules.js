// The detection rules. Each one watches QuizArena's security events and raises an
// alert when a pattern looks like an attack rather than a player making a mistake.
//
// QuizArena already blocks each request it refuses. These rules answer a different
// question: is someone attacking on purpose, and are they keeping at it?
//
// Severity levels: low, medium, high, critical.

const MINUTE = 60 * 1000;

export const RULES = [
  {
    id: 'code-guessing',
    title: 'Game code guessing',
    // QuizArena logs code_guessing when one connection gets 10 wrong codes in a row.
    // A person mistyping a code rarely gets that far. Doing it again after being
    // disconnected means they're reconnecting to keep guessing.
    types: ['code_guessing'],
    windowMs: 10 * MINUTE,
    key: (event) => event.ip,
    severity: ({ count }) => (count >= 3 ? 'high' : 'medium'),
    summary: ({ count, key }) =>
      count >= 3
        ? `${key} was disconnected ${count} times for guessing game codes, and reconnected each time to keep going.`
        : `${key} tried 10 wrong game codes on one connection and was disconnected.`,
  },
  {
    id: 'distributed-guessing',
    title: 'Code guessing from several addresses',
    // Spreading the guessing over several addresses gets around limits per address.
    types: ['code_guessing'],
    windowMs: 10 * MINUTE,
    key: () => 'all addresses',
    distinct: (event) => event.ip,
    minDistinct: 3,
    severity: ({ distinct }) => (distinct >= 10 ? 'critical' : 'high'),
    summary: ({ distinct, count }) =>
      `${distinct} different addresses were each disconnected for guessing game codes (${count} times in total) within 10 minutes.`,
  },
  {
    id: 'connection-flood',
    title: 'Connection flood',
    // Real players hold one or two connections. Hitting the limit of 20 open or 120 new a minute is deliberate or a broken client.
    types: ['too_many_connections', 'connecting_too_fast'],
    windowMs: 5 * MINUTE,
    key: (event) => event.ip,
    severity: ({ count }) => (count >= 5 ? 'high' : 'medium'),
    // Each line reports how many connections were refused since the last line.
    summary: ({ key, types, events }) =>
      `${key} had ${plural(events.reduce((sum, e) => sum + (e.refused ?? 1), 0), 'connection')} refused (${types.join(', ')}) within 5 minutes.`,
  },
  {
    id: 'request-flood',
    title: 'Request flood',
    // QuizArena logs rate_limited on the first refused request and then every 50th, so
    // one line can be a double-click, but three or more mean sustained flooding.
    types: ['rate_limited'],
    windowMs: 5 * MINUTE,
    key: (event) => event.ip,
    threshold: 3,
    severity: ({ count }) => (count >= 10 ? 'high' : 'medium'),
    summary: ({ count, key, events }) =>
      `${key} was rate limited ${count} times within 5 minutes, on ${list(events.map((e) => e.event))}.`,
  },
  {
    id: 'cross-site',
    title: 'Connections from another website',
    // A browser only sends another site's origin if a page on that site tried to connect.
    types: ['origin_blocked'],
    windowMs: 60 * MINUTE,
    key: (event) => event.origin ?? 'unknown origin',
    severity: ({ count }) => (count >= 20 ? 'high' : 'medium'),
    summary: ({ count, key, events }) =>
      `A page on ${key} tried to open a game connection ${plural(count, 'time')}, from ${plural(new Set(events.map((e) => e.ip)).size, 'address', 'addresses')}.`,
  },
];

// Not a rule over events, but over alerts: one address setting off several
// different rules is running more than one kind of attack.
export const MULTI_VECTOR = {
  id: 'multi-vector',
  title: 'One address, several kinds of attack',
  windowMs: 30 * MINUTE,
  minRules: 3,
  severity: () => 'critical',
  summary: ({ key, rules }) => `${key} set off ${rules.length} different rules within 30 minutes: ${list(rules)}.`,
};

function plural(n, one, many = `${one}s`) {
  return `${n} ${n === 1 ? one : many}`;
}

function list(values) {
  return [...new Set(values)].join(', ');
}
