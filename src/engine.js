import { MULTI_VECTOR, RULES } from './rules.js';

const SEVERITY_ORDER = ['low', 'medium', 'high', 'critical'];
const MAX_EVIDENCE = 5;

// Runs every rule over a stream of security events, in time order. Each rule keeps
// a sliding window of matching events per key (usually an address). An alert is
// raised when a rule first matches, and raised again only if its severity goes up,
// so a long attack gives a few alerts, not thousands.
export class Sentinel {
  constructor({ rules = RULES, multiVector = MULTI_VECTOR } = {}) {
    this.rules = rules;
    this.multiVector = multiVector;
    this.windows = new Map(); // `${rule.id}|${key}` -> events in the window
    this.open = new Map(); // `${rule.id}|${key}` -> the current alert
    this.ruleHits = new Map(); // ip -> [{ ruleId, at }]
    this.sequence = 0;
  }

  // The latest state of every alert, including counts added after it was raised.
  alerts() {
    return [...this.open.values()]
      .sort((a, b) => a.id.localeCompare(b.id))
      .map((alert) => ({ ...alert, firstSeen: iso(alert.firstSeen), lastSeen: iso(alert.lastSeen) }));
  }

  // Returns the alerts this event raised or raised in severity.
  process(event) {
    const raised = [];
    for (const rule of this.rules) {
      if (!rule.types.includes(event.type)) continue;
      const key = rule.key(event);
      const slot = `${rule.id}|${key}`;
      const events = (this.windows.get(slot) ?? []).filter((e) => event.at - e.at <= rule.windowMs);
      events.push(event);
      this.windows.set(slot, events);

      const facts = describe(events, key, rule);
      if (rule.threshold && facts.count < rule.threshold) continue;
      if (rule.minDistinct && facts.distinct < rule.minDistinct) continue;

      const alert = this.raise(rule, slot, key, facts, events, event.at);
      if (alert) {
        raised.push(alert);
        if (key !== 'all addresses') this.noteRuleHit(event.ip, rule.id, event.at, raised);
      }
    }
    return raised;
  }

  raise(rule, slot, key, facts, events, now) {
    const severity = rule.severity(facts);
    const previous = this.open.get(slot);
    const stillOpen = previous && now - previous.lastSeen <= rule.windowMs;
    if (stillOpen && rank(severity) <= rank(previous.severity)) {
      Object.assign(previous, {
        lastSeen: now,
        count: facts.count,
        summary: rule.summary(facts),
        servers: serversOf(events, previous.servers),
        evidence: events.slice(-MAX_EVIDENCE).map(strip),
      });
      return null;
    }
    const alert = {
      id: stillOpen ? previous.id : `A${String((this.sequence += 1)).padStart(4, '0')}`,
      rule: rule.id,
      title: rule.title,
      severity,
      key,
      firstSeen: stillOpen ? previous.firstSeen : events[0].at,
      lastSeen: now,
      count: facts.count,
      summary: rule.summary(facts),
      servers: serversOf(events, stillOpen ? previous.servers : []),
      evidence: events.slice(-MAX_EVIDENCE).map(strip),
      escalated: Boolean(stillOpen),
      previousSeverity: stillOpen ? previous.severity : null,
    };
    this.open.set(slot, alert);
    return { ...alert, time: iso(now), firstSeen: iso(alert.firstSeen), lastSeen: iso(now) };
  }

  // The servers behind every other open alert about this address.
  serversFor(ip) {
    const alerts = [...this.open.values()].filter((alert) => alert.key === ip && alert.rule !== this.multiVector.id);
    return serversOf([], alerts.flatMap((alert) => alert.servers));
  }

  noteRuleHit(ip, ruleId, at, raised) {
    const rule = this.multiVector;
    const hits = (this.ruleHits.get(ip) ?? []).filter((hit) => at - hit.at <= rule.windowMs);
    hits.push({ ruleId, at });
    this.ruleHits.set(ip, hits);
    const rules = [...new Set(hits.map((hit) => hit.ruleId))];
    if (rules.length < rule.minRules) return;
    const slot = `${rule.id}|${ip}`;
    const previous = this.open.get(slot);
    if (previous && at - previous.lastSeen <= rule.windowMs) {
      Object.assign(previous, {
        servers: this.serversFor(ip),
        lastSeen: at,
        count: hits.length,
        summary: rule.summary({ key: ip, rules }),
        evidence: rules.map((id) => ({ rule: id })),
      });
      return;
    }
    const alert = {
      id: `A${String((this.sequence += 1)).padStart(4, '0')}`,
      rule: rule.id,
      title: rule.title,
      severity: rule.severity(),
      key: ip,
      firstSeen: hits[0].at,
      lastSeen: at,
      count: hits.length,
      summary: rule.summary({ key: ip, rules }),
      servers: this.serversFor(ip),
      evidence: rules.map((id) => ({ rule: id })),
      escalated: false,
    };
    this.open.set(slot, alert);
    raised.push({ ...alert, time: iso(at), firstSeen: iso(alert.firstSeen), lastSeen: iso(at) });
  }
}

// Scans a whole list of events and returns every alert raised.
export function scan(events) {
  const sentinel = new Sentinel();
  return [...events].sort((a, b) => a.at - b.at).flatMap((event) => sentinel.process(event));
}

// Every server that reported any event for this alert, including ones that have
// since left the time window.
function serversOf(events, earlier = []) {
  return [...new Set([...earlier, ...events.map((e) => e.serverId).filter(Boolean)])].sort();
}

function describe(events, key, rule) {
  return {
    key,
    events,
    count: events.length,
    distinct: rule.distinct ? new Set(events.map(rule.distinct)).size : undefined,
    types: [...new Set(events.map((e) => e.type))],
  };
}

function strip({ at, log, ...rest }) {
  return rest;
}

function rank(severity) {
  return SEVERITY_ORDER.indexOf(severity);
}

function iso(ms) {
  return new Date(ms).toISOString();
}
