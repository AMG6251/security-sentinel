// Writes the alerts, and their AI explanations if any, as a Markdown report.

const ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

export function markdownReport(alerts, { files = [], totals = {}, aiUsed = false } = {}) {
  const sorted = [...alerts].sort((a, b) => ORDER[a.severity] - ORDER[b.severity] || a.id.localeCompare(b.id));
  const lines = [
    '# Security Sentinel report',
    '',
    `Scanned ${files.map((f) => `\`${f}\``).join(', ') || 'live input'}: ${totals.lines ?? 0} lines, ${totals.events ?? 0} security events, ${alerts.length} alerts.`,
    aiUsed ? aiNote(alerts) : 'AI explanations were off for this run.',
    '',
  ];
  if (alerts.length === 0) {
    lines.push('No alerts.', '');
    return lines.join('\n');
  }
  lines.push('| Alert | Severity | Rule | Subject | Summary |', '| --- | --- | --- | --- | --- |');
  for (const alert of sorted) {
    lines.push(`| ${alert.id} | ${alert.severity} | ${alert.rule} | ${cell(alert.key)} | ${cell(alert.summary)} |`);
  }
  lines.push('');

  for (const alert of sorted) {
    lines.push(`## ${alert.id}: ${alert.title} (${alert.severity})`, '');
    lines.push(`${alert.summary}`, '');
    lines.push(`- **Rule:** \`${alert.rule}\``, `- **Subject:** ${cell(alert.key)}`, `- **Seen:** ${alert.firstSeen} to ${alert.lastSeen}`);
    if (alert.servers?.length) lines.push(`- **Servers:** ${alert.servers.join(', ')}`);
    lines.push('');
    const e = alert.ai?.explanation;
    if (e) {
      lines.push('### Explanation', '');
      lines.push(`**What happened.** ${e.whatHappened}`, '');
      lines.push(`**Likely cause.** ${e.likelyCause}`, '');
      lines.push(`**Could be harmless if.** ${e.harmlessExplanations}`, '');
      lines.push(`**Impact.** ${e.impact}`, '');
      lines.push(`**Severity (second opinion): ${e.severity}.** ${e.severityReason}`, '');
      lines.push(`**Suggested fix.** ${e.suggestedFix}`, '');
      if (e.nextSteps.length) lines.push('**Next steps:**', '', ...e.nextSteps.map((step, i) => `${i + 1}. ${step}`), '');
      if (e.suspiciousTextInEvidence) lines.push('> The evidence contains text that looks like instructions, which is itself a sign of an attack.', '');
      if (alert.ai.model) lines.push(`_Answered by \`${cell(alert.ai.model)}\`._`, '');
    } else if (alert.ai?.error) {
      lines.push(`_No explanation: ${alert.ai.error}_`, '');
    }
    lines.push('<details><summary>Evidence</summary>', '', '```json', JSON.stringify(alert.evidence, null, 2).replace(/`/g, "'"), '```', '', '</details>', '');
  }
  return lines.join('\n');
}

// Names the models that actually answered, which may not be the one asked for
// when a router chooses.
function aiNote(alerts) {
  const models = [...new Set(alerts.map((alert) => alert.ai?.model).filter(Boolean))];
  const by = models.length ? `by ${models.map((m) => `\`${cell(m)}\``).join(', ')}` : 'by an AI model';
  return `Explanations were written ${by} from each alert and its evidence. They are a second opinion: check them before acting on them.`;
}

// Keeps attacker-controlled text from breaking the table or adding Markdown.
function cell(value) {
  return String(value ?? '').replace(/[|`<>\r\n]/g, ' ').slice(0, 200);
}
