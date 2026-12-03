// Writes the sample logs. Run: npm.cmd run generate   (output is deterministic)
import { writeFileSync } from 'node:fs';
import { generateDay } from '../js/synth.js';

const header = (title) => [
  `# NEXUS//SENTINEL sign-in log · ${title}`,
  '# SYNTHETIC DATA: RFC 5737 addresses, example.test accounts. Format:',
  '# <ISO-8601 UTC time> <event> user=<email> src=<ipv4> [reason=|method=|policy=] [ua="..."]',
];

const small = generateDay({ seed: 1142, users: 80, sessions: [1, 3] });
writeFileSync(new URL('../data/sample-small.log', import.meta.url), [...header('sample day'), ...small].join('\n') + '\n');

const large = generateDay({ seed: 2026, users: 3500, sessions: [2, 5] });
writeFileSync(new URL('../data/sample-large.log', import.meta.url), [...header('large day'), ...large].join('\n') + '\n');

console.log(`sample-small.log: ${small.length} lines`);
console.log(`sample-large.log: ${large.length} lines`);
