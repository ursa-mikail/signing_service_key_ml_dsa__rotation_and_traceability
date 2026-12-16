// Generates docs/QUESTIONS.md from frontend/src/questions.js, so the README, the document and the in-app page never disagree.
import { AREAS, ALL, COUNTS, BIG } from '../frontend/src/questions.js';
import { writeFileSync } from 'node:fs';
const W = { yes: '✅ Covered', partial: '🟡 Partly covered', no: '⬜ Not covered' };
let o = `# Questions & answers: is the ML-DSA signing service well covered?\n\n> Generated from \`frontend/src/questions.js\` (run \`node scripts/gen-questions-md.mjs\`). The same text is in the app under **Questions & answers**.\n\n**${ALL.length} questions: ${COUNTS.yes} covered, ${COUNTS.partial} partly covered, ${COUNTS.no} not covered.** The "not covered" rows are what you must close elsewhere before production.\n\n## The five big questions\n\n`;
for (const b of BIG) {
  o += `### ${b.q}\n\n`;
  if (b.a) o += b.a + '\n\n';
  if (b.steps) o += b.steps.map(([t, d], i) => `${i + 1}. **${t}.** ${d}`).join('\n') + '\n\n';
  if (b.emergency) o += `*${b.emergency}*\n\n`;
}
o += '## All questions\n\n';
for (const a of AREAS) {
  o += `### ${a.title}\n\n| Question | Status | Answer |\n|---|---|---|\n`;
  for (const i of a.items) o += `| ${i.q} | ${W[i.status]} | ${i.a.replace(/\|/g, '/')} |\n`;
  o += '\n';
}
writeFileSync(new URL('../docs/QUESTIONS.md', import.meta.url), o);
console.log('wrote docs/QUESTIONS.md', ALL.length, 'questions');
