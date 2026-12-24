import type { ScaFinding } from '../types.js';

export interface ReviewComment {
  id: number;
  path: string;
  body?: string;
}

const MARKER = /<!-- guppy-sca:.*? -->/;

/**
 * Hidden tag that identifies which finding a comment reports. The visible text is
 * markdown-escaped, so it cannot be used for matching.
 */
export function scaMarker(finding: ScaFinding): string {
  const clean = (s: string) => s.replace(/[^\w@./+\-]/g, '_').replace(/-->/g, '__');
  const { name, version } = finding.package;
  return `<!-- guppy-sca:${clean(name)}@${clean(version)}:${clean(finding.vulnerability.id)} -->`;
}

/**
 * Splits findings and earlier Guppy comments into what to update, create and resolve.
 */
export function planScaComments<C extends ReviewComment>(existing: C[], findings: ScaFinding[]) {
  const update: Array<{ comment: C; finding: ScaFinding }> = [];
  const create: ScaFinding[] = [];
  const active = new Set<string>();

  for (const finding of findings) {
    const marker = scaMarker(finding);
    active.add(`${finding.file}\n${marker}`);
    const comment = existing.find(c => c.path === finding.file && c.body?.includes(marker));
    if (comment) update.push({ comment, finding });
    else create.push(finding);
  }

  const stale = existing.filter(c => {
    const marker = c.body?.match(MARKER)?.[0];
    return marker !== undefined && !active.has(`${c.path}\n${marker}`);
  });

  return { update, create, stale };
}
