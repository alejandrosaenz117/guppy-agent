/**
 * Finds the added line in one file's diff that introduces name@version, so that a
 * review comment can be attached to it (GitHub rejects lines outside the diff).
 * Falls back to the first added line when the pair cannot be matched.
 */
export function locatePackage(lines: string[], name: string, version: string): number | undefined {
  const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const hasName = new RegExp(`(^|[\\s"'/])${escape(name)}($|[\\s"'@:/(=,])`);
  const hasVersion = new RegExp(`(^|[^\\w.])${escape(version)}($|[^\\w.])`);

  let newLine = 0;
  let inHunk = false;
  let nameIndex: number | undefined;
  let firstAdded: number | undefined;
  let best: { line: number; distance: number } | undefined;

  lines.forEach((line, i) => {
    const hunk = line.match(/^@@ -\d+(?:,\d+)? \+(\d+)/);
    if (hunk) {
      newLine = Number(hunk[1]);
      inHunk = true;
      nameIndex = undefined;
      return;
    }
    if (!inHunk || !/^[+ ]/.test(line)) return;

    const content = line.slice(1);
    if (hasName.test(content)) nameIndex = i;
    if (line.startsWith('+')) {
      firstAdded ??= newLine;
      // The closest name above the version is the entry that owns it
      if (nameIndex !== undefined && hasVersion.test(content)) {
        const distance = i - nameIndex;
        if (!best || distance < best.distance) best = { line: newLine, distance };
      }
    }
    newLine++;
  });

  return best?.line ?? firstAdded;
}
