import { createHash } from 'node:crypto';
import { closeSync, fstatSync, openSync, readSync } from 'node:fs';
import { inventory } from './bom.mjs';
import { compare } from './diff.mjs';
import { evaluate } from './policy.mjs';

const sha = data => createHash('sha256').update(data).digest('hex');

function snapshot(path) {
  const fd = openSync(path, 'r');
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > 16 * 1024 * 1024) throw Error();
    const bytes = Buffer.alloc(stat.size);
    for (let pos = 0; pos < bytes.length;) {
      const n = readSync(fd, bytes, pos, bytes.length - pos, pos);
      if (!n) throw Error();
      pos += n;
    }
    if (fstatSync(fd).size !== bytes.length) throw Error();
    const doc = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    return { documentSha256: sha(bytes), rows: inventory(doc) };
  } finally {
    closeSync(fd);
  }
}

function report(snapshots) {
  const components = new Map();
  const releases = snapshots.map(({documentSha256, rows}, index) => {
    const slot = index === snapshots.length - 1 ? 'current' : 'previous';
    const occurrences = rows.map(({type, group, name, version}, ordinal) => {
      const component = sha(JSON.stringify([type, group, name, version]));
      components.set(component, {id: component, type, group, name, version});
      return {ordinal, component};
    });
    return {slot, documentSha256, policy: evaluate(rows), occurrences};
  });
  const diff = snapshots.length === 2 ? compare(snapshots[0].rows, snapshots[1].rows) : null;
  return {schema: 'atlas.inventory.v1', releases, components: [...components.values()], diff};
}

const args = process.argv.slice(2);
if (args.length === 1 && args[0] === '--help') {
  console.log('node scripts/atlas/atlas.mjs [previous.cdx.json] current.cdx.json');
} else if (![1, 2].includes(args.length) || args.some(p => /^[-]|^[/\\]{2}|^[a-z]+:\/\//i.test(p))) {
  console.error('Expected one or two local SBOM files. See --help.');
  process.exitCode = 2;
} else {
  try {
    const result = report(args.map(snapshot));
    console.log(JSON.stringify(result, null, 2));
    if (!result.releases.at(-1).policy.pass) process.exitCode = 1;
  } catch {
    console.error('Unable to read inventory. Check local CycloneDX JSON, component fields and 16 MiB limit.');
    process.exitCode = 2;
  }
}
