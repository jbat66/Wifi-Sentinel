import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';

// Pass a directory containing the four CSV exports from the IEEE public registry.
const input=process.argv[2];
if (!input) throw new Error('Usage: node scripts/update-mac-vendors.mjs <directory containing the IEEE CSV files>');

const registries=[
  ['IAB','iab.csv',9],
  ['MA-L','oui.csv',6],
  ['MA-M','mam.csv',7],
  ['MA-S','oui36.csv',9],
];
const vendors=new Map();
for (const [registry,file,width] of registries) {
  let count=0;
  const lines=readFileSync(join(input,file),'utf8').split(/\r?\n/);
  for (const line of lines.slice(1)) {
    if (!line) continue;
    // Only retain the assignment and organization. Quoted names can contain commas and quotes.
    const entry=/^([^,]+),([A-F0-9]+),(?:"((?:[^"]|"")*)"|([^,]*)),/.exec(line);
    if (!entry || entry[1]!==registry || entry[2].length!==width) throw new Error('Invalid row in '+file);
    const name=(entry[3]?.replaceAll('""','"') ?? entry[4]).replace(/[\t\r\n]/g,' ').trim();
    vendors.set(entry[2],/^(private|ieee registration authority)$/i.test(name)?'':name);
    count++;
  }
  if (count<1000) throw new Error('Incomplete registry: '+file);
}

const header='# IEEE Registration Authority public MA-L, MA-M, MA-S and IAB assignments\n'+
  '# https://standards.ieee.org/products-programs/regauth/\n';
const rows=[...vendors.keys()].sort().map(prefix=>prefix+'\t'+vendors.get(prefix)+'\n').join('');
writeFileSync(new URL('../src/mac-vendors.tsv.gz',import.meta.url),gzipSync(header+rows,{level:9}));
console.log('Bundled '+vendors.size+' IEEE prefixes.');
