import { readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { macPattern } from './config.js';

const registry=gunzipSync(readFileSync(new URL('./mac-vendors.tsv.gz',import.meta.url))).toString('utf8');
const vendors=new Map();
for (const line of registry.split('\n')) {
  if (!line || line.startsWith('#')) continue;
  const tab=line.indexOf('\t');
  vendors.set(line.slice(0,tab),line.slice(tab+1));
}

export function macVendor(mac) {
  if (!macPattern.test(mac)) return '';
  const address=mac.replaceAll(':','').toUpperCase();
  // Locally administered and multicast addresses do not reliably identify a manufacturer.
  if (address==='000000000000' || (Number.parseInt(address.slice(0,2),16)&3)!==0) return '';
  for (const length of [9,7,6]) {
    const vendor=vendors.get(address.slice(0,length));
    if (vendor!==undefined) return vendor;
  }
  return '';
}
