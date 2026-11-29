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

export function clientManufacturer(mac,reportedVendor) {
  if (!macPattern.test(mac)) return '';
  const addressType=Number.parseInt(mac.slice(0,2),16)&3;
  if (addressType===2) return 'Locally Created MAC';
  const vendor=reportedVendor?.trim();
  if (vendor) return vendor;
  const address=mac.replaceAll(':','').toUpperCase();
  if (address==='000000000000' || addressType!==0) return '';
  for (const length of [9,7,6]) {
    const registered=vendors.get(address.slice(0,length));
    if (registered!==undefined) return registered;
  }
  return '';
}
