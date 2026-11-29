import { execFile } from 'node:child_process';
import { lanAddress } from './config.js';

export const dnsIdentity = (mac,address) => `${mac}|${address}`;

export function parseLookup(output) {
  const ptr=output.match(/^[^\r\n \t]+\.(?:in-addr|ip6)\.arpa\.?\s+(?:name\s*=|(?:IN\s+)?PTR\s+)\s*([^\s]+)\s*$/im);
  const name=ptr?.[1] ?? output.match(/^Name:\s*([^\s]+)\s*$/im)?.[1];
  const hostname=name?.replace(/\.$/,'').toLowerCase();
  if (!hostname || hostname.length>253 || !hostname.split('.').every(label=>
    /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/i.test(label))) return '';
  return hostname;
}
export function lookup(address,resolver,stop) {
  if (!lanAddress(address) || (resolver && !lanAddress(resolver))) return Promise.resolve('');
  const signal=AbortSignal.any([stop,AbortSignal.timeout(2800)]);
  const args=['-type=PTR','-timeout=2','-retry=1',address,...(resolver?[resolver]:[])];
  return new Promise(resolve=>{
    try {
      execFile('nslookup',args,{signal,windowsHide:true,maxBuffer:16000,env:{...process.env,LC_ALL:'C'}},
        (_,stdout)=>resolve(parseLookup(stdout)));
    } catch {
      resolve('');
    }
  });
}
