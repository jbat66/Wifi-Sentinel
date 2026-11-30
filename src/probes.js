import http from 'node:http';
import https from 'node:https';
import { connect } from 'node:net';
import { execFile } from 'node:child_process';
import { performance } from 'node:perf_hooks';

export function parsePing(stdout, windows = false) {
  const rtts = [...stdout.matchAll(/time([=<])\s*([\d.]+)\s*ms/gi)].map(match =>
    match[1]==='<' ? Number(match[2])/2 : Number(match[2]));
  let lost = Number(stdout.match(windows ? /\((\d+)% loss\)/i : /([\d.]+)% packet loss/i)?.[1]);
  if (!Number.isFinite(lost)) return undefined;
  // Windows can count ICMP error packets from an intermediate hop as received.
  const sent=Number(stdout.match(/\bSent\s*=\s*(\d+)/i)?.[1]);
  if (windows && sent>0 && /unreachable|general failure|TTL expired/i.test(stdout)) {
    lost=Math.max(lost,Math.round(10000*(sent-rtts.length)/sent)/100);
  }
  const mean=rtts.length ? rtts.reduce((a,b)=>a+b,0)/rtts.length : undefined;
  const variation=rtts.length>1 ? Math.sqrt(rtts.reduce((a,b)=>a+(b-mean)**2,0)/rtts.length) : undefined;
  return {success:lost<100 ? 1 : 0,loss:lost,latency:mean,variation};
}
export function pingResult(error,stdout='',stderr='',windows=false) {
  const output=`${stdout}\n${stderr}`;
  const values=parsePing(stdout,windows);
  const unreachable=/destination.*unreachable|time to live exceeded|TTL expired/i.test(output);
  if (values) return {values,detail:values.success?'ICMP replies received':unreachable?'Destination unreachable':'No ICMP replies received'};
  if (error?.code==='ENOENT') return {values:{},detail:'Ping executable unavailable'};
  if (/operation not permitted|permission denied|cap_net_raw/i.test(output) || ['EACCES','EPERM'].includes(error?.code)) {
    return {values:{},detail:'Container could not open an ICMP socket (permission denied)'};
  }
  if (/network is unreachable|no route to host|unable to contact IP driver/i.test(output)) {
    return {values:{},detail:'Local network or route to the target is unavailable'};
  }
  if (error?.code==='ABORT_ERR') return {values:{},detail:'Ping timed out before reporting a result'};
  return {values:{},detail:'Ping did not report a usable result'};
}
const elapsed = started => Math.round((performance.now()-started)*10)/10;
const failed = detail => ({values:{success:0},detail});
export const probeMonitored = target => target.enabled && !target.suspended;

export function probe(target, stop) {
  const signal=AbortSignal.any([stop,AbortSignal.timeout(target.method==='icmp'?6000:4300)]);
  const started=performance.now();
  if (target.method==='icmp') {
    const windows=process.platform==='win32';
    const args=windows?['-n','3','-w','900',target.host]:['-n','-c','3','-W','1','-w','4',target.host];
    return new Promise(resolve => {
      try {
        execFile('ping',args,{signal,windowsHide:true,env:{...process.env,LC_ALL:'C'},maxBuffer:32000},
          (error,stdout,stderr)=>resolve(pingResult(error,stdout,stderr,windows)));
      } catch(error) {
        resolve(pingResult(error,'','',windows));
      }
    });
  }
  if (target.method==='http' || target.method==='https') {
    const client=target.method==='http'?http:https;
    return new Promise(resolve => {
      const request=client.request({host:target.host,port:target.port,path:target.path,
        method:'GET',signal,agent:false,headers:{'User-Agent':'WiFi-Sentinel','Connection':'close'}}, response => {
        const status=response.statusCode;
        const detail=`HTTP ${status}`;
        const result={values:{success:status>=200 && status<400?1:0,latency:elapsed(started)},detail};
        resolve(result);
        response.destroy();
      });
      request.once('error',error=>resolve(failed(error.code==='ABORT_ERR'?'HTTP probe timed out':`HTTP probe failed (${error.code ?? 'connection error'})`)));
      request.end();
    });
  }
  return new Promise(resolve => {
    const socket=connect({host:target.host,port:target.port,signal});
    const finish=result=>{ resolve(result); socket.destroy(); };
    socket.once('error',error=>finish(failed(error.code==='ABORT_ERR'?'Connection timed out':`Connection failed (${error.code ?? 'network error'})`)));
    socket.once('connect',()=>{
      if (target.method==='tcp') finish({values:{success:1,latency:elapsed(started)},detail:'TCP connection accepted'});
      else {
        socket.write(`DESCRIBE rtsp://${target.host}:${target.port}${target.path} RTSP/1.0\r\nCSeq: 1\r\nAccept: application/sdp\r\n\r\n`);
        let head='';
        socket.setEncoding('utf8').on('data',chunk=>{
          head+=chunk;
          const status=Number(head.match(/^RTSP\/[\d.]+ (\d{3})/)?.[1]);
          if (status) finish({values:{success:status>=200 && status<300?1:0,latency:elapsed(started)},
            detail:status===401?'RTSP reached, stream requires authentication':`RTSP ${status}`});
          else if (head.length>1500) finish(failed('Unexpected RTSP response'));
        });
        socket.once('end',()=>finish(failed('RTSP connection closed without a response')));
      }
    });
  });
}
