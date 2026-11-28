export const demoDevices = [
  {mac:'02:00:00:00:00:11',name:'Workshop printer',type:'3D printer',location:'Workshop',priority:'High',notes:''},
  {mac:'02:00:00:00:00:12',name:'Porch camera',type:'Camera',location:'Porch',priority:'High',notes:''},
  {mac:'02:00:00:00:00:13',name:'Garage sensor',type:'IoT',location:'Garage',priority:'Normal',notes:''},
  {mac:'02:00:00:00:00:14',name:'Laptop',type:'Computer',location:'Office',priority:'Normal',notes:''},
];
const aps={main:'DEMO-MAIN',bedroom:'DEMO-MESH'};
export function demoFrame(ts, groups) {
  const swing=Math.sin(ts/190);
  const turbulent=(Math.floor(ts/60)%31)>=24;
  const c24=32+10*swing+(turbulent?49:0);
  const samples=[];
  const add=(kind,subject,ap,band,values,meta={})=>samples.push({kind,subject,ap,band,values,ts,
    meta:{source:'Simulation',apName:ap===aps.main?'Living Room':ap===aps.bedroom?'Bedroom':undefined,...meta}});
  if (groups.includes('radio')) {
    add('radio','wl0',aps.main,'2.4 GHz',{busy:c24,channel:7,width:20,up:1,noise:-93,clients:2,
      retry:turbulent?.32:.04,txMbps:.55,rxMbps:.18,txAirtime:14,obss:Math.max(0,c24-35),rxError:turbulent?1.1:.06});
    add('radio','wl1',aps.main,'5 GHz',{busy:17+6*swing,channel:40,width:160,up:1,noise:-90,clients:1,
      retry:.02,txMbps:2.7,rxMbps:.48,txAirtime:8,obss:4,rxError:.02});
  }
  if (groups.includes('client')) for (const [i,d] of demoDevices.entries()) {
    const band=i===3?'5 GHz':'2.4 GHz',ap=i===2?aps.bedroom:aps.main;
    const rssi=[-53,-72,-66,-44][i]+3*swing;
    add('client',d.mac,ap,band,{rssi,snr:rssi+93,txRate:i===3?920:72,rxRate:i===3?780:54,
      retry:i<2 && turbulent?.37:.04,rxError:i<2 && turbulent?.5:0,txMbps:.25+i*.31,rxMbps:.1*(i+1),
      age:(ts%40000)+600,width:i===3?80:20},{name:d.name,lastSeen:ts,ip:`192.168.1.${51+i}`,iface:i===3?'wl1.1':'wl0.1'});
  }
  if (groups.includes('system')) add('system','router',aps.main,'',{cpu:18+6*swing+(turbulent?12:0),
    memory:46+2*swing,memAvailable:518,load1:.3,uptime:ts%400000,temperature:64+swing});
  if (groups.includes('mesh')) {
    add('mesh',aps.bedroom,aps.bedroom,'',{clients:1},{nodeIp:'192.168.1.3',observed:true,backhaul:'Ethernet'});
    add('mesh',`${aps.bedroom} / BH`,aps.bedroom,'Ethernet',{txMbps:.011+.003*swing,rxMbps:.026+.004*swing},{iface:'BH',backhaul:'Ethernet'});
    add('mesh',`${aps.bedroom} / wl0.2`,aps.bedroom,'2.4 GHz',{txMbps:.024+.004*swing,rxMbps:.009+.002*swing},{iface:'wl0.2'});
  }
  if (groups.includes('probe')) {
    add('probe','Wired gateway','','',{latency:2+swing*.5,loss:0,success:1,variation:.2},{method:'icmp',group:'wired',detail:'ICMP replies received'});
    add('probe','Porch camera','','',{latency:turbulent?120+swing*12:8+swing*2,loss:turbulent?33.3:0,success:1,
      variation:turbulent?25:1},{method:'icmp',group:'wireless',mac:demoDevices[1].mac,detail:'ICMP replies received'});
  }
  return samples;
}
export function seedDemo(store, config, now) {
  if (store.recent('radio').length) return;
  for (const d of demoDevices) store.addDevice(d);
  const last=Math.floor(now/30)*30;
  const samples=[];
  for (let ts=last-7200;ts<last;ts+=30) samples.push(...demoFrame(ts,['radio','client','system','mesh','probe']));
  store.record(samples,[{id:'demo-association',ts:last-400,type:'roam',subject:demoDevices[2].mac,ap:aps.bedroom,
    band:'2.4 GHz',detail:'Simulated move to Bedroom'}]);
  const id=store.report(last-1220,config);
  store.updateIncident(id,{start:last-1220,end:last-960,band:'2.4 GHz',severity:'Medium',
    description:'Example incident · Porch camera video froze',symptoms:['Security camera video freezing','Multiple devices affected'],
    devices:[demoDevices[1].mac],notes:'Simulated example. Live mode uses a separate database.'});
}
