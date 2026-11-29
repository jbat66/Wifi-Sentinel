export const metrics = {
  radio: {
    busy: ['Channel busy', '%'], noise: ['Noise floor', 'dBm'], channel: ['Primary channel', ''],
    width: ['Channel width', 'MHz'], up: ['Radio up', ''], txAirtime: ['Transmit airtime (driver)', '%'],
    inBss: ['In-BSS airtime (driver)', '%'], obss: ['Overlapping BSS airtime (driver)', '%'],
    retry: ['Retries per TX frame', ''], txError: ['Transmit errors / sec', '/s'],
    rxError: ['Receive errors / sec', '/s'], txFail: ['Failed transmissions / sec', '/s'],
    txDrop: ['Transmit drops / sec', '/s'], rxDrop: ['Receive drops / sec', '/s'],
    phyError: ['PHY errors / sec', '/s'], clients: ['Connected Wi-Fi clients', ''],
    txMbps: ['Transmitted traffic', 'Mbps'], rxMbps: ['Received traffic', 'Mbps'],
    phyTemperature: ['PHY temperature (raw)', ''],
  },
  client: {
    rssi: ['Signal strength', 'dBm'], snr: ['Estimated SNR', 'dB'],
    txRate: ['TX PHY rate', 'Mbps'], rxRate: ['RX PHY rate', 'Mbps'],
    txMbps: ['TX unicast traffic', 'Mbps'], rxMbps: ['RX unicast traffic', 'Mbps'],
    retry: ['Retries per sent packet', ''], txFail: ['Transmit failures / sec', '/s'],
    rxError: ['Decrypt failures / sec', '/s'], width: ['Client channel width', 'MHz'],
    age: ['Association age', 's'], nssTx: ['TX spatial streams', ''], nssRx: ['RX spatial streams', ''],
  },
  mesh: {
    clients: ['Associated Wi-Fi clients', ''], txMbps: ['Interface transmitted traffic', 'Mbps'],
    rxMbps: ['Interface received traffic', 'Mbps'], busy: ['Channel busy', '%'], noise: ['Noise floor', 'dBm'],
    rssi: ['Backhaul signal', 'dBm'], txRate: ['Backhaul TX PHY rate', 'Mbps'],
    rxRate: ['Backhaul RX PHY rate', 'Mbps'], utilization: ['Estimated backhaul link utilization', '%'],
  },
  system: {
    cpu: ['Router CPU', '%'], memory: ['Router memory used', '%'], memAvailable: ['Memory available', 'MiB'],
    load1: ['Load average (1m)', ''], load5: ['Load average (5m)', ''], load15: ['Load average (15m)', ''],
    uptime: ['Router uptime', 's'], temperature: ['SoC temperature', '°C'],
  },
  interface: {
    txMbps: ['Interface TX', 'Mbps'], rxMbps: ['Interface RX', 'Mbps'], txError: ['TX errors / sec','/s'],
    rxError: ['RX errors / sec','/s'], txDrop: ['TX drops / sec','/s'], rxDrop: ['RX drops / sec','/s'],
  },
  probe: {
    latency: ['Response time', 'ms'], variation: ['Latency variation (population std. dev.)', 'ms'],
    loss: ['ICMP packet loss', '%'], success: ['Probe success', ''],
  },
  firewall: {
    uptime:['pfSense uptime','s'],load1:['pfSense load average (1m)',''],load5:['pfSense load average (5m)',''],
    load15:['pfSense load average (15m)',''],states:['Active PF states',''],
  },
  firewallVitals: {
    temperature:['Hottest CPU core','°C'],acpiTemperature:['Hottest ACPI thermal zone','°C'],
    cpu:['pfSense CPU usage','%'],memFree:['Free memory','MiB'],swapIns:['Swap pager page-ins since boot',''],
    mbufsInUse:['Network buffers in use',''],mbufMemory:['Network buffer memory in use','KiB'],
  },
  firewallInterface: {
    txMbps:['pfSense interface TX','Mbps'],rxMbps:['pfSense interface RX','Mbps'],
    txError:['TX errors / sec','/s'],rxError:['RX errors / sec','/s'],txDrop:['TX drops / sec','/s'],
    rxDrop:['RX drops / sec','/s'],txBytes:['Bytes transmitted since reset','B'],rxBytes:['Bytes received since reset','B'],
  },
  firewallLink: {up:['Interface carrier','']},
  firewallDisk: {used:['Filesystem used','%']},
  gateway: {
    latency:['Gateway round-trip time','ms'],variation:['Gateway latency standard deviation','ms'],loss:['Gateway packet loss','%'],
  },
};
export const symptoms = [
  'IoT devices slow to respond', 'Security camera video freezing', 'Camera disconnected',
  '3D printer connection unreliable', 'Laser engraver connection unreliable', 'Multiple devices affected',
  'High latency', 'Packet loss', 'General wireless instability', 'Other',
];
export const bands = ['2.4 GHz', '5 GHz', 'Both', 'Unknown'];
export const severities = ['Unspecified', 'Low', 'Medium', 'High', 'Critical'];
export const epoch = () => Math.floor(Date.now() / 1000);
export const parseJson = (value, fallback = {}) => {
  try { return JSON.parse(value); } catch { return fallback; }
};
export const defined = object => Object.fromEntries(Object.entries(object).filter(([, value]) => Number.isFinite(value)));
export const validSignal = value => Number.isFinite(value) && value < 0 && value >= -120 ? value : undefined;
