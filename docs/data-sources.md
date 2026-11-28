# Diagnostic data sources and interpretation

## Sampling

The scheduler batches due router queries into one SSH session and avoids overlapping router jobs. The defaults are 10 seconds for radios and 30 seconds for clients, OS, AiMesh, logs, and probes. Probe execution is independent of SSH, bounded, and limited to configured private IPv4 targets.

| Source | Measurements and limits |
| --- | --- |
| Broadcom `wl` on `wl0` and `wl1` | `chanspec`, `status`, `isup`, `chanim_stats`, `counters` and `dfs_status`. The primary channel is distinct from the wide-channel center. The v4 `busy` value is the driver’s channel busy estimate. `idle` is not its complement. Raw channel fields remain in captures. |
| `assoclist` and `sta_info` on configured BSS interfaces | Associated MAC, smoothed RSSI, last TX/RX rates, channel width, association age, optional PHY details and per-station packet/byte counters. A 2.4 GHz client may appear on a virtual BSS such as `wl0.1` even when the physical interface has no associated stations. Set `router.bss` to successful commands for the deployment. |
| `/proc` and thermal sysfs | CPU tick deltas, `MemAvailable`, load, uptime, boot identity, SoC temperature and interface traffic, drop and error deltas. Wi-Fi PHY-temperature readings are stored in raw driver units. |
| AiMesh cache and `/tmp/.diag` on the primary | Grouped attachment and RSSI cache, `stainfo.db` for remote station PHY and retry fields, `wifi_detect.db` for Wi-Fi interval traffic, and `eth_detect.db` for Ethernet backhaul and fronthaul. The databases are opened read-only. Rates are bytes times eight divided by measured elapsed time. Unverified wireless-backhaul link capacity and utilization remain unavailable. Old topology entries supply names or hints. Node presence is based on recent observations. |
| Main and rotated syslog | Bounded tail reads detect association, DFS, system, and driver events. Events have local deduplication. High-volume bursts can overrun the tail. Reported log times are interpreted using the router’s current offset and monitored alongside collector timestamps. |
| Active probes | ICMP loss, time and jitter, TCP handshake time, HTTP/HTTPS response status and header time, and RTSP availability. Probe results indicate what the particular check observed. |

SNR is estimated from client RSSI and the corresponding radio noise sample where available. Compare stations by MAC and retain the AP and band dimensions. Roaming and disconnections detected from associations are inferences from snapshots. Logs may independently support the timing. Retries per sent frame can exceed 1. Counter resets, a changed boot identity, interrupted association, or uncertain wraps create gaps. Unicast byte fields avoid counting one multicast transmission as traffic to every local client. Current dashboard counts use a recent association window and are not a device inventory.

## Retention and analysis

Raw points are kept for seven days by default. The maintenance loop incrementally builds one-minute, five-minute, and one-hour summaries before expiring source data. Summaries retain sample count, sum, minimum, and maximum. The chart averages are weighted by sample count. Defaults retain the three summary tiers for 30 days, 90 days, and one year respectively. Old router excerpts can include local device identifiers and are available only behind dashboard authentication. Set `rawLimit` to zero to stop saving new SSH excerpts.

Recording an incident protects the investigation window and baseline. Updating the window can extend its protected range. Deleting an incident returns evidence to ordinary retention. A report cannot recover data already removed before it was created. The baseline defaults to the hour preceding the pre-incident context, excluding other incident periods. The statistics show observed differences and sample coverage. Suggested contributing factors depend on coincident evidence and do not establish causation.

SQLite WAL supports reads while the collector writes. Keep a single collector per database. Exports contain the raw and summary resolutions available during the requested interval. Summary rows include the resolution, and measurements across resolutions may overlap.
