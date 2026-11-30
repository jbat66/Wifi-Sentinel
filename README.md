<p align="center"><img src="public/icon-large.png" alt="WiFi Sentinel Signal Pulse icon" width="320"></p>

# WiFi Sentinel

WiFi Sentinel is a self-hosted network monitor for the ASUS RT-BE86U and AiMesh, with optional pfSense monitoring. It records Wi‑Fi conditions, client connections, router and firewall health, and active probe results in SQLite. Use **Report Network Problem** when something goes wrong to compare measurements and events before, during, and after an incident.

## Install or try it

- **Unraid** uses a prebuilt Linux x86-64 image at `ghcr.io/jbat66/wifi-sentinel:latest`. Install the Docker template on Thor and open **WebUI** from the container menu. The deployment guide covers appdata permissions, Docker Compose, loading a GitHub release archive, and backup restoration. [Unraid Docker template](unraid/my-WiFi-Sentinel.xml) · [Unraid deployment guide](docs/unraid.md)
- **Simulation** runs with Node.js 24.9 or later and uses built-in demonstration data. Run the commands below and open the local dashboard at port 8080. Simulation binds to loopback by default and sends no network probes. Use a separate data directory for live monitoring. [Local dashboard](http://127.0.0.1:8080)

```sh
node --test
node src/main.js
```

On first launch, create an administrator in the WebUI and sign in. The app creates its SQLite database automatically. In live mode, the Overview prompts for router configuration. Open the **Settings** gear and enter the router host, SSH port, display name, SSH username, an authorized OpenSSH private key, and the router’s verified SSH host key. The sidebar shows the time zone, running version, and **Sign out** control.

The Unraid container runs as UID/GID `99:100` (`nobody:users`). Its default host appdata is `/mnt/user/appdata/wifi-sentinel`. The nested `wifi-sentinel-secrets` folder is mounted at `/run/ssh`, where the app stores the ASUS and pfSense SSH credentials separately. The administrator password hash, settings, and measurements are stored in SQLite. The running app needs no cloud account or internet connection for local monitoring.

## Network overview and history

- **Wi‑Fi radios** shows channel busy, channel, width, and noise for 2.4 GHz and 5 GHz. Tiles turn yellow above 75% busy and red above 90%. Click a radio’s client count to open the roster filtered to recently observed clients on that band, across the main router and AiMesh nodes.
- **AiMesh & backhaul** shows node presence, backhaul type, associated client counts, and backhaul TX/RX where the primary router supplies those measurements. Radio channel busy, PHY link rate, and measured traffic are separate measurements.
- **Network health** summarizes current observations. **Needs attention** jumps to **Recent observations**, which shows up to ten timestamped cards. The Overview also shows router resources, clients to check, probes, incidents, recent connection and driver events, and collection status. The pfSense summary appears below **Incidents** when configured, followed by **Clients to check**.
- **History** charts measurements by time range, source, target, access point or collector, and band. Hover over a point for its timestamp and value, or open an incident from a chart marker. History also shows connection and system events and links to exports for the selected time range.

## Wireless clients

Search for devices by name, hostname, IP address, MAC address, manufacturer, or saved details. Combine the **Access point**, **Band**, and **Connection** filters. Connection can show all known devices, recently observed devices, or devices that haven’t been seen recently. Click a column header to sort by that field, including signal, TX/RX PHY rate, or last seen. Click again to reverse the order.

Individual client pages show the latest or last known association, signal and estimated SNR, TX/RX PHY rates, retries, connection measurements and history, and linked probes. **pfSense DHCP** (when configured), **Associated incidents**, and **Observations** appear together below the connection chart.

Signal readings use green, yellow, and red in both the roster and the client page. With the default threshold, green starts at −67 dBm and red starts at −72 dBm or lower. The green threshold is 5 dB above the configured weak threshold. The signal chart labels stronger readings **Better** and weaker readings **Worse**. Chart legends and hover labels identify the access point and band for each connection when available. PHY rate charts allow room for full Mbps labels, and association age uses readable time units.

Set a friendly name, type, location, priority, and notes in **Device settings**. WiFi Sentinel looks up private client addresses with `nslookup` and shows the reverse DNS hostname when available. Set **LAN DNS server** in Settings if your container needs to query a specific local resolver. Optional pfSense DHCP data can fill in missing names and addresses.

Manufacturer labels come from the ASUS inventory or a bundled MAC-prefix lookup. Locally administered addresses show **Locally Created MAC**. To refresh the bundled assignments, download the MA-L, MA-M, MA-S, and IAB CSV files and run `node scripts/update-mac-vendors.mjs <download-directory>`. [IEEE Registration Authority](https://standards.ieee.org/products-programs/regauth/)

### Ignore and restore alerts

Click **Ignore** on a device observation in the Overview, or **Ignore alerts and observations** on the device’s page. Both controls silence that device’s observations and alerts, including weak signal, retransmissions, and alerts from linked probes. Those alerts are excluded from Network health. Device measurements and probe history continue to collect.

An ignored device shows an **Ignored** badge and an amber **Clear ignore state** button on its client page. You can also use **Show ignored observations → Restore** in the Overview. For an observation about the router or network as a whole, **Ignore** applies to that card.

## Active probes

Use **Probes** to add a check, see its latest status and results, or open its history. On a client page, **Add probe** prefills the device name, MAC, and known private IP address. Select **Edit probe** from a probe’s history to change its settings. Renaming a probe moves its history to the new label.

- **ICMP** measures loss, latency, and variation across three attempts.
- **TCP** checks whether a connection can be established and requires a port.
- **HTTP(S)** checks response status and time to response headers. HTTPS validates certificates, and requests do not follow redirects.
- **RTSP** checks the response to a DESCRIBE request and reports when authentication is required.

Each configured probe needs a unique label, a literal private IPv4 target, a method, and a group. HTTP(S) and RTSP accept a custom port and path. In the **Actions** column, **Suspend** cancels a running check, pauses future checks, and excludes the probe from alerts. **Resume** returns an enabled probe to the monitoring schedule. **Delete** removes the probe configuration and keeps its history.

## Optional pfSense monitoring

In live mode, open **Settings → Configure pfSense**. Enter the firewall’s private IPv4 address, SSH port and username, the authorized private key, and the verified pfSense SSH host key. Save and run **Test saved connection**. Each check reports its own result. To turn off pfSense collection, clear the host and save.

- The **pfSense** page shows 1-, 5-, and 15-minute load averages, CPU or ACPI temperature when available, memory, PF state counts, interface traffic and errors, and gateway latency, variation, loss, and alarm history. **Disk usage** lists mounts reporting at least 1% used.
- Fast metrics are polled every 30 seconds, ARP and DHCP every minute, and slower system metrics every three minutes. Gateway measurements come from readable local dpinger sockets. Gateway alarm and recovery events come from the gateway log when readable.
- Fresh, unambiguous pfSense ARP entries can fill in missing client addresses. Kea or ISC DHCPv4 data adds hostnames, lease addresses and expiration times, and reservations for known clients. A current lease address can fill in an address missing from both ASUS and ARP. DHCP reservations are separate from the client’s **Last seen** status. Recent DHCP log events for known clients appear in history when readable.
- The DHCP leases check reports the data source, how many leases it read, and how many matched known clients. A connection test also saves the matched data. Client pages show DHCP details or whether a matching lease or reservation was found. The Kea reader tries a read-only socket query first and can fall back to the current and rotated lease files.
- **Capture diagnostics** stores a bounded snapshot under **Storage** with routing, process, protocol, and PF details. The configured raw capture size and retention apply.

The PF statistics checks use `sudo -n /sbin/pfctl -si`, `sudo -n /sbin/pfctl -vvsI`, and `sudo -n /sbin/pfctl -st`. For restricted gateway or DHCP logs and Kea lease files, expand **Exact pfSense sudo rules**. In pfSense’s **System → Sudo**, add the listed commands for the SSH user with **Run As root** and **No Password**, then enable **Use sudo for restricted log and Kea lease reads** in WiFi Sentinel. For Kea, include all four exact file rules so the collector can read the files used during rotation. The collector returns selected DHCP fields.

## Incidents, storage, and exports

- Use **Report Network Problem** to record the start of an incident. Add affected devices, symptoms, band, severity, and notes. Mark it resolved when the problem ends or edit the time window later.
- The incident page shows a timeline, possible contributing factors, and measurements before, during, and after the incident alongside a baseline. Incident windows and their baselines are protected from ordinary retention while the report exists. Export the incident and its evidence as JSON.
- Use **Storage** to export telemetry as CSV or JSON, download retained raw diagnostic excerpts, or make a live SQLite backup. Default retention is 7 days for raw samples, 30 days for one-minute summaries, 90 days for five-minute summaries, and 365 days for hourly summaries. Back up the SSH credentials directory separately from SQLite. [Restore procedure](docs/unraid.md#restore)

## Router support and advanced configuration

WiFi Sentinel uses fixed read-only SSH queries with strict host-key verification. For compatible AiMesh nodes, it reads attachment, station, and traffic diagnostics forwarded to the primary router, so you only configure the primary router’s SSH credentials. The app shows gaps when a measurement is unavailable and marks stale node data. Driver formats were verified on the RT-BE86U with firmware `3.0.0.6.102_39444`. Check **Data collection** after firmware updates for per-source errors and the last successful sample. [Data sources and measurement limits](docs/data-sources.md)

Advanced options such as sampling intervals, thresholds, retention, incident windows, device import, and BSS interface selection are available through the optional configuration file. Set `SENTINEL_CONFIG` to its path and restart after edits. Router and probe settings saved in the WebUI take precedence. Use the prefilled UTC offset when entering incident times or custom time ranges. SQLite timestamps are stored in UTC. [Example configuration](config.example.json)

Use one collector per SQLite database. Keep the dashboard on a trusted LAN or VPN, or use TLS through a reverse proxy when browser traffic crosses a network you do not trust.

## Versions and releases

The `VERSION` file uses `vYYYY.MM.DD.I`. Use the date in `America/Denver` and start the release index at `1` each day. The release workflow tests the app and Unraid container, attaches a prebuilt image archive and checksum to the release, and publishes the versioned image to GHCR. It also updates `latest` when the tag matches the version on `main`. [VERSION](VERSION) · [GitHub releases](https://github.com/jbat66/Wifi-Sentinel/releases) · [PrintWatcher version convention](https://github.com/jbat66/PrintWatcher#unraid)

Commit the release changes and matching `VERSION`, then push the annotated tag. If the tag push does not start the workflow, run **Release** from the Actions tab with the existing tag.

```sh
version=$(cat VERSION)
git tag -a "$version" -m "Release $version"
git push origin main
git push origin "refs/tags/$version"
```
