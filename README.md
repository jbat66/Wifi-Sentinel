<p align="center"><img src="public/icon-large.png" alt="WiFi Sentinel Signal Pulse icon" width="320"></p>

# WiFi Sentinel

WiFi Sentinel is a local network diagnostic app for the ASUS RT-BE86U and AiMesh. It continuously records radio conditions, clients, system health, AiMesh traffic, and optional device probes. Click **Report Network Problem** when something goes wrong, then compare the recorded evidence before, during, and after the incident.

- See which clients are connected to the main router or an AiMesh node. Client pages show signal, connection history, rates, and observations.
- Compare interface traffic and AiMesh backhaul throughput. PHY rates, channel busy, and observed traffic appear as distinct measurements.
- Track whether wireless and wired devices respond to ICMP, TCP, HTTP(S), or RTSP.
- Keep incident data and baselines through ordinary retention. Download incident JSON, telemetry CSV/JSON, raw diagnostic excerpts, and an online SQLite backup.
- Everything runs in one container with SQLite in WAL mode. The runtime requires neither an internet connection nor a cloud account. Incident reporting uses browser forms.

## Try it in simulation

With Node.js 24.9 or later, run the following. There are no npm packages to install.

```sh
node --test
node src/main.js
```

Open [the local dashboard](http://127.0.0.1:8080) and create your administrator account. The default mode binds to loopback, populates a demonstration dataset, and sends no network probes. Use a different data directory for live monitoring. For Thor, use the [Unraid Docker template](unraid/my-WiFi-Sentinel.xml) or follow the [Unraid deployment guide](docs/unraid.md).

## Router support

The primary RT-BE86U is queried over SSH with strict host-key verification. The applied command forms are fixed read-only queries. The app can use diagnostics already forwarded by a compatible AiMesh node to the primary, so it can report node traffic and active attachments without node SSH credentials. For missing capabilities, the dashboard displays gaps and labels stale node observations.

Driver formats were verified on ASUS firmware `3.0.0.6.102_39444` on the RT-BE86U. ASUS cache files and diagnostic databases are firmware-private. Check the collection status after firmware upgrades. For command, metric, and retention details, see [Data sources](docs/data-sources.md).

## Configuration

On a new install, create the administrator in the WebUI and sign in. Open the **Settings** gear to enter the router host, SSH port, device name, SSH username, private key, and verified host key. Save to start collection. The dashboard shows whether configuration is needed, and the navigation shows the running version. The administrator password is hashed in SQLite. SSH credentials are stored in the local credentials folder, separately from the database.

WiFi Sentinel looks up private client IP addresses with `nslookup` and displays the DNS hostname when a reverse record exists. If the container’s default DNS does not know your LAN names, enter the local resolver’s IP in **Settings → LAN DNS server**. The Manufacturer column labels locally administered client addresses **Locally Created MAC**. For other clients it uses the ASUS inventory first and falls back to bundled [IEEE Registration Authority assignments](https://standards.ieee.org/products-programs/regauth/). The lookup runs locally. To refresh the bundled data, download the MA-L, MA-M, MA-S, and IAB CSV files and run `node scripts/update-mac-vendors.mjs <download-directory>`.

Click a roster column header to sort and click it again to reverse the order. Signal readings use green for good, yellow for fair, and red for weak. With the default weak threshold, good starts at −67 dBm and weak starts at −72 dBm or lower. The good threshold is 5 dB above the configured weak threshold.

Open **Probes** in the sidebar to add or delete a check and see the latest results. From a client page, choose **Add probe** to prefill that client’s name, known IP address, and MAC. Open a probe’s history and choose **Edit probe** to change its settings, disable it, or delete it. Renaming moves existing readings to the new label. Deleting a probe stops future checks and keeps existing readings. Each target needs a unique label, a literal private IPv4 address, a method, and a group (`wired`, `wireless`, or `other`). TCP needs a port. HTTP(S) and RTSP accept a port and path. HTTP(S) measures time to response headers, follows no redirects, and checks HTTPS certificates. RTSP checks a DESCRIBE response and identifies authentication-required responses. ICMP latency variation is the standard deviation of the replies in a three-attempt sample.

Choose **Ignore** on an observation to exclude that condition from **Network health** until you restore it. Use **Show ignored observations** to find and restore ignored cards.

Advanced options such as intervals, thresholds, retention, incident windows, and device import can use the optional [configuration file](config.example.json). Set `SENTINEL_CONFIG` for a custom path, then restart after edits. Router and probe settings saved in the WebUI take precedence over the file. Use the UTC offset shown in prefilled incident times and custom ranges. SQL timestamps are stored in UTC.

### Optional pfSense monitoring

In live mode, open **Settings → Configure pfSense**. Enter the firewall’s private IPv4 address, SSH port and username, the private key authorized for that user, and the verified **pfSense** SSH host key. Save, then use **Test saved connection** to see each check’s result. The pfSense key is stored separately from the ASUS key in the credentials mount. To disable collection, clear the host and save.

Use the **pfSense** menu for firewall load and state counts, interface traffic and errors, disk usage, and gateway measurements. WiFi Sentinel polls the firewall every 30 seconds for fast metrics, every minute for ARP, and every three minutes for slower system metrics. Fresh, unambiguous private IPv4 mappings from pfSense fill in missing ASUS addresses for known clients and feed the existing DNS lookup. Gateway latency and loss use readable local dpinger sockets. Gateway alarm and recovery events come from the pfSense gateway log when the SSH account can read it.

The firewall statistics checks use only `sudo -n /sbin/pfctl -si`, `sudo -n /sbin/pfctl -vvsI`, and `sudo -n /sbin/pfctl -st`. Checks report failures individually when output or permissions are unavailable. **Capture diagnostics** on the pfSense page stores a bounded snapshot under **Storage**, including routing, process, protocol, and PF details. The existing raw capture limit and retention apply.

When pfSense can provide Kea or ISC DHCPv4 data to the SSH account, WiFi Sentinel fills in missing client hostnames and shows lease addresses, expiration times, and configured reservations on the client page. For Kea, it tries the read-only lease query and can fall back to the on-disk IPv4 lease file if the query is unavailable. It uses a lease address when ASUS and ARP have no usable address. Reservations are displayed separately from **Last seen**. Recent DHCP events for known clients appear in history when the SSH account can read the DHCP log.

If the SSH account cannot read the log or Kea lease files directly, expand **Exact pfSense sudo rules** under **Settings → Configure pfSense**. In pfSense’s **System → Sudo**, grant the listed commands to the SSH user with **Run As root** and **No Password**, then enable **Use sudo for restricted log and Kea lease reads** in WiFi Sentinel. The rules include exact file paths and log line counts. Kea cleanup can use any of the four listed lease files, so include all four lease rules if you enable sudo for Kea. The collector exports only selected DHCP fields.

## Operational checks

- **Data collection** shows per-source errors and last successful samples. Temporary router connection failures are retried automatically.
- **Storage** shows export ranges, retention, backups, and recent raw captures. See the [restore procedure](docs/unraid.md#restore) when replacing a database.
- Keep the dashboard on a trusted LAN or VPN. Use TLS at a reverse proxy if the browser traffic traverses a network you do not trust.

## Versions and releases

WiFi Sentinel follows [PrintWatcher’s version and tag convention](https://github.com/jbat66/PrintWatcher#unraid). The [VERSION](VERSION) file records `vYYYY.MM.DD.I`. Use the date in `America/Denver`, start the release index `I` at `1` each day, and increment it for each release on that date.

Update `VERSION` with the release changes and commit them. Create a matching annotated tag on that commit. The release workflow verifies the tag, runs the tests, smoke-tests the Docker image, and attaches it to the [GitHub release](https://github.com/jbat66/Wifi-Sentinel/releases). It also publishes the versioned image to GHCR and updates `latest` for the current version on `main`. If the tag push does not start the workflow, run **Release** from the Actions tab with the existing tag.

```sh
version=$(cat VERSION)
git tag -a "$version" -m "Release $version"
git push origin main
git push origin "refs/tags/$version"
```
