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

Open [the local dashboard](http://127.0.0.1:8080). The default mode binds to loopback, populates a demonstration dataset, and sends no network probes. Use a different data directory for live monitoring. For Thor, use the [Unraid Docker template](unraid/my-WiFi-Sentinel.xml) or follow the [Unraid deployment guide](docs/unraid.md).

## Router support

The primary RT-BE86U is queried over SSH with strict host-key verification. The applied command forms are fixed read-only queries. The app can use diagnostics already forwarded by a compatible AiMesh node to the primary, so it can report node traffic and active attachments without node SSH credentials. For missing capabilities, the dashboard displays gaps and labels stale node observations.

Driver formats were verified on ASUS firmware `3.0.0.6.102_39444` on the RT-BE86U. ASUS cache files and diagnostic databases are firmware-private. Check the collection status after firmware upgrades. For command, metric, and retention details, see [Data sources](docs/data-sources.md).

## Configuration

Copy [config.example.json](config.example.json) to a local `config.json`. Set the router host, SSH settings and BSS interfaces. Use the `devices` array to import records with `mac`, `name`, `type`, `location`, `priority` and `notes`. The browser can edit these fields later. Configuration seeds new records and keeps existing edits. Device information, diagnostic output, credentials, databases and snapshots belong in ignored local directories.

Probe targets are individually enabled in the configuration. Set a unique `label`, literal private IPv4 `host`, `method`, and `group` (`wired`, `wireless`, or `other`). TCP needs a `port`. HTTP(S) and RTSP accept `port` and `path`. An optional `mac` links a probe to a client page. HTTP(S) uses time to response headers, follows no redirects, and checks HTTPS certificates. RTSP checks a DESCRIBE response and identifies authentication-required responses. ICMP latency variation is the standard deviation of the replies in a three-attempt sample. A sleeping client or a client that filters ICMP can return no replies.

Thresholds, intervals, retention, and incident context windows are configurable. Restart after changes to the configuration file. In the browser’s custom range and incident time fields, include the UTC offset shown in the prefilled values, for example `2026-11-28T16:30:00-07:00`. SQL timestamps are stored in UTC.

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
