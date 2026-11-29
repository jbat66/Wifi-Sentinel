# Deploy on Unraid

## Install from the Docker tab

The [Unraid template](../unraid/my-WiFi-Sentinel.xml) pulls the prebuilt image `ghcr.io/jbat66/wifi-sentinel:latest`. Copy the template to the USB boot device's user template directory, or run these commands in the Unraid terminal.

```sh
mkdir -p /boot/config/plugins/dockerMan/templates-user
curl -fL https://raw.githubusercontent.com/jbat66/Wifi-Sentinel/main/unraid/my-WiFi-Sentinel.xml \
  -o /boot/config/plugins/dockerMan/templates-user/my-WiFi-Sentinel.xml
```

Before clicking Apply, check the [appdata directory permissions](#prepare-the-host). For the template, skip `.env` and Compose commands. The container uses UID/GID `99:100`, which matches Unraid’s `nobody:users`.

In the WebGUI, choose **Docker → Add Container → User templates → WiFi-Sentinel**. Review the two path mappings and the dashboard port, then select **Apply**. Open **WebUI** from the container menu, create an administrator, and sign in. Open the **Settings** gear to configure the router. The template uses bridge networking and exposes the selected port on Thor. Keep it reachable only from trusted networks.

If upgrading an earlier template, keep your chosen host port and both host paths. Use the current template or change the **Credentials directory** access mode to **Read/Write** so Settings can save router keys. Earlier versions can migrate their existing `web_password` to an administrator password hash on startup. Existing SQLite history stays in appdata. Deleting the appdata directory removes the database and any saved credentials inside it.

### Load a prebuilt release if the registry is unavailable

If Unraid reports that the registry image is denied or missing, load the Linux x86-64 image from the [GitHub release](https://github.com/jbat66/Wifi-Sentinel/releases/latest). Run these commands in an empty working directory on Thor. The archive contains the exact image tag used by the template, so Apply can use the loaded image.

```sh
base=https://github.com/jbat66/Wifi-Sentinel/releases/latest/download
curl -fLO "$base/wifi-sentinel-linux-amd64.tar.gz" &&
  curl -fLO "$base/wifi-sentinel-linux-amd64.tar.gz.sha256" &&
  sha256sum -c wifi-sentinel-linux-amd64.tar.gz.sha256 &&
  docker load -i wifi-sentinel-linux-amd64.tar.gz
```

## Prepare the host

In the Unraid terminal, create the appdata and credential directories. Use a writable appdata location backed by local disks for SQLite. A cache-pool appdata path is fine. Avoid an SMB/NFS mount inside the container.

```sh
mkdir -p /mnt/user/appdata/wifi-sentinel/wifi-sentinel-secrets
chown 99:100 /mnt/user/appdata/wifi-sentinel /mnt/user/appdata/wifi-sentinel/wifi-sentinel-secrets
chmod 0700 /mnt/user/appdata/wifi-sentinel/wifi-sentinel-secrets
```

Fresh installs create the database automatically and do not require `config.json`, `web_password`, or machine-specific files on the host. The paths above use the template defaults. If you changed the paths or Compose user, use the corresponding paths and IDs.

## Connect a router

In **Settings**, enter the router host, SSH port, name, and SSH username. Paste an unencrypted OpenSSH private key authorized by the router and the router’s verified SSH public host key or trusted `known_hosts` entry. Leave the key fields blank on later saves to keep the existing keys. If the host or port changes, provide the verified key for the new endpoint. Save the settings to start collection. You can also add enabled probes for the router, gateway, AiMesh node, and selected devices.

To look up a known host entry, run `ssh-keygen -F <router-address>` on a machine that already trusts the router. Use `[host]:port` for a nonstandard port or the SSH alias if that is how it was verified. If you have no trusted entry, compare the host key fingerprint with the router before saving it. The dashboard displays the state of collection if SSH cannot connect or trust the key.

The app saves keys with mode `0600` in a private subdirectory of the `/run/ssh` mount. The default host directory is `/mnt/user/appdata/wifi-sentinel/wifi-sentinel-secrets`. The temporary mount at `/data/wifi-sentinel-secrets` hides the duplicate path through appdata. Keys stay on Thor and are excluded from the SQLite backup. When pasting credentials across a network you do not trust, use an HTTPS proxy and set `SENTINEL_SECURE_COOKIES=true`.

## Start with Compose

For a Compose-managed deployment, make a local copy of the environment settings. Set `BIND_IP` to Thor’s LAN IP for direct access from other devices. The default `127.0.0.1` restricts access to Thor itself. Set `WEB_PORT`, `TZ`, `PUID` and `PGID` as needed.

```sh
cp -n .env.example .env
```

After reviewing `.env`, run these commands.

```sh
docker compose config --quiet
docker compose pull
docker compose up -d
docker compose ps
docker compose logs -n 80 sentinel
```

Open the published address, such as `http://<Thor-LAN-IP>:8080`, and sign in. If you kept the loopback binding, tunnel the port through an already trusted SSH connection or put the application behind a local reverse proxy with TLS. Do not forward the service from the internet. If collection is degraded, check the dashboard’s per-source status. Container health measures whether the app and database are responding. Temporary router outages can coexist with a healthy container.

If a Docker network policy disallows the `ping_group_range` sysctl, remove that Compose setting and check whether the container can use an unprivileged ping socket. Otherwise use TCP or HTTP(S) probes. App, collector and database continue to run if a probe is unavailable.

For an offline installation, pull the published image on a connected Docker host of the same architecture, transfer an image archive made with `docker save`, and use `docker load` on Thor before applying the template. For a connected Compose deployment, update with `docker compose pull` and `docker compose up -d`.

## Restore

Use Storage → Download SQLite backup for a consistent backup while the app is running. To restore, set the correct mode (`live` or `demo`) and place the backup in the appdata directory as `restore.sqlite`. Run these commands with the service stopped and the appdata location adjusted to match `.env`.

```sh
docker compose stop sentinel
docker compose run --rm --no-deps --entrypoint node sentinel src/verify-backup.js /data/restore.sqlite

appdata=/mnt/user/appdata/wifi-sentinel
restore_copy="$appdata/before-restore-$(date +%Y%m%d-%H%M%S)"
mkdir "$restore_copy"
for file in sentinel.sqlite sentinel.sqlite-wal sentinel.sqlite-shm; do
  if [ -e "$appdata/$file" ]; then mv "$appdata/$file" "$restore_copy/$file"; fi
done
cp "$appdata/restore.sqlite" "$appdata/sentinel.sqlite"
chown 99:100 "$appdata/sentinel.sqlite"
docker compose up -d
```

Proceed past verification only after it returns success. Keep the previous database files together until the restored service has sampled successfully. The SQLite backup includes the administrator’s password hash and saved router settings. Keep the credentials directory separately or re-enter the SSH keys in Settings after restoring.
