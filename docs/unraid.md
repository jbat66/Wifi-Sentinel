# Deploy on Unraid

## Install from the Docker tab

The [Unraid template](../unraid/my-WiFi-Sentinel.xml) pulls the prebuilt image `ghcr.io/jbat66/wifi-sentinel:latest`. Copy the template to the USB boot device's user template directory, or run these commands in the Unraid terminal.

```sh
mkdir -p /boot/config/plugins/dockerMan/templates-user
curl -fL https://raw.githubusercontent.com/jbat66/Wifi-Sentinel/main/unraid/my-WiFi-Sentinel.xml \
  -o /boot/config/plugins/dockerMan/templates-user/my-WiFi-Sentinel.xml
```

Before clicking Apply, prepare the [appdata directory](#prepare-the-host) and [credential files](#add-credentials) below. For the template, skip `.env` and Compose commands. The container uses UID/GID `99:100`, which matches Unraid’s `nobody:users`. Put `config.json` in appdata and keep the router key, verified `known_hosts`, and dashboard password in the separate credential directory.

In the WebGUI, choose **Docker → Add Container → User templates → WiFi-Sentinel**. Review the two path mappings and the dashboard port, then select **Apply**. Open **WebUI** from the container menu and sign in as `sentinel` with the password from `web_password`. The template uses bridge networking and exposes the selected dashboard port on Thor. Keep it reachable only from trusted networks.

If you already saved the earlier template, edit **Repository** in Unraid and set it to `ghcr.io/jbat66/wifi-sentinel:latest`. Keep your chosen host port and both path mappings, then click **Apply**. For later updates, use the Docker tab’s update controls. Appdata stays on Thor.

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
if [ ! -e /mnt/user/appdata/wifi-sentinel/config.json ]; then
  curl -fL https://raw.githubusercontent.com/jbat66/Wifi-Sentinel/main/config.example.json \
    -o /mnt/user/appdata/wifi-sentinel/config.json
fi
```

Edit the copy of `config.json` to match the router. Leave the SSH identity and `knownHosts` paths as shown for the Compose deployment. The default example probes are disabled. Configure the router, gateway, AiMesh node, and selected devices as enabled targets when ready. A gateway or a dedicated wired device is a useful wired control.

## Add credentials

Place these three files in the credentials directory from the template (`/mnt/user/appdata/wifi-sentinel/wifi-sentinel-secrets` by default), or the `SSH_DIR` from `.env` if using Compose. The container mounts the directory read-only at `/run/ssh`. The extra read-only tmpfs mount at `/data/wifi-sentinel-secrets` hides the second path through the writable appdata mount. If migrating an existing container, stop it before relocating credential files and update its credentials directory mapping. Keep the appdata mapping and database in place.

| Host filename | Contents |
| --- | --- |
| `router_key` | The OpenSSH private key authorized for the router. An OpenSSH-formatted key can be renamed regardless of its old extension. Transfer it securely and keep it out of the checkout. |
| `known_hosts` | A verified host-key entry for the exact `router.host` and port used by the app. For nonstandard ports, OpenSSH uses `[host]:port`. A trusted existing OpenSSH `known_hosts` entry can be reused when the host string matches. |
| `web_password` | A new dashboard password with at least 12 characters. The default username is `sentinel` and can be changed in `.env`. |

If the existing router entry is hashed, a matching entry can still be selected with `ssh-keygen -F <router-address>` on the machine where the router is already trusted. Omit the comment line when copying it. If there is no matching entry, verify the SSH fingerprint against the router or another trusted connection before enrolling it.

Use ownership `99:100` with the template or the default Compose settings. If you override the Compose user, match file ownership to the configured IDs. Use `0700` on the secret directory and `0600` on the files. The application process only needs read access to secrets and needs write access to appdata.

```sh
chown 99:100 /mnt/user/appdata/wifi-sentinel /mnt/user/appdata/wifi-sentinel/config.json
secrets=/mnt/user/appdata/wifi-sentinel/wifi-sentinel-secrets
chown 99:100 "$secrets" "$secrets/router_key" "$secrets/known_hosts" "$secrets/web_password"
chmod 0700 "$secrets"
chmod 0600 "$secrets/router_key" "$secrets/known_hosts" "$secrets/web_password"
```

If you previously assigned this app’s files to `1000:1000`, stop the container, run the ownership commands above, and change any existing SQLite files to `99:100` before starting the new image. Keep the database and its journal files together. An existing Compose `.env` with `PUID=1000` and `PGID=1000` still selects that user until edited.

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

Proceed past verification only after it returns success. Keep the previous database files together until the restored service has sampled successfully. Router and web credentials are supplied separately and are not contained in the SQLite backup.
