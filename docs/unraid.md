# Deploy on Unraid

## Install from the Docker tab

Use the [Unraid template](../unraid/my-WiFi-Sentinel.xml) if you want to manage the container from the Unraid Docker tab. The template uses the local `wifi-sentinel:local` image. In Thor’s terminal, clone the source and build it once. For an existing checkout, update it with `git pull --ff-only` and run the build from that checkout.

```sh
git clone https://github.com/jbat66/Wifi-Sentinel.git
cd Wifi-Sentinel
docker build -t wifi-sentinel:local .
mkdir -p /boot/config/plugins/dockerMan/templates-user
install -m 0644 unraid/my-WiFi-Sentinel.xml /boot/config/plugins/dockerMan/templates-user/my-WiFi-Sentinel.xml
```

Before clicking Apply, prepare the [appdata directory](#prepare-the-host) and [credential files](#add-credentials) below. For the template, skip `.env` and Compose commands. The container uses UID/GID `1000:1000` by default. Put `config.json` in appdata and keep the router key, verified `known_hosts`, and dashboard password in the separate credential directory.

In the WebGUI, choose **Docker → Add Container → User templates → WiFi-Sentinel**. Review the two path mappings and the dashboard port, then select **Apply**. Open **WebUI** from the container menu and sign in as `sentinel` with the password from `web_password`. The template uses bridge networking and exposes the selected dashboard port on Thor. Keep it reachable only from trusted networks.

To update a template-managed container, pull the source changes, rebuild `wifi-sentinel:local`, then use **Edit → Apply** in the Docker tab to recreate the container from the rebuilt image. This retains data on the appdata mount.

## Prepare the host

In the Unraid terminal, run these commands from the source checkout. Use a writable appdata location backed by local disks for SQLite and keep the secret directory outside the source checkout. A cache-pool appdata path is fine. Avoid an SMB/NFS mount inside the container.

```sh
mkdir -p /mnt/user/appdata/wifi-sentinel /mnt/user/appdata/wifi-sentinel-secrets
if [ ! -e /mnt/user/appdata/wifi-sentinel/config.json ]; then
  cp config.example.json /mnt/user/appdata/wifi-sentinel/config.json
fi
```

Edit the copy of `config.json` to match the router. Leave the SSH identity and `knownHosts` paths as shown for the Compose deployment. The default example probes are disabled. Configure the router, gateway, AiMesh node, and selected devices as enabled targets when ready. A gateway or a dedicated wired device is a useful wired control.

## Add credentials

Place these three files into the `SSH_DIR` from `.env`. The Compose service mounts that directory read-only.

| Host filename | Contents |
| --- | --- |
| `router_key` | The OpenSSH private key authorized for the router. An OpenSSH-formatted key can be renamed regardless of its old extension. Transfer it securely and keep it out of the checkout. |
| `known_hosts` | A verified host-key entry for the exact `router.host` and port used by the app. For nonstandard ports, OpenSSH uses `[host]:port`. A trusted existing OpenSSH `known_hosts` entry can be reused when the host string matches. |
| `web_password` | A new dashboard password with at least 12 characters. The default username is `sentinel` and can be changed in `.env`. |

If the existing router entry is hashed, a matching entry can still be selected with `ssh-keygen -F <router-address>` on the machine where the router is already trusted. Omit the comment line when copying it. If there is no matching entry, verify the SSH fingerprint against the router or another trusted connection before enrolling it.

Set the appdata directory and the secret files to the `PUID:PGID` configured in `.env`. Use `0700` on the secret directory and `0600` on the files. The application process only needs read access to secrets and needs write access to appdata. Values below match `.env.example`.

```sh
chown 1000:1000 /mnt/user/appdata/wifi-sentinel /mnt/user/appdata/wifi-sentinel/config.json
chown 1000:1000 /mnt/user/appdata/wifi-sentinel-secrets /mnt/user/appdata/wifi-sentinel-secrets/router_key /mnt/user/appdata/wifi-sentinel-secrets/known_hosts /mnt/user/appdata/wifi-sentinel-secrets/web_password
chmod 0700 /mnt/user/appdata/wifi-sentinel-secrets
chmod 0600 /mnt/user/appdata/wifi-sentinel-secrets/router_key /mnt/user/appdata/wifi-sentinel-secrets/known_hosts /mnt/user/appdata/wifi-sentinel-secrets/web_password
```

## Start with Compose

For a Compose-managed deployment, make a local copy of the environment settings. Set `BIND_IP` to Thor’s LAN IP for direct access from other devices. The default `127.0.0.1` restricts access to Thor itself. Set `WEB_PORT`, `TZ`, `PUID` and `PGID` as needed.

```sh
cp -n .env.example .env
```

After reviewing `.env`, run these commands.

```sh
docker compose config --quiet
docker compose up -d --build
docker compose ps
docker compose logs -n 80 sentinel
```

Open the published address, such as `http://<Thor-LAN-IP>:8080`, and sign in. If you kept the loopback binding, tunnel the port through an already trusted SSH connection or put the application behind a local reverse proxy with TLS. Do not forward the service from the internet. If collection is degraded, check the dashboard’s per-source status. Container health measures whether the app and database are responding. Temporary router outages can coexist with a healthy container.

If a Docker network policy disallows the `ping_group_range` sysctl, remove that Compose setting and check whether the container can use an unprivileged ping socket. Otherwise use TCP or HTTP(S) probes. App, collector and database continue to run if a probe is unavailable.

For an offline installation, build `wifi-sentinel:local` on a connected Docker host of the same architecture, transfer an image archive made with `docker save`, load it on Thor, and start Compose with `docker compose up -d --no-build`. The app uses private network targets at runtime. To update a connected deployment, use `git pull --ff-only` and `docker compose up -d --build`.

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
chown 1000:1000 "$appdata/sentinel.sqlite"
docker compose up -d
```

Proceed past verification only after it returns success. Keep the previous database files together until the restored service has sampled successfully. Router and web credentials are supplied separately and are not contained in the SQLite backup.
