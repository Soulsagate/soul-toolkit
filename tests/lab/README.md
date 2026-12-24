# soul-lab: two deliberately vulnerable boxes for testing

Built from standard Ubuntu packages, so you can try the toolkit (and work on it) without touching
anything you don't own. **172.29.99.10** is for `toolkit recon`, with every service on one IP;
**172.29.99.20** is for `toolkit privesc`. Both sit on a private Docker network. Nothing is published on your host's ports.

```bash
docker compose -f tests/lab/docker-compose.yml up -d --build   # first build takes a few minutes
toolkit recon 172.29.99.10
toolkit privesc --ssh guest@172.29.99.20                        # password: guest
docker compose -f tests/lab/docker-compose.yml down
```

`pytest tests/test_lab.py` does the same automatically (it is skipped when Docker isn't
available; `SOUL_LAB_KEEP=1` leaves the lab running afterwards).

## 172.29.99.10: recon

| Port | Service | The weakness |
|---|---|---|
| 21 | vsftpd | anonymous login, files in the root |
| 80 | nginx | asking by IP redirects to `lab.thm`; a `dev.lab.thm` vhost that nothing links to |
| 8080 | nginx | the app is served from its git checkout: `/.git` is readable (with a credential in its history), `robots.txt`, `/admin`, `/backup` |
| 139 / 445 | Samba | a null session lists the shares; `public` is guest-readable |
| 111 / 2049 / 20048 | nfs-ganesha | `/srv/nfs` exported read-only to everyone, `no_root_squash` |

Each service runs in its own container (`ftp/`, `web/`, `smb/`, `nfs/`); they share the
network namespace of a tiny `box` container so they look like one machine.

## 172.29.99.20: privesc

Log in over SSH as `guest` / `guest`. What's planted:

| Where | The weakness |
|---|---|
| sudo | `find` as root; `bash` as `anna` |
| cron | an editable script, a missing script in `/tmp`, a `tar *` in guest's home folder |
| SUID, capabilities | SUID `base64`, `cap_setuid` on a copy of Python, a SUID program owned by `anna` |
| files | a password in a web config, a login file that a VPN config points to |

And what must **not** be reported as a route: `sudo service ssh status` (fixed arguments),
`/dev/null` in a cron line, a `tar *` in a folder guest can't write to.

## Requirements and notes

- **Linux host.** Container IPs on a Docker network are reachable from the host on Linux. Docker
  Desktop (macOS / Windows) doesn't route to them; run the toolkit inside a container on the
  `soul-lab_lab` network instead.
- **NFS needs a host kernel of 6.6 or newer.** nfs-ganesha (a userspace NFS server - no kernel
  `nfsd` module needed) exports a tmpfs, and tmpfs only supports NFS file handles since Linux 6.6.
  On older kernels the other services still work.
- **Subnet clash?** If `172.29.99.0/24` is already used on your machine, change the subnet and
  `ipv4_address` in `docker-compose.yml` (and `TARGET` in `tests/test_lab.py`).
- The credentials and keys in the lab are fake and only exist inside these containers.
