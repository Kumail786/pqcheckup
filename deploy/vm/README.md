# Running Post-Quantum Checkup on your own server

One small Linux server runs two containers: the Post-Quantum Checkup app and Caddy, which serves the site over
HTTPS (and HTTP/3) and renews certificates by itself. pqcheckup.com runs on a Google Cloud `e2-micro`
(free tier, 1 GB memory). Any Ubuntu 24.04 server with a public IP works the same way.

## 1. Create the server

### Google Cloud (free tier, what pqcheckup.com uses)

```sh
gcloud compute firewall-rules create pqcheckup-web --network=default --direction=INGRESS \
  --action=ALLOW --rules=tcp:80,tcp:443,udp:443 --source-ranges=0.0.0.0/0 --target-tags=pqcheckup-web
printf 'ubuntu:%s\n' "$(cat ~/.ssh/pqcheckup_server.pub)" > /tmp/ssh-keys.txt
gcloud compute instances create pqcheckup-1 --zone=us-east1-b --machine-type=e2-micro \
  --image-family=ubuntu-2404-lts-amd64 --image-project=ubuntu-os-cloud \
  --boot-disk-size=30GB --boot-disk-type=pd-standard --network-tier=STANDARD \
  --tags=pqcheckup-web --metadata=enable-oslogin=FALSE \
  --metadata-from-file=ssh-keys=/tmp/ssh-keys.txt --shielded-secure-boot
```

The free tier covers one `e2-micro` in `us-west1`, `us-central1` or `us-east1` with a 30 GB standard
disk. The external IP is ephemeral: it survives reboots but changes if the VM is stopped and started,
so update the DNS `A` record and `PQCHECKUP_SCANNER_IPS` if that happens. Set a small budget alert.

### Oracle Cloud (Always Free)

1. Sign up at oracle.com/cloud/free. Pick a home region near your users; it cannot be changed later.
2. Compute → Instances → Create instance:
   - Image: Canonical Ubuntu 24.04.
   - Shape: Ampere `VM.Standard.A1.Flex`, 2 OCPU and 12 GB memory (marked "Always Free-eligible").
     If Oracle reports "out of capacity", try again later or use `VM.Standard.E2.1.Micro`.
   - Networking: a new virtual cloud network with a public subnet; assign a public IPv4 address.
   - SSH keys: paste the public key (`~/.ssh/pqcheckup_server.pub`).
3. Networking → Virtual cloud networks → your network → Security Lists → Default security list →
   Add ingress rules, source `0.0.0.0/0`: TCP port 80, TCP port 443, UDP port 443.
4. Note the instance's public IP address.

Oracle may reclaim Always Free instances that stay almost idle for 7 days. Upgrading the account to
Pay As You Go stops that and keeps Always Free resources free; set a small budget alert if you do.

## 2. Prepare the server (once)

```sh
ssh -i ~/.ssh/pqcheckup_server ubuntu@<ip> 'bash -s' < deploy/vm/server-setup.sh
```

This installs Docker, opens ports 80/443 in the server's own firewall, turns on automatic security
updates and creates `/srv/pqcheckup`.

## 3. Settings (once)

Copy `deploy/vm/pqcheckup.env.example` to the server as `/srv/pqcheckup/pqcheckup.env`, fill it in and
`chmod 600` it. Without a domain yet, use `<ip-with-dashes>.sslip.io` as the site address, for
example `PQCHECKUP_SITE_ADDRESS=203-0-113-7.sslip.io` and
`PQCHECKUP_PUBLIC_URL=https://203-0-113-7.sslip.io`. When you buy a domain, point its DNS `A`
record at the server, change both lines and deploy again.

## 4. Deploy (every release)

```sh
deploy/vm/deploy.sh ubuntu@<ip>
```

This uploads the current commit, rebuilds, restarts, waits until the app is healthy and checks
`/healthz` over HTTPS. Data stays in the `pqcheckup_pqcheckup_data` Docker volume across deploys.

## Day-to-day

| Task | Command (on the server, in `/srv/pqcheckup/app`) |
|---|---|
| Status | `docker compose --env-file ../pqcheckup.env -f deploy/vm/compose.yaml ps` |
| App logs | `docker compose --env-file ../pqcheckup.env -f deploy/vm/compose.yaml logs -f app` |
| Audit leads | `docker compose --env-file ../pqcheckup.env -f deploy/vm/compose.yaml exec app pqcheckup-admin leads list` |
| Back up the database | `docker compose --env-file ../pqcheckup.env -f deploy/vm/compose.yaml exec app python -c "import sqlite3; sqlite3.connect('/data/pqcheckup.db').backup(sqlite3.connect('/data/backup.db'))"` then `docker cp` it out |
