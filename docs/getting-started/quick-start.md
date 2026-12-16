# Quick Start

After completing this tutorial, you will have the LabWarden dashboard running in Docker Compose, your first host enrolled, and live vulnerability findings appearing in the UI in under 15 minutes.

## Prerequisites

- A Linux host with **Docker Engine** and **Docker Compose v2.24 or newer** (`docker compose version`)
- At least **2 GB of RAM** and **10 GB of free disk** for the server and its nightly Grype database
- Internet access from the server host to pull the container image and the vulnerability database
- One Linux VM or Docker host you want to scan

## Step 1: Start the dashboard

Create a directory for LabWarden, download the pinned Compose file, and start the container:

```bash
mkdir labwarden && cd labwarden
curl -fsSLO https://raw.githubusercontent.com/coronas2k/labwarden/main/docker-compose.yml
docker compose up -d
docker compose ps
```

Wait until the `labwarden` service reports `healthy`.

## Step 2: Sign in

On first start, LabWarden generates a random admin password, stores it in the data volume (mode `0600`), and never prints it to logs. Read it once:

```bash
docker compose exec labwarden cat /data/admin-password
```

Open `http://<server-host>:8080` in your browser and sign in. In the background, the server downloads the Grype vulnerability database (about 3.4 GB); you can watch its progress under **Settings → System**.

::: tip Going beyond a local test?
Before connecting production homelab hosts, put the dashboard behind HTTPS so enrollment tokens, host credentials, and package lists never travel in plain text. Follow [HTTPS with Caddy](/setup/reverse-proxy-caddy), [HTTPS with nginx](/setup/reverse-proxy-nginx), or [direct TLS in Docker Compose](/setup/server-docker-compose#https-without-a-reverse-proxy).
:::

## Step 3: Enroll your first host

1. Click **Add host** in the left sidebar.
2. Choose **Linux VM** (scans the OS filesystem and any local Docker containers) or **Docker host** (scans running containers only, with nothing installed on the host).
3. LabWarden creates a short-lived enrollment token and fills in the exact commands with your dashboard URL and installer SHA-256 checksum.
4. Run the commands on the target host.

The **Add host** sheet watches for the enrollment and confirms as soon as the host checks in.

## Step 4: Inspect your findings

Within a few minutes of the first scan finishing:

- **Overview** shows critical and high counts, known exploited vulnerabilities (CISA KEV), fix availability, end-of-life OS warnings, and your riskiest hosts.
- **Vulnerabilities** lets you switch between per-CVE, per-remediation-package, per-host, and per-location views.
- **Inventory** searches every installed package across live hosts, even packages with zero findings.
- **Images** lists running container images and checks their upstream registries for newer builds or tags.

## Next steps

- Harden your deployment with the [Setup Overview](/setup/) and [Security Architecture](/security-architecture).
- Configure [Alerts & Digests](/guides/alerts-and-digests) so new critical or KEV findings notify you automatically.
- Explore every server setting in [Server Configuration](/reference/server-configuration).
