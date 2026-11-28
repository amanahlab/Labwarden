// What a user copies to connect a host: shared by the Add host sheet and the
// reference on the Settings page.

// A release build embeds the agent image published with it (release.yml passes
// AGENT_IMAGE to the Dockerfile). Other builds use this pin of the latest
// release: tag + multi-arch index digest (docker buildx imagetools inspect).
export const agentImage = import.meta.env.VITE_AGENT_IMAGE || "ghcr.io/amanahlab/labwarden-agent:0.4.0@sha256:9d5f21ef1550e0c0b8446d99692a0cef9f845bc6a57905ab1668c0f26e527bd3"

export const TTL_OPTIONS: [string, string][] = [
  ["1", "Expires in 1 hour"],
  ["24", "Expires in 24 hours"],
  ["168", "Expires in 7 days"],
  ["0", "Never expires"],
]

export type AgentKind = "vm" | "docker" | "compose"

// Download install.sh and check it against the SHA-256 from GET /system.
function installerDownload(sha256?: string): string {
  return `curl -fsSL -o lw-install.sh ${window.location.origin}/install.sh
echo "${sha256 || "<sha256>"}  lw-install.sh" | sha256sum -c`
}

// Updates an installed Linux agent: install.sh keeps the settings in
// /etc/labwarden/agent.env, URL included, and an enrolled host needs no token.
export function agentUpdateSnippet(sha256?: string): string {
  return `${installerDownload(sha256)}
sudo sh lw-install.sh`
}

// sha256 is of this dashboard's install.sh (GET /system); token is an
// enrollment token value. Both fall back to a placeholder the user replaces.
export function agentSnippets(opts: { sha256?: string; token?: string }): Record<AgentKind, string> {
  const url = window.location.origin
  const token = opts.token || "<token>"
  return {
    vm: `${installerDownload(opts.sha256)}
sudo LABWARDEN_URL=${url} LABWARDEN_TOKEN=${token} LABWARDEN_GROUP=homelab sh lw-install.sh`,
    docker: `docker run -d --name labwarden-agent --restart unless-stopped \\
  --read-only --tmpfs /tmp --cap-drop ALL --cap-add DAC_OVERRIDE \\
  --security-opt no-new-privileges:true --cpu-shares 256 \\
  -v /var/run/docker.sock:/var/run/docker.sock:ro \\
  -v labwarden-agent-db:/var/lib/labwarden \\
  -e LABWARDEN_URL=${url} -e LABWARDEN_TOKEN=${token} \\
  -e LABWARDEN_HOST=$(hostname) -e LABWARDEN_GROUP=homelab \\
  ${agentImage}`,
    compose: `services:
  # Read-only Docker API: the agent never holds the socket itself.
  docker-proxy:
    image: tecnativa/docker-socket-proxy:lts@sha256:be1ac64f33bd82043beb504822a17ba6b71668ea1ad7cf51a9a01d27bb7ab047
    restart: unless-stopped
    environment: { CONTAINERS: "1", IMAGES: "1", POST: "0" }
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
  labwarden-agent:
    image: ${agentImage}
    restart: unless-stopped
    depends_on: [docker-proxy]
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    cap_add: [DAC_OVERRIDE]         # unpack container filesystems
    security_opt: [no-new-privileges:true]
    cpu_shares: 256                 # yields CPU to other containers when the host is busy
    # cpus: "1"                     # optional hard cap: scans take about twice as long
    environment:
      LABWARDEN_URL: ${url}
      LABWARDEN_TOKEN: ${token}
      LABWARDEN_HOST: <host-name>      # name shown in the dashboard
      LABWARDEN_GROUP: homelab
      LABWARDEN_INTERVAL: "21600"    # seconds between scans
      LABWARDEN_DOCKER_URL: tcp://docker-proxy:2375
    volumes:
      - labwarden-agent-db:/var/lib/labwarden
volumes:
  labwarden-agent-db: {}`,
  }
}
