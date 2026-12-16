import { defineConfig } from 'vitepress'

const base = process.env.DOCS_BASE ?? '/labwarden/'

export default defineConfig({
  title: 'LabWarden',
  description: 'A homelab vulnerability aggregation dashboard powered by Syft and Grype.',
  lang: 'en-US',
  base,
  cleanUrls: true,
  srcExclude: ['brand/**', 'README.md'],
  rewrites: {
    'setup/README.md': 'setup/index.md',
  },
  markdown: {
    languageAlias: {
      caddy: 'nginx',
    },
  },

  head: [
    ['link', { rel: 'icon', type: 'image/svg+xml', href: `${base}favicon.svg` }],
    ['link', { rel: 'icon', href: `${base}favicon.ico`, sizes: '32x32' }],
    ['link', { rel: 'apple-touch-icon', href: `${base}apple-touch-icon.png` }],
    ['meta', { name: 'theme-color', content: '#111418' }],
  ],

  themeConfig: {
    siteTitle: false,
    logo: {
      light: '/brand/labwarden-horizontal-color.svg',
      dark: '/brand/labwarden-horizontal-reversed.svg',
      alt: 'LabWarden',
    },

    nav: [
      { text: 'Getting Started', link: '/getting-started/quick-start' },
      { text: 'Setup', link: '/setup/' },
      { text: 'Guides', link: '/guides/alerts-and-digests' },
      { text: 'Reference', link: '/reference/server-configuration' },
      { text: 'Security', link: '/security-architecture' },
    ],

    sidebar: [
      {
        text: 'Getting Started',
        items: [
          { text: 'Quick Start', link: '/getting-started/quick-start' },
          { text: 'How LabWarden Works', link: '/getting-started/how-it-works' },
        ],
      },
      {
        text: 'Setup & Deployment',
        items: [
          { text: 'Setup Overview', link: '/setup/' },
          { text: 'Dashboard with Docker Compose', link: '/setup/server-docker-compose' },
          { text: 'HTTPS with Caddy', link: '/setup/reverse-proxy-caddy' },
          { text: 'HTTPS with nginx', link: '/setup/reverse-proxy-nginx' },
          { text: 'Linux Host Agent', link: '/setup/agent-linux' },
          { text: 'Docker Host Agent', link: '/setup/agent-docker' },
        ],
      },
      {
        text: 'Operations & Guides',
        items: [
          { text: 'Alerts & Digests', link: '/guides/alerts-and-digests' },
          { text: 'Triage & Risk Management', link: '/guides/triage' },
          { text: 'Private Registries', link: '/guides/private-registries' },
          { text: 'Prometheus Metrics', link: '/guides/prometheus-metrics' },
          { text: 'Air-Gapped Deployments', link: '/guides/air-gapped' },
          { text: 'Backups & Upgrades', link: '/guides/backups-and-upgrades' },
          { text: 'Troubleshooting', link: '/guides/troubleshooting' },
        ],
      },
      {
        text: 'Concepts & Security',
        items: [
          { text: 'Security Architecture', link: '/security-architecture' },
          { text: 'Scanning, Scheduling & Sizing', link: '/concepts/scanning-and-sizing' },
          { text: 'Package Inventory & SBOM Export', link: '/concepts/package-inventory' },
          { text: 'Image Update Tracking', link: '/concepts/image-updates' },
          { text: 'OS End-of-Life Tracking', link: '/concepts/os-eol' },
        ],
      },
      {
        text: 'Reference',
        items: [
          { text: 'Server Configuration', link: '/reference/server-configuration' },
          { text: 'Agent Configuration', link: '/reference/agent-configuration' },
          { text: 'HTTP API', link: '/reference/api' },
          { text: 'Agent Ingest Protocol', link: '/reference/ingest-protocol' },
          { text: 'Prometheus Metrics', link: '/reference/metrics' },
        ],
      },
      {
        text: 'Development',
        items: [
          { text: 'Local Setup', link: '/development/local-setup' },
          { text: 'Testing & Verification', link: '/development/testing' },
          { text: 'Releasing', link: '/development/releasing' },
        ],
      },
    ],

    search: {
      provider: 'local',
    },

    outline: {
      level: [2, 3],
    },

    editLink: {
      pattern: 'https://github.com/coronas2k/labwarden/edit/main/docs/:path',
      text: 'Edit this page on GitHub',
    },

    socialLinks: [
      { icon: 'github', link: 'https://github.com/coronas2k/labwarden' },
    ],

    footer: {
      message: 'Released under the GNU Affero General Public License v3.0.',
      copyright: 'LabWarden',
    },
  },
})
