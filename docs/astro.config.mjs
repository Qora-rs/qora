import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

const [owner = 'Qora-rs', repository = 'qora'] =
  (process.env.GITHUB_REPOSITORY ?? '').split('/').filter(Boolean);
const source = `https://github.com/${owner}/${repository}`;
const pagesOrigin = process.env.PAGES_ORIGIN;
const projectPath = process.env.GITHUB_ACTIONS === 'true' ? `/${repository}` : '/';

export default defineConfig({
  site: pagesOrigin || `https://${owner.toLowerCase()}.github.io`,
  base: pagesOrigin ? process.env.PAGES_BASE_PATH || '/' : projectPath,
  trailingSlash: 'always',
  integrations: [
    starlight({
      title: 'Qora',
      description: 'Documentation for the Qora reverse proxy.',
      logo: { src: './src/assets/qora.svg' },
      favicon: '/qora.svg',
      customCss: ['./src/styles/qora.css'],
      social: [{ icon: 'github', label: 'GitHub', href: source }],
      editLink: { baseUrl: `${source}/edit/main/docs/` },
      sidebar: [
        { label: 'Start here', items: ['start/quickstart', 'start/architecture', 'start/deploy', 'start/migrate', 'start/upgrade', 'start/ai'] },
        { label: 'Configure', items: ['configure/reference', 'configure/files', 'configure/routing', 'configure/docker', 'configure/label-recipes', 'configure/access', 'configure/plugins', 'configure/rust-middleware', 'configure/tls'] },
        { label: 'Traffic policies', items: ['configure/edge', 'configure/resilience', 'configure/headers'] },
        { label: 'Operate', items: ['operate/observability', 'operate/runbook', 'operate/systemd', 'operate/security', 'operate/diagnostics', 'operate/release'] },
        { label: 'Performance', items: ['operate/benchmarks', 'operate/worker-benchmark', 'operate/traefik-benchmark', 'operate/scaling-benchmark'] },
      ],
    }),
  ],
});
