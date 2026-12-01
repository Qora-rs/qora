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
        { label: 'Start here', items: ['start/quickstart', 'start/deploy', 'start/migrate'] },
        { label: 'Configure', items: ['configure/reference', 'configure/routing', 'configure/docker', 'configure/label-recipes', 'configure/access', 'configure/tls'] },
        { label: 'Operate', items: ['operate/observability', 'operate/runbook', 'operate/benchmarks', 'operate/traefik-benchmark', 'operate/scaling-benchmark', 'operate/release'] },
      ],
    }),
  ],
});
