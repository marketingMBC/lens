/**
 * Huellas de stack tecnológico: headers, nombres de cookies, `<meta name="generator">` y patrones
 * en el HTML (incluye URLs de scripts y contenido inline). Catálogo propio; regex acotadas,
 * sin cuantificadores anidados, lineales sobre el HTML (que ya viene con tope de bytes).
 */

export type TechCategory = "framework" | "cms" | "hosting" | "cdn" | "server" | "3d" | "analytics" | "marketing" | "widget" | "library" | "security" | "backend";

export interface Tech {
  name: string;
  category: TechCategory;
  version?: string;
  /** Id público (GA4 G-…, GTM-…, pixel id). */
  id?: string;
  evidence: string;
}

interface Rule {
  name: string;
  category: TechCategory;
  /** header → regex sobre su valor (o `true` = basta que exista). Grupo 1 = versión. */
  headers?: Record<string, RegExp | true>;
  cookie?: RegExp;
  generator?: RegExp;
  /** Sobre el HTML completo (con scripts inline). Grupo con nombre `v` = versión, `id` = id. */
  html?: RegExp;
}

const V = String.raw`(?<v>\d{1,3}(?:\.\d{1,4}){1,3})`;

const RULES: readonly Rule[] = [
  // Frameworks
  { name: "Next.js", category: "framework", headers: { "x-powered-by": /Next\.js/i, "x-nextjs-cache": true, "x-nextjs-prerender": true, "x-nextjs-stale-time": true }, html: /\/_next\/static\/|__NEXT_DATA__|self\.__next_f/ },
  { name: "Nuxt", category: "framework", headers: { "x-powered-by": /Nuxt/i }, html: /\/_nuxt\/|__NUXT__|window\.__NUXT/ },
  { name: "React", category: "framework", html: /data-reactroot|react-dom(?:\.production)?(?:\.min)?\.js|\/_next\/static\/|__NEXT_DATA__|self\.__next_f/ },
  { name: "Vue", category: "framework", html: /data-v-[0-9a-f]{8}|__vue_app__|\bvue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js|\/_nuxt\// },
  { name: "Angular", category: "framework", html: new RegExp(String.raw`ng-version="${V}"|<app-root\b|\bng-app=`) },
  { name: "SvelteKit", category: "framework", html: /__sveltekit|data-sveltekit/ },
  { name: "Astro", category: "framework", generator: new RegExp(String.raw`Astro\s?v?${V}?`), html: /astro-island|data-astro-cid/ },
  { name: "Gatsby", category: "framework", html: /___gatsby|gatsby-chunk-mapping/ },
  { name: "Remix", category: "framework", html: /__remixContext|__remixManifest/ },
  // CMS / builders
  { name: "WordPress", category: "cms", generator: new RegExp(String.raw`WordPress\s?${V}?`), cookie: /^wordpress_|^wp-settings/, html: /\/wp-content\/|\/wp-includes\/|wp-json/ },
  { name: "Shopify", category: "cms", headers: { "x-shopid": true, "x-shopify-stage": true, "x-sorting-hat-shopid": true }, cookie: /^_shopify_|^cart_sig$/, html: /cdn\.shopify\.com|Shopify\.theme/ },
  { name: "Webflow", category: "cms", generator: /Webflow/, html: /data-wf-page|data-wf-site|website-files\.com/ },
  { name: "Wix", category: "cms", headers: { "x-wix-request-id": true }, generator: /Wix\.com/, html: /static\.wixstatic\.com|wix-bolt|_wixCIDX/ },
  { name: "Framer", category: "cms", generator: /Framer\s?(?<v>[\w.]{1,30})?/, html: /framerusercontent\.com|data-framer-/ },
  { name: "Squarespace", category: "cms", generator: /Squarespace/, html: /static1\.squarespace\.com/ },
  { name: "Drupal", category: "cms", headers: { "x-generator": /Drupal\s?(?<v>\d{1,2})?/, "x-drupal-cache": true }, generator: /Drupal\s?(?<v>\d{1,2})?/, html: /\/sites\/default\/files\// },
  { name: "Joomla", category: "cms", generator: /Joomla/ },
  { name: "Ghost", category: "cms", generator: new RegExp(String.raw`Ghost\s?${V}?`) },
  { name: "Hugo", category: "cms", generator: new RegExp(String.raw`Hugo\s?${V}?`) },
  // Hosting / CDN / server
  { name: "Vercel", category: "hosting", headers: { server: /^Vercel$/i, "x-vercel-id": true, "x-vercel-cache": true } },
  { name: "Netlify", category: "hosting", headers: { server: /^Netlify$/i, "x-nf-request-id": true } },
  { name: "GitHub Pages", category: "hosting", headers: { server: /^GitHub\.com$/i, "x-github-request-id": true } },
  { name: "Cloudflare", category: "cdn", headers: { server: /^cloudflare$/i, "cf-ray": true, "cf-cache-status": true } },
  { name: "Amazon CloudFront", category: "cdn", headers: { "x-amz-cf-id": true, via: /CloudFront/i } },
  { name: "Fastly", category: "cdn", headers: { "x-fastly-request-id": true, "x-served-by": /^cache-/i } },
  { name: "Akamai", category: "cdn", headers: { server: /AkamaiGHost/i, "x-akamai-transformed": true } },
  { name: "Google Frontend", category: "hosting", headers: { server: /^Google Frontend$/i } },
  { name: "nginx", category: "server", headers: { server: /^nginx(?:\/(?<v>[\d.]{1,20}))?/i } },
  { name: "Apache", category: "server", headers: { server: /^Apache(?:\/(?<v>[\d.]{1,20}))?/i } },
  { name: "LiteSpeed", category: "server", headers: { server: /^LiteSpeed/i } },
  { name: "Microsoft IIS", category: "server", headers: { server: /^Microsoft-IIS(?:\/(?<v>[\d.]{1,20}))?/i } },
  { name: "Express", category: "server", headers: { "x-powered-by": /^Express$/i } },
  { name: "PHP", category: "server", headers: { "x-powered-by": /PHP(?:\/(?<v>[\d.]{1,20}))?/i } },
  // 3D / XR
  { name: "Unity WebGL", category: "3d", html: /createUnityInstance|UnityLoader\.js|Build\/[\w.-]{1,100}\.loader\.js|\.(?:data|wasm|framework\.js)\.unityweb/ },
  { name: "three.js", category: "3d", html: new RegExp(String.raw`three@${V}|three(?:\.module)?(?:\.min)?\.js|__THREE__`) },
  { name: "Babylon.js", category: "3d", html: /cdn\.babylonjs\.com|babylon(?:\.max)?\.js/ },
  { name: "A-Frame", category: "3d", html: new RegExp(String.raw`aframe@${V}|aframe(?:\.min)?\.js|<a-scene\b`) },
  { name: "model-viewer", category: "3d", html: /<model-viewer\b/ },
  // Analítica y píxeles
  { name: "Google Analytics 4", category: "analytics", html: /googletagmanager\.com\/gtag\/js\?id=(?<id>G-[A-Z0-9]{4,12})|gtag\(\s{0,3}['"]config['"]\s{0,3},\s{0,3}['"](?<id2>G-[A-Z0-9]{4,12})/ },
  { name: "Universal Analytics (retirado)", category: "analytics", html: /google-analytics\.com\/(?:analytics|ga)\.js|['"](?<id>UA-\d{4,10}-\d{1,4})['"]/ },
  { name: "Google Tag Manager", category: "analytics", html: /googletagmanager\.com\/(?:gtm\.js|ns\.html)\?id=(?<id>GTM-[A-Z0-9]{4,10})|['"](?<id2>GTM-[A-Z0-9]{4,10})['"]/ },
  { name: "Google Ads", category: "marketing", html: /googleadservices\.com|['"](?<id>AW-\d{6,12})['"]/ },
  { name: "Meta Pixel", category: "marketing", html: /connect\.facebook\.net\/[\w]{2,10}\/fbevents\.js|fbq\(\s{0,3}['"]init['"]\s{0,3},\s{0,3}['"](?<id>\d{6,20})['"]/ },
  { name: "Hotjar", category: "analytics", html: /static\.hotjar\.com|hjid\s{0,3}[:=]\s{0,3}(?<id>\d{4,12})/ },
  { name: "Microsoft Clarity", category: "analytics", html: /clarity\.ms\/tag\/(?<id>[a-z0-9]{6,20})|www\.clarity\.ms/ },
  { name: "LinkedIn Insight Tag", category: "marketing", html: /snap\.licdn\.com\/li\.lms-analytics|_linkedin_partner_id\s{0,3}=\s{0,3}["']?(?<id>\d{3,12})/ },
  { name: "TikTok Pixel", category: "marketing", html: /analytics\.tiktok\.com/ },
  { name: "X (Twitter) Pixel", category: "marketing", html: /static\.ads-twitter\.com/ },
  { name: "Pinterest Tag", category: "marketing", html: /s\.pinimg\.com\/ct\// },
  { name: "HubSpot", category: "marketing", html: /js(?:-na1|-eu1)?\.hs-scripts\.com\/(?<id>\d{3,12})\.js|js\.hs-analytics\.net|js\.hsforms\.net/ },
  { name: "Intercom", category: "widget", html: /widget\.intercom\.io|js\.intercomcdn\.com/ },
  { name: "Crisp", category: "widget", html: /client\.crisp\.chat/ },
  { name: "Tawk.to", category: "widget", html: /embed\.tawk\.to/ },
  { name: "Zendesk", category: "widget", html: /static\.zdassets\.com/ },
  { name: "Plausible", category: "analytics", html: /plausible\.io\/js\// },
  { name: "Vercel Web Analytics", category: "analytics", html: /\/_vercel\/insights\/script\.js|va\.vercel-scripts\.com/ },
  { name: "Vercel Speed Insights", category: "analytics", html: /\/_vercel\/speed-insights\/script\.js/ },
  { name: "Segment", category: "analytics", html: /cdn\.segment\.com/ },
  { name: "Mixpanel", category: "analytics", html: /cdn\.mxpnl\.com|api-js\.mixpanel\.com/ },
  { name: "PostHog", category: "analytics", html: /[\w.]{0,20}posthog\.com/ },
  { name: "Sentry", category: "analytics", html: /browser\.sentry-cdn\.com|ingest(?:\.[a-z]{2})?\.sentry\.io/ },
  { name: "Yandex Metrica", category: "analytics", html: /mc\.yandex\.ru/ },
  { name: "Cookiebot", category: "security", html: /consent\.cookiebot\.com/ },
  { name: "OneTrust", category: "security", html: /cdn\.cookielaw\.org/ },
  { name: "Google reCAPTCHA", category: "security", html: /google\.com\/recaptcha|recaptcha\/api\.js/ },
  { name: "Cloudflare Turnstile", category: "security", html: /challenges\.cloudflare\.com\/turnstile/ },
  // Librerías y servicios
  { name: "jQuery", category: "library", html: new RegExp(String.raw`jquery[.-]${V}(?:\.min)?\.js|jquery@${V.replace("<v>", "<v2>")}|jquery(?:\.min)?\.js`) },
  { name: "Bootstrap", category: "library", html: new RegExp(String.raw`bootstrap@${V}|bootstrap(?:\.bundle)?(?:\.min)?\.(?:css|js)`) },
  { name: "Tailwind CSS", category: "library", html: /cdn\.tailwindcss\.com|tailwindcss/ },
  { name: "Google Fonts", category: "library", html: /fonts\.googleapis\.com|fonts\.gstatic\.com/ },
  { name: "Font Awesome", category: "library", html: /font-?awesome|kit\.fontawesome\.com/ },
  { name: "Stripe.js", category: "backend", html: /js\.stripe\.com/ },
  { name: "Supabase", category: "backend", html: /[a-z0-9]{20}\.supabase\.co/ },
  { name: "Firebase", category: "backend", html: new RegExp(String.raw`gstatic\.com\/firebasejs\/${V}|firebaseapp\.com|firebaseio\.com`) },
  { name: "YouTube embed", category: "widget", html: /youtube(?:-nocookie)?\.com\/embed\// },
  { name: "Vimeo embed", category: "widget", html: /player\.vimeo\.com/ },
  { name: "Calendly", category: "widget", html: /assets\.calendly\.com|calendly\.com\/[\w-]{1,60}/ },
  { name: "WhatsApp (enlace)", category: "widget", html: /wa\.me\/\d{6,15}|api\.whatsapp\.com\/send/ },
];

export interface FingerprintInput {
  headers: Record<string, string | string[]>;
  cookieNames: readonly string[];
  generator?: string;
  html: string;
}

function headerValue(h: Record<string, string | string[]>, name: string): string | undefined {
  const v = h[name];
  return Array.isArray(v) ? v.join(", ") : v;
}

function groups(m: RegExpExecArray | null): { v?: string; id?: string } {
  const g = m?.groups ?? {};
  const out: { v?: string; id?: string } = {};
  const v = g.v ?? g.v2;
  const id = g.id ?? g.id2;
  if (v !== undefined) out.v = v;
  if (id !== undefined) out.id = id;
  return out;
}

export function fingerprint(input: FingerprintInput): Tech[] {
  const found: Tech[] = [];
  for (const r of RULES) {
    const ev: string[] = [];
    let version: string | undefined;
    let id: string | undefined;
    for (const [name, test] of Object.entries(r.headers ?? {})) {
      const val = headerValue(input.headers, name);
      if (val === undefined) continue;
      if (test === true) ev.push(`header ${name}`);
      else {
        const m = test.exec(val);
        if (m) {
          ev.push(`header ${name}`);
          version ??= groups(m).v;
        }
      }
    }
    if (r.cookie && input.cookieNames.some((c) => r.cookie!.test(c))) ev.push("cookie");
    if (r.generator && input.generator !== undefined) {
      const m = r.generator.exec(input.generator);
      if (m) {
        ev.push("meta generator");
        version ??= groups(m).v;
      }
    }
    if (r.html) {
      const m = r.html.exec(input.html);
      if (m) {
        ev.push("html");
        const g = groups(m);
        version ??= g.v;
        id ??= g.id;
        // Si el primer match no traía id, buscamos uno que sí (ej. GA4 con varios patrones).
        if (id === undefined && /\?<id>/.test(r.html.source)) {
          const all = new RegExp(r.html.source, `${r.html.flags.replace("g", "")}g`);
          for (const mm of input.html.matchAll(all)) {
            const gg = groups(mm as RegExpExecArray);
            if (gg.id !== undefined) {
              id = gg.id;
              break;
            }
          }
        }
      }
    }
    if (ev.length === 0) continue;
    const t: Tech = { name: r.name, category: r.category, evidence: ev.join(", ") };
    if (version !== undefined) t.version = version;
    if (id !== undefined) t.id = id;
    found.push(t);
  }
  return found;
}
