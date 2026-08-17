import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// Two modes, one config:
//  - build (production): Django serves the built assets under /static/, so
//    base is /static/ (unchanged — production output is byte-identical to before).
//  - serve (npm run dev): the app lives at the dev-server root (base /), and a
//    proxy forwards backend paths to the backend. The browser only ever talks
//    to the Vite origin, so it's SAME-ORIGIN from its point of view: no CORS is
//    involved and the /start session cookie flows normally.
//
// The proxy rewrites the Origin header to the backend's own origin. The backend's
// OriginCheckMiddleware accepts only the portal or the crawler's own origin; in
// dev the browser's origin is the Vite server, so presenting the backend its own
// origin lets the request through WITHOUT relaxing any production config. All of
// the production CORS/cookie/origin lockdown (locked to the portal) is untouched;
// this proxy is dev-only tooling and production (Django-served, same-origin) never
// uses it. VITE_API_BASE_URL stays empty — requests are same-origin and proxied.
const backend = process.env.VITE_DEV_BACKEND ?? "http://localhost:8000";

function devProxy() {
  return {
    target: backend,
    changeOrigin: false,
    configure(proxy: { on: (e: string, cb: (req: { setHeader: (k: string, v: string) => void }) => void) => void }) {
      proxy.on("proxyReq", (proxyReq) => proxyReq.setHeader("origin", backend));
    },
  };
}

export default defineConfig(({ command }) => ({
  plugins: [react(), tailwindcss()],
  base: command === "build" ? "/static/" : "/",
  server: {
    proxy: {
      "/api": devProxy(),
      "/start": devProxy(),
      "/handoff-required": devProxy(),
      "/static": devProxy(), // only the Django handoff-error/required pages use this
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
  },
}));
