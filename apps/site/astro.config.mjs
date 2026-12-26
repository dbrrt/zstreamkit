import sitemap from "@astrojs/sitemap";
import { defineConfig } from "astro/config";

export default defineConfig({
  site: "https://dbrrt.github.io",
  base: "/zstreamkit",
  trailingSlash: "always",
  // OpenMint builds /docs from the docs folder. See .github/workflows/pages.yml.
  // Astro does not prefix redirect targets with `base`.
  redirects: {
    "/guide": "/zstreamkit/docs/",
    "/reference": "/zstreamkit/docs/reference/http/",
  },
  devToolbar: { enabled: false },
  integrations: [sitemap()],
});
