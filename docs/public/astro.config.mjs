// @ts-check
import { defineConfig } from "astro/config";
import mdx from "@astrojs/mdx";
import tailwindcss from "@tailwindcss/vite";
import remarkGfm from "remark-gfm";
import rehypeBaseLinks from "./src/plugins/rehype-base-links.mjs";
import theme from "./shiki.theme.json" with { type: "json" };

const base = "/ophan/";

export default defineConfig({
    site: "https://zsweiter.github.io",
    base,
    trailingSlash: "ignore",
    integrations: [mdx()],
    vite: {
        plugins: [tailwindcss()],
        server: {
            port: 8050,
            strictPort: true,
            allowedHosts: ["ophan.me", "ophan.dev"],
            hmr: {
                protocol: "ws",
                host: "localhost",
                port: 8050,
                path: "vite",
            },
        },
    },
    server: {
        port: 8050,
    },
    devToolbar: {
        enabled: false,
    },
    markdown: {
        shikiConfig: {
            // @ts-ignore
            theme: theme,
        },
        // @ts-ignore
        remarkPlugins: [remarkGfm],
        rehypePlugins: [[rehypeBaseLinks, { base }]],
    },
});
