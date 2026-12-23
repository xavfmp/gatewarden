/** Construction de l'interface (vers dist/, embarqué dans le binaire) et tests. */
import { svelte } from "@sveltejs/vite-plugin-svelte";
import { svelteTesting } from "@testing-library/svelte/vite";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [svelte(), svelteTesting()],
  // Aucune ressource externe : tout est servi par Gatewarden.
  build: { outDir: "dist", emptyOutDir: true },
  server: { proxy: { "/api": "http://127.0.0.1:81" } },
  test: { environment: "jsdom" },
});
