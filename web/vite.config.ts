/** Construction de l'interface (vers dist/, embarqué dans le binaire) et tests. */
import { svelte } from "@sveltejs/vite-plugin-svelte";
import { svelteTesting } from "@testing-library/svelte/vite";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [svelte(), svelteTesting()],
  // Aucune ressource externe : tout est servi par Gatewarden.
  // licences.md : textes des bibliothèques incluses, livrés avec l'image.
  build: { outDir: "dist", emptyOutDir: true, license: { fileName: "licences.md" } },
  server: { proxy: { "/api": "http://127.0.0.1:81" } },
  test: { environment: "jsdom" },
});
