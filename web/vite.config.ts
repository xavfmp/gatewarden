/** Construction de l'interface (vers dist/), du portail des membres (« --mode
 *  portal », vers dist-portal/), tous deux embarqués dans le binaire, et tests. */
import { svelte } from "@sveltejs/vite-plugin-svelte";
import { svelteTesting } from "@testing-library/svelte/vite";
import { defineConfig } from "vitest/config";

export default defineConfig(({ mode }) => ({
  plugins: [svelte(), svelteTesting()],
  // Aucune ressource externe : tout est servi par Gatewarden.
  // licences.md : textes des bibliothèques incluses, livrés avec l'image.
  // Le portail n'utilise aucune bibliothèque de plus.
  build: mode === "portal"
    ? { outDir: "dist-portal", emptyOutDir: true, rolldownOptions: { input: "portal.html" } }
    : { outDir: "dist", emptyOutDir: true, license: { fileName: "licences.md" } },
  server: { proxy: { "/api": "http://127.0.0.1:81" } },
  test: { environment: "jsdom" },
}));
