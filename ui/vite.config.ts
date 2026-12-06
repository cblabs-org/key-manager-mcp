import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import { viteSingleFile } from "vite-plugin-singlefile";

const __dirname = fileURLToPath(new URL(".", import.meta.url));
const entry = process.env.VITE_UI_ENTRY ?? "vault";

const ENTRY_FILES: Record<string, string> = {
  vault: "vault.html",
  "unlock-card": "unlock-card.html",
};

const entryFile = ENTRY_FILES[entry];
if (!entryFile) {
  throw new Error(
    `Invalid VITE_UI_ENTRY=${JSON.stringify(entry)}. Expected "vault" or "unlock-card".`,
  );
}

export default defineConfig({
  plugins: [viteSingleFile()],
  build: {
    outDir: resolve(__dirname, "../key_manager/ui_dist"),
    emptyOutDir: false,
    assetsInlineLimit: 100_000_000,
    cssCodeSplit: false,
    target: "es2022",
    rollupOptions: {
      input: resolve(__dirname, entryFile),
    },
  },
});
