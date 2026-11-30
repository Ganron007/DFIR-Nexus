import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { resolve } from "path";

export default defineConfig({
  plugins: [react()],
  base: "/portal/app/",
  // Keep Vite's dependency cache inside the repository's single gitignored
  // scratch root. The default %TEMP% cache intermittently hits Windows EBUSY
  // during Vitest cleanup and violates the workspace temp-root rule.
  cacheDir: resolve(__dirname, "..", "scratch", "tmp", "vite"),
  resolve: {
    alias: {
      "@": resolve(__dirname, "src"),
    },
  },
  server: {
    port: 5173,
    proxy: {
      "/portal/api": {
        target: "http://127.0.0.1:4508",
        changeOrigin: true,
      },
      "/portal/health": {
        target: "http://127.0.0.1:4508",
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: "dist",
    sourcemap: true,
  },
});
