import { resolve } from "path";
import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      "@": resolve(__dirname, "src"),
    },
  },
  test: {
    pool: "forks",
    // Windows intermittently locks Vite/Vitest's shared transform temp file
    // when several fork workers clean it up at once (EBUSY). One worker keeps
    // every assertion and removes the cross-worker temp race.
    poolOptions: { forks: { minForks: 1, maxForks: 1 } },
    environment: "jsdom",
    globals: true,
    include: ["src/**/*.test.ts", "src/**/*.test.tsx"],
    setupFiles: ["./src/test-setup.ts"],
  },
});
