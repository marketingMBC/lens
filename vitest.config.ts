import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["tests/**/*.test.ts", "src/**/*.test.ts"],
    // Cada archivo corre en su propio proceso: los tests de entorno (§2.2) mutan process.env.
    pool: "forks",
    testTimeout: 20_000,
  },
});
