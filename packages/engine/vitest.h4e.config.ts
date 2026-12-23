import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    include: ["tests/h4e.acceptance.ts"],
    maxWorkers: 1,
    testTimeout: 120_000,
  },
});
