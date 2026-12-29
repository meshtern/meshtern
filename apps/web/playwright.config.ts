import { tmpdir } from "node:os";
import { join } from "node:path";
import { defineConfig } from "@playwright/test";

export default defineConfig({
  outputDir: process.platform === "linux" && import.meta.dirname.startsWith("/mnt/")
    ? join(tmpdir(), "meshtern-playwright-results") : undefined,
  testDir: "tests",
  tsconfig: "./tsconfig.json",
  timeout: 90_000,
  workers: 1,
  use: {
    channel: process.env.MESHTERN_BROWSER ?? (process.platform === "win32" ? "msedge" : undefined),
    headless: true,
    ignoreHTTPSErrors: true,
    viewport: { width: 1586, height: 992 },
    locale: "zh-CN",
  },
});
