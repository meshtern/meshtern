import { defineConfig } from "@playwright/test";

export default defineConfig({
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
