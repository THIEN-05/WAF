import { defineConfig, devices } from "@playwright/test";
export default defineConfig({
  testDir: "./tests", fullyParallel: true, reporter: "list", timeout: 30_000,
  use: { baseURL: "http://127.0.0.1:3100", trace: "retain-on-failure", ...devices["Desktop Chrome"] },
  webServer: { command: "node ./node_modules/next/dist/bin/next start -H 127.0.0.1 -p 3100", url: "http://127.0.0.1:3100/login", reuseExistingServer: !process.env.CI, timeout: 120_000 },
});
