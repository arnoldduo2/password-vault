// SPDX-License-Identifier: GPL-3.0-only

const { defineConfig } = require("@playwright/test");

module.exports = defineConfig({
  testDir: __dirname,
  testMatch: "*.spec.js",
  timeout: 60_000,
  expect: { timeout: 10_000 },
  // Each test has its own browser; two at a time keep the timings steady.
  workers: 2,
  fullyParallel: true,
  retries: 0,
  reporter: "list",
});
