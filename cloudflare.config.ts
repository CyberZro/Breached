import { defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "breached-cyberzro",
    compatibilityDate: "2026-12-07",
    domains: ["breached.cyberzro.com"],
    workersDev: false,
    previewUrls: false,
  },
});
