import { bindings, defineConfig, triggers } from "cf/config";

export default defineConfig({
  worker: {
    name: "breached-cyberzro",
    entrypoint: "consumer-worker/index.mjs",
    compatibilityDate: "2026-12-07",
    domains: ["breached.cyberzro.com"],
    workersDev: false,
    previewUrls: false,
    assets: {
      htmlHandling: "auto-trailing-slash",
      notFoundHandling: "none",
      runWorkerFirst: ["/api/*"],
    },
    env: {
      ASSETS: bindings.assets(),
      LOOKUP_DB: bindings.d1({
        id: "1ef57480-a1af-460a-a618-0176e996cd4a",
        name: "breached-lookup-verification",
      }),
    },
    triggers: [triggers.scheduled({ schedule: "17 * * * *" })],
  },
});
