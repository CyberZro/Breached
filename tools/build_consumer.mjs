import { execFileSync } from "node:child_process";
import {
  copyFile,
  mkdir,
  mkdtemp,
  realpath,
  rename,
  rm,
} from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  BUILD_OUTPUT_ROOT,
  getWorkerAssetsDir,
  getWorkerBundleDir,
  readBuildOutput,
  writeRootConfig,
  writeWorkerConfig,
} from "@cloudflare/build-output-utils";
import chromium from "@sparticuz/chromium";
import config from "../cloudflare.config.ts";
import { publicFiles } from "./consumer_assets.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const release = join(root, BUILD_OUTPUT_ROOT);
await rm(release, { recursive: true, force: true });
const stage = await mkdtemp(join(root, ".consumer-build-"));
try {
  const assetsDir = getWorkerAssetsDir(stage);
  const bundleDir = getWorkerBundleDir(stage);
  const entrypoint = join(root, config.worker.entrypoint);
  if ((await realpath(entrypoint)) !== entrypoint) {
    throw new Error("Worker entrypoint must not traverse a symlink");
  }
  await mkdir(bundleDir, { recursive: true });
  await copyFile(entrypoint, join(bundleDir, "index.mjs"));
  for (const name of [...publicFiles.keys(), "_headers"]) {
    const source = join(root, "consumer", name);
    if ((await realpath(source)) !== source) {
      throw new Error(
        `Public release file must not traverse a symlink: ${name}`,
      );
    }
    const destination = join(assetsDir, name);
    await mkdir(dirname(destination), { recursive: true });
    await copyFile(source, destination);
  }

  execFileSync(process.execPath, ["--test", "tools/test_consumer_api.mjs"], {
    cwd: root,
    stdio: "inherit",
  });
  execFileSync(process.execPath, [join(root, "tools/check_consumer.mjs")], {
    env: {
      ...process.env,
      CHROMIUM_BIN:
        process.env.CHROMIUM_BIN || (await chromium.executablePath()),
      CONSUMER_SITE_DIR: assetsDir,
    },
    stdio: "inherit",
  });

  await writeWorkerConfig({
    root: stage,
    config: config.worker,
    manifest: {
      type: "complete",
      mainModule: "index.mjs",
      modules: { "index.mjs": { type: "esm" } },
    },
  });
  await writeRootConfig({ root: stage, buildContext: { isPreview: false } });
  await readBuildOutput(stage);
  await mkdir(dirname(release), { recursive: true });
  await rename(join(stage, BUILD_OUTPUT_ROOT), release);
  console.log(
    `Prepared the tested Worker and ${publicFiles.size} public files with their response headers.`,
  );
} finally {
  await rm(stage, { recursive: true, force: true });
}
