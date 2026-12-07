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
import chromium from "@sparticuz/chromium";
import { publicFiles } from "./consumer_assets.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const release = join(root, ".consumer-release");
await rm(release, { recursive: true, force: true });
const stage = await mkdtemp(join(root, ".consumer-build-"));
try {
  for (const name of [...publicFiles.keys(), "_headers"]) {
    const source = join(root, "consumer", name);
    if ((await realpath(source)) !== source) {
      throw new Error(
        `Public release file must not traverse a symlink: ${name}`,
      );
    }
    const destination = join(stage, name);
    await mkdir(dirname(destination), { recursive: true });
    await copyFile(source, destination);
  }

  execFileSync(process.execPath, [join(root, "tools/check_consumer.mjs")], {
    env: {
      ...process.env,
      CHROMIUM_BIN:
        process.env.CHROMIUM_BIN || (await chromium.executablePath()),
      CONSUMER_SITE_DIR: stage,
    },
    stdio: "inherit",
  });
  await rename(stage, release);
  console.log(
    `Prepared ${publicFiles.size} tested consumer assets and the Cloudflare header rules.`,
  );
} finally {
  await rm(stage, { recursive: true, force: true });
}
