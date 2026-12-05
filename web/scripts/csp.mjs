import { readdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { createHash } from "node:crypto";
const hashes = new Set();
async function walk(dir) {
  for (const item of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, item.name);
    if (item.isDirectory()) await walk(path);
    else if (path.endsWith(".html")) {
      const html = await readFile(path, "utf8");
      for (const m of html.matchAll(
        /<script\b([^>]*)>([\s\S]*?)<\/script>/gi,
      )) {
        if (!/\bsrc\s*=/.test(m[1]) && m[2])
          hashes.add(
            "sha256-" + createHash("sha256").update(m[2]).digest("base64"),
          );
      }
    }
  }
}
await walk("out");
if (!hashes.size) throw Error("missing inline bootstrap scripts");
await writeFile("out/script-hashes.json", JSON.stringify([...hashes].sort()));
