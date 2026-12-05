import { readFile } from "node:fs/promises";
import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";
const spec = JSON.parse(
  await readFile(new URL("../../docs/openapi.json", import.meta.url)),
);
const ajv = new Ajv2020({ strict: false });
addFormats(ajv);
const validators = new Map();
for (const [name, schema] of Object.entries(spec.components.schemas)) {
  validators.set(name, ajv.compile(schema));
}
const rules = Object.entries(spec.paths).flatMap(([path, verbs]) =>
  Object.entries(verbs).map(([verb, op]) => ({
    path,
    method: verb.toUpperCase(),
    match: new RegExp("^" + path.replace("{id}", "[^/]+") + "$"),
    input: op.requestBody?.content["application/json"].schema.$ref
      .split("/")
      .at(-1),
    output: op.responses["200"].content["application/json"].schema.$ref
      .split("/")
      .at(-1),
  })),
);
const seen = new Set();
function check(name, value) {
  const valid = validators.get(name);
  if (!valid(value))
    throw Error(name + " violates OpenAPI: " + ajv.errorsText(valid.errors));
}
export function validate(method, path, status, input, output) {
  const found = rules.find((r) => r.method === method && r.match.test(path));
  if (!found) throw Error("Undocumented route " + method + " " + path);
  if (status === 200) {
    if (found.input) check(found.input, input);
    check(found.output, output);
    seen.add(found.method + " " + found.path);
  } else check("Error", output);
}
export function allObserved() {
  for (const r of rules)
    if (!seen.has(r.method + " " + r.path))
      throw Error("No successful contract sample for " + r.path);
}
