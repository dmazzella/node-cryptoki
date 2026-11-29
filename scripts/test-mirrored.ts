import { spawnSync } from "node:child_process";

const patterns = process.argv.slice(2);
const result = spawnSync(process.execPath, ["tests/scripts/softhsm-run.ts", ...patterns], {
  cwd: new URL("../", import.meta.url),
  env: { ...process.env, NODE_CTYPES_NO_EXTERNAL_BUFFERS: "1" },
  stdio: "inherit",
});
if (result.error) throw result.error;
if (result.signal) throw new Error(`Mirrored tests terminated by ${result.signal}`);
if (result.status === null) throw new Error("Mirrored tests terminated without an exit status");
process.exitCode = result.status;
