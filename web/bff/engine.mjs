/**
 * Canonical Upstream Bridge for Real Estate Valuation & Trade-Area Catchment GIS BFF.
 *
 * Eliminates duplicate JavaScript domain engines (`GIS-04`, `GIS-09`):
 * All `/cp/v1/*`, `/v1/*`, `/healthz`, and `/readyz` requests are routed to the
 * canonical Python API (`api/server.py` + `api/engine.py`).
 * When `GIS_API_UPSTREAM_URL` is not configured, the BFF automatically manages a
 * local child process running `api/server.py` on an ephemeral port.
 */

import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, "../..");
const VENV_PYTHON = path.join(REPO_ROOT, ".venv", "bin", "python");
const API_SERVER_SCRIPT = path.join(REPO_ROOT, "api", "server.py");

export function resolvePythonBinary() {
  if (process.env.PYTHON_BIN) {
    return process.env.PYTHON_BIN;
  }
  if (fs.existsSync(VENV_PYTHON)) {
    return VENV_PYTHON;
  }
  return "python3";
}

function getFreeLocalPort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
    srv.on("error", reject);
  });
}

async function waitForHealthz(baseUrl, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/healthz`);
      if (res.ok) {
        return;
      }
    } catch {
      // retry until server is listening
    }
    await new Promise((r) => setTimeout(r, 60));
  }
  throw new Error(`Canonical Python API failed to become healthy at ${baseUrl}`);
}

export async function createManagedPythonUpstream(explicitUrl) {
  const configured =
    explicitUrl ||
    process.env.GIS_API_UPSTREAM_URL ||
    process.env.API_UPSTREAM_URL ||
    process.env.GIS_API_URL ||
    "";
  if (configured.trim()) {
    return {
      baseUrl: configured.trim().replace(/\/+$/, ""),
      managed: false,
      close() {},
    };
  }

  const port = await getFreeLocalPort();
  const pythonBin = resolvePythonBinary();
  const child = spawn(pythonBin, [API_SERVER_SCRIPT, String(port)], {
    cwd: REPO_ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      GIS_API_QUIET: "1",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });

  const baseUrl = `http://127.0.0.1:${port}`;
  await waitForHealthz(baseUrl);

  const close = () => {
    if (!child.killed) {
      child.kill("SIGTERM");
    }
  };
  process.once("exit", close);

  return {
    baseUrl,
    managed: true,
    close,
  };
}

export function evaluateValuation(params = {}) {
  const pythonBin = resolvePythonBinary();
  const code =
    "import json, sys; from api.engine import evaluate_valuation_case; print(json.dumps(evaluate_valuation_case(**json.loads(sys.argv[1]))))";
  const out = execFileSync(pythonBin, ["-c", code, JSON.stringify(params)], {
    cwd: REPO_ROOT,
    encoding: "utf-8",
  });
  return JSON.parse(out);
}

export function evaluateCatchment(params = {}) {
  const pythonBin = resolvePythonBinary();
  const code =
    "import json, sys; from routing.isochrone_engine import compute_catchment_grid; print(json.dumps(compute_catchment_grid(**json.loads(sys.argv[1]))))";
  const out = execFileSync(pythonBin, ["-c", code, JSON.stringify(params)], {
    cwd: REPO_ROOT,
    encoding: "utf-8",
  });
  return JSON.parse(out);
}

