import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { createBffServer } from "../../web/bff/server.mjs";

const upstream = new URL(process.env.GIS_API_UPSTREAM_URL);
const {
  GIS_TEST_BFF_TOKEN: token,
  GIS_TEST_BFF_WRONG_AUDIENCE_TOKEN: wrongAudienceToken,
  GIS_TEST_BFF_HS256_TOKEN: devToken,
} = process.env;
assert.equal(upstream.origin, `http://127.0.0.1:${upstream.port}`);
assert.ok(token && wrongAudienceToken && devToken, "Disposable PostGIS fixture tokens are required");

const server = createBffServer();
server.listen(0, "127.0.0.1");
await once(server, "listening");
const origin = `http://127.0.0.1:${server.address().port}`;

try {
  const ready = await fetch(`${origin}/readyz`);
  assert.equal(ready.status, 200);
  const readiness = await ready.json();
  assert.equal(readiness.backend, "postgis");
  assert.equal(readiness.ready, true);

  const path = "/v1/valuations";
  const body = { subject_site_id: "subj-101", known_at: "2026-10-20", area_m2: 150 };
  const post = (payload, headers = {}) => fetch(`${origin}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(payload),
  });
  for (const [headers, error] of [
    [{ "X-Tenant-Id": "tenant-mitsui-stamp", "X-Actor-Id": "bff-fixture" }, "MISSING_BEARER_TOKEN"],
    [{ Authorization: `Bearer ${wrongAudienceToken}` }, "INVALID_JWT_CLAIMS"],
    [{ Authorization: `Bearer ${devToken}` }, "UNSUPPORTED_JWT_ALG"],
  ]) {
    const denied = await post(body, headers);
    assert.equal(denied.status, 401);
    assert.equal((await denied.json()).error, error);
  }

  const auth = { Authorization: `Bearer ${token}` };
  const headers = { ...auth, "Idempotency-Key": randomUUID() };
  const initial = await post(body, headers);
  assert.equal(initial.status, 200);
  const run = await initial.json();
  assert.equal(run.status, "completed");
  assert.deepEqual(run.adopted_ids, ["A", "B", "C", "E"]);
  assert.equal(run.total_man_yen, 2958.75);

  const replay = await post(body, headers);
  assert.equal(replay.status, 200);
  assert.deepEqual(await replay.json(), run);
  const conflict = await post({ ...body, area_m2: 160 }, headers);
  assert.equal(conflict.status, 409);
  assert.deepEqual(await conflict.json(), { error: "IDEMPOTENCY_PAYLOAD_MISMATCH" });

  const tilePath = "/v1/tiles/sales/12/3638/1612.mvt?release_id=rel-2026-q4&region_code=13101";
  const [tile, directTile] = await Promise.all([
    fetch(`${origin}${tilePath}`, { headers: auth }),
    fetch(`${upstream.origin}${tilePath}`, { headers: auth }),
  ]);
  assert.equal(tile.status, 200);
  assert.equal(directTile.status, 200);
  assert.equal(tile.headers.get("content-type"), "application/vnd.mapbox-vector-tile");
  assert.equal(tile.headers.get("cache-control"), "private, no-store");
  const tileBytes = Buffer.from(await tile.arrayBuffer());
  assert.ok(tileBytes.length > 0);
  assert.deepEqual(tileBytes, Buffer.from(await directTile.arrayBuffer()));

  console.log(JSON.stringify(run));
} finally {
  server.close();
}
