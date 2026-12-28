/**
 * A tunnel carries every byte even when the receiving side reads slowly. Runs
 * the real netd on a unix socket, allowed to reach a local server only.
 */
import { afterAll, beforeAll, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createConnection, createServer, type AddressInfo, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Far more than the send buffers on the way can hold.
const payload = Buffer.alloc(32 * 1024 * 1024);
for (let i = 0; i < payload.length; i += 4) payload.writeUInt32LE(i, i);

let dir = "";
let netd: ReturnType<typeof Bun.spawn> | undefined;

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), "netd-tunnel-"));
  netd = Bun.spawn([process.execPath, join(import.meta.dir, "../netd/netd.ts"), "serve", "--socket", join(dir, "n.sock")], {
    env: { ...process.env, HOME: dir, NETD_ALLOW: "127.0.0.1", NETD_CAVEATS: "" },
    stdout: "ignore",
    stderr: "ignore",
  });
  for (let i = 0; i < 100 && !existsSync(join(dir, "n.sock")); i++) await Bun.sleep(50);
});

afterAll(async () => {
  netd?.kill();
  await netd?.exited;
  rmSync(dir, { recursive: true, force: true });
});

/** Start a local server for one connection and open a tunnel to it through netd. */
async function tunnel(onUpstream: (socket: Socket) => void): Promise<{ client: Socket; stop: () => void }> {
  const server = createServer(onUpstream);
  await new Promise<void>((ready) => server.listen(0, "127.0.0.1", ready));
  const { port } = server.address() as AddressInfo;
  const client = createConnection(join(dir, "n.sock"));
  client.write(`CONNECT 127.0.0.1:${port} HTTP/1.1\r\n\r\n`);
  return { client, stop: () => server.close() };
}

/** Read to the end, resting before the first bytes and again part of the way. */
async function readSlowly(socket: Socket): Promise<Buffer> {
  await Bun.sleep(300);
  const chunks: Buffer[] = [];
  let size = 0;
  let rested = false;
  for await (const chunk of socket) {
    chunks.push(chunk as Buffer);
    size += (chunk as Buffer).length;
    if (!rested && size > payload.length / 4) {
      rested = true;
      await Bun.sleep(300);
    }
  }
  return Buffer.concat(chunks);
}

test("a download reaches a slow client whole, though the server closes at once", async () => {
  const { client, stop } = await tunnel((upstream) => upstream.end(payload));
  const received = await readSlowly(client);
  stop();
  const body = received.subarray(received.indexOf("\r\n\r\n") + 4);
  expect(received.subarray(0, 12).toString()).toBe("HTTP/1.1 200");
  expect(body.length).toBe(payload.length);
  expect(body.equals(payload)).toBe(true);
}, 30_000);

test("an upload reaches a slow server whole", async () => {
  const uploaded = Promise.withResolvers<Buffer>();
  const { client, stop } = await tunnel((upstream) => {
    readSlowly(upstream).then(uploaded.resolve, uploaded.reject);
  });
  await new Promise((opened) => client.once("data", opened));
  client.end(payload);
  const received = await uploaded.promise;
  stop();
  expect(received.length).toBe(payload.length);
  expect(received.equals(payload)).toBe(true);
}, 30_000);
