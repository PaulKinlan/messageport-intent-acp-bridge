import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  bridge,
  createLoopbackBytePipes,
  simulateNaiveJsonDataChannel,
} from "../public/lib/portwire.js";

async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

describe("portwire binary framing vs naive JSON.stringify DataChannel", () => {
  it("round-trips 32 KiB ArrayBuffer and Uint8Array losslessly across <= 15 KiB frames while JSON.stringify corrupts them", async () => {
    const pipes = createLoopbackBytePipes();
    const a = bridge(pipes.left);
    const b = bridge(pipes.right);

    const payload = new Uint8Array(32_768);
    for (let i = 0; i < payload.length; i++) payload[i] = (i * 29 + 7) & 0xff;
    const expectedHash = await sha256Hex(payload);

    const gotPromise = new Promise((resolve) => {
      b.port.onmessage = (event) => resolve(event.data);
    });

    a.port.postMessage({
      raw: payload.buffer.slice(0),
      view: payload.slice(0),
    });

    const got = await gotPromise;
    assert.ok(got.raw instanceof ArrayBuffer, "ArrayBuffer must survive intact");
    assert.ok(got.view instanceof Uint8Array, "Uint8Array must survive intact");
    assert.equal(await sha256Hex(new Uint8Array(got.raw)), expectedHash);
    assert.equal(await sha256Hex(got.view), expectedHash);
    assert.ok(a.counts.framesSent >= 3, "64 KiB total binary payload must be split into >= 3 frames");
    for (const f of pipes.wireFrames) {
      assert.ok(f.bytes <= 15001, `Frame size ${f.bytes} exceeded 15001 byte ceiling`);
    }

    const naive = simulateNaiveJsonDataChannel({
      raw: payload.buffer.slice(0),
      view: payload.slice(0, 32),
    });
    assert.deepEqual(naive.decoded.raw, {}, "Naive JSON.stringify silently destroys ArrayBuffer into {}");
    assert.equal(
      naive.decoded.view instanceof Uint8Array,
      false,
      "Naive JSON.stringify strips Uint8Array prototype"
    );

    a.close();
    b.close();
  });

  it("transfers a live nested MessagePort over the byte pipe while JSON.stringify drops it", async () => {
    const pipes = createLoopbackBytePipes();
    const a = bridge(pipes.left);
    const b = bridge(pipes.right);

    const inner = new MessageChannel();
    inner.port1.onmessage = (event) => {
      inner.port1.postMessage({ echoed: event.data.ping * 2 });
    };

    const replyPromise = new Promise((resolve) => {
      b.port.onmessage = (event) => {
        const remote = event.data.nestedPort;
        assert.ok(remote instanceof MessagePort);
        remote.onmessage = (msg) => resolve(msg.data);
        remote.postMessage({ ping: 21 });
      };
    });

    a.port.postMessage({ nestedPort: inner.port2 }, [inner.port2]);
    const reply = await replyPromise;
    assert.deepEqual(reply, { echoed: 42 });

    const dummy = new MessageChannel();
    const naive = simulateNaiveJsonDataChannel({ nestedPort: dummy.port2 });
    assert.deepEqual(naive.decoded.nestedPort, {});
    assert.equal(naive.decoded.nestedPort instanceof MessagePort, false);

    dummy.port1.close();
    dummy.port2.close();
    inner.port1.close();
    a.close();
    b.close();
  });

  it("streams ReadableStream byte chunks with pull back-pressure while JSON.stringify drops all bytes", async () => {
    const pipes = createLoopbackBytePipes();
    const a = bridge(pipes.left);
    const b = bridge(pipes.right);

    const chunks = [0, 1, 2, 3].map((idx) => {
      const buf = new Uint8Array(4096);
      buf.fill(idx + 10);
      return buf;
    });
    const combined = new Uint8Array(4 * 4096);
    chunks.forEach((c, idx) => combined.set(c, idx * 4096));
    const expectedHash = await sha256Hex(combined);

    let index = 0;
    const source = new ReadableStream({
      pull(controller) {
        if (index < chunks.length) controller.enqueue(chunks[index++]);
        else controller.close();
      },
    });

    const receivedHashPromise = new Promise((resolve, reject) => {
      b.port.onmessage = async (event) => {
        try {
          const remoteStream = event.data.stream;
          assert.ok(remoteStream instanceof ReadableStream);
          const reader = remoteStream.getReader();
          const out = [];
          let total = 0;
          for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            const u8 = value instanceof Uint8Array ? value : new Uint8Array(value);
            out.push(u8);
            total += u8.byteLength;
          }
          const merged = new Uint8Array(total);
          let off = 0;
          for (const part of out) {
            merged.set(part, off);
            off += part.byteLength;
          }
          resolve({ total, hash: await sha256Hex(merged) });
        } catch (err) {
          reject(err);
        }
      };
    });

    a.port.postMessage({ stream: source }, [source]);
    const res = await receivedHashPromise;
    assert.equal(res.total, 16384);
    assert.equal(res.hash, expectedHash);

    const dummyStream = new ReadableStream({ start(c) { c.close(); } });
    const naive = simulateNaiveJsonDataChannel({ stream: dummyStream });
    assert.deepEqual(naive.decoded.stream, {});
    assert.equal(naive.decoded.stream instanceof ReadableStream, false);

    a.close();
    b.close();
  });
});
