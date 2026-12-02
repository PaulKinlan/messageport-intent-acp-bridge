// Binary framing transport for MessagePort, ArrayBuffer, typed arrays, and
// ReadableStream/WritableStream over an ordered byte pipe (such as WebRTC
// RTCDataChannel capped at 16 KiB per frame).
// Adapted from port-authority/sites/shared/portwire.js with strict typing and
// loopback comparison utilities.

/** @typedef {{ send: (bytes: Uint8Array) => void | Promise<void>, close: () => void, onmessage?: (data: ArrayBuffer | Uint8Array) => void, onclose?: () => void }} BytePipe */

const FRAME = 15000;
const MAX_MESSAGE = 16 << 20;
const VIEWS = [
  "Int8Array",
  "Uint8Array",
  "Uint8ClampedArray",
  "Int16Array",
  "Uint16Array",
  "Int32Array",
  "Uint32Array",
  "Float32Array",
  "Float64Array",
  "BigInt64Array",
  "BigUint64Array",
  "DataView",
];

/** @param {string} key */
const flip = (key) =>
  key === "0" ? key : (key[0] === "L" ? "R" : "L") + key.slice(1);

/** @param {unknown} value */
const kind = (value) => Object.prototype.toString.call(value).slice(8, -1);

/** @param {unknown} err */
const errorText = (err) => {
  if (err && typeof err === "object" && "message" in err) {
    return String(/** @type {{ message?: unknown }} */ (err).message || "closed");
  }
  return String(err || "closed");
};

/**
 * Wraps an ordered byte pipe in a real MessagePort that preserves binary views,
 * nested MessagePorts, and pull-based ReadableStreams.
 * @param {BytePipe} pipe
 * @param {{ onerror?: (err: Error) => void, onclose?: (err?: unknown) => void }} [options]
 */
export function bridge(pipe, { onerror = () => {}, onclose = () => {} } = {}) {
  let made = 0;
  let closed = false;
  /** @type {Map<string, MessagePort>} */
  const ports = new Map();
  /** @type {Map<string, { reader: ReadableStreamDefaultReader<unknown>, credit: number, wake: (() => void) | null, over: boolean }>} */
  const sources = new Map();
  /** @type {Map<string, { controller: ReadableStreamDefaultController<unknown> | null, pulled: (() => void) | null }>} */
  const readers = new Map();
  /** @type {Map<string, { writer: WritableStreamDefaultWriter<unknown>, chain: Promise<void>, over: boolean }>} */
  const sinks = new Map();
  /** @type {Map<string, { controller: WritableStreamDefaultController | null, waiting: Array<{ resolve: () => void, reject: (err: Error) => void }> }>} */
  const writers = new Map();
  const stats = { sent: 0, received: 0, framesSent: 0, framesReceived: 0 };

  let line = Promise.resolve();

  /**
   * @param {Record<string, unknown>} message
   * @param {Uint8Array[]} [blobs]
   */
  const post = (message, blobs = []) => {
    if (closed) return Promise.resolve();
    const head = new TextEncoder().encode(
      JSON.stringify({ m: message, b: blobs.map((b) => b.byteLength) })
    );
    const totalBlobBytes = blobs.reduce((sum, b) => sum + b.byteLength, 0);
    const whole = new Uint8Array(4 + head.byteLength + totalBlobBytes);
    new DataView(whole.buffer).setUint32(0, head.byteLength);
    whole.set(head, 4);
    let at = 4 + head.byteLength;
    for (const b of blobs) {
      whole.set(b, at);
      at += b.byteLength;
    }
    line = line
      .then(async () => {
        for (let i = 0; i < whole.byteLength && !closed; i += FRAME) {
          const sliceLen = Math.min(FRAME, whole.byteLength - i);
          const frame = new Uint8Array(sliceLen + 1);
          frame[0] = i + FRAME >= whole.byteLength ? 1 : 0;
          frame.set(whole.subarray(i, i + sliceLen), 1);
          stats.sent += frame.byteLength;
          stats.framesSent += 1;
          await pipe.send(frame);
        }
      })
      .catch((err) => shut(err));
    return line;
  };

  /** @type {Uint8Array[]} */
  let parts = [];
  let partsBytes = 0;

  pipe.onmessage = (data) => {
    const frame = data instanceof Uint8Array ? data : new Uint8Array(data);
    if (!frame.byteLength) return;
    stats.received += frame.byteLength;
    stats.framesReceived += 1;
    const chunk = frame.subarray(1);
    partsBytes += chunk.byteLength;
    if (partsBytes > MAX_MESSAGE) {
      parts = [];
      partsBytes = 0;
      onerror(new Error("message exceeds size limit"));
      return;
    }
    parts.push(chunk);
    if (!frame[0]) return;
    const whole = new Uint8Array(partsBytes);
    let at = 0;
    for (const p of parts) {
      whole.set(p, at);
      at += p.byteLength;
    }
    parts = [];
    partsBytes = 0;
    try {
      if (whole.byteLength < 4) throw new Error("truncated message");
      const headLength = new DataView(whole.buffer).getUint32(0);
      if (4 + headLength > whole.byteLength) throw new Error("truncated header");
      const head = JSON.parse(
        new TextDecoder().decode(whole.subarray(4, 4 + headLength))
      );
      if (!head || !Array.isArray(head.b)) throw new Error("malformed header");
      let from = 4 + headLength;
      /** @type {Uint8Array[]} */
      const blobs = head.b.map((/** @type {number} */ length) => {
        if (
          !Number.isInteger(length) ||
          length < 0 ||
          from + length > whole.byteLength
        ) {
          throw new Error("invalid blob length");
        }
        const b = whole.slice(from, from + length);
        from += length;
        return b;
      });
      receive(head.m, blobs);
    } catch (err) {
      onerror(err instanceof Error ? err : new Error(String(err)));
    }
  };
  pipe.onclose = () => shut();

  /**
   * @param {unknown} value
   * @param {Uint8Array[]} blobs
   * @param {Set<unknown>} [seen]
   * @param {Set<MessagePort> | null} [encodedPorts]
   * @returns {unknown}
   */
  function encode(value, blobs, seen = new Set(), encodedPorts = null) {
    if (
      value === null ||
      typeof value === "boolean" ||
      typeof value === "string"
    ) {
      return value;
    }
    if (typeof value === "number") {
      return Number.isFinite(value) && !Object.is(value, -0)
        ? value
        : ["n", String(Object.is(value, -0) ? "-0" : value)];
    }
    if (value === undefined) return ["u"];
    if (typeof value === "bigint") return ["i", String(value)];
    if (typeof value !== "object") {
      throw new Error(`a ${typeof value} cannot cross`);
    }
    if (value instanceof MessagePort) {
      encodedPorts?.add(value);
      return ["p", flip(carry(value))];
    }
    if (value instanceof ReadableStream) return ["r", flip(readFor(value))];
    if (value instanceof WritableStream) return ["w", flip(writeFor(value))];
    const type = kind(value);
    if (type === "ArrayBuffer") {
      blobs.push(new Uint8Array(/** @type {ArrayBuffer} */ (value)));
      return ["b", blobs.length - 1];
    }
    if (ArrayBuffer.isView(value)) {
      if (kind(value.buffer) !== "ArrayBuffer") {
        throw new Error("shared memory cannot cross");
      }
      blobs.push(
        new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
      );
      return [
        "t",
        VIEWS.includes(type) ? type : "Uint8Array",
        blobs.length - 1,
      ];
    }
    if (type === "Date") {
      return ["d", /** @type {Date} */ (value).getTime()];
    }
    if (value instanceof Error) return ["e", value.name, value.message];
    if (seen.has(value)) {
      throw new Error("a value that contains itself cannot cross");
    }
    seen.add(value);
    let out;
    if (Array.isArray(value)) {
      out = [
        "a",
        value.map((item) => encode(item, blobs, seen, encodedPorts)),
      ];
    } else if (type === "Map") {
      out = [
        "M",
        [.../** @type {Map<unknown, unknown>} */ (value)].map(([k, v]) => [
          encode(k, blobs, seen, encodedPorts),
          encode(v, blobs, seen, encodedPorts),
        ]),
      ];
    } else if (type === "Set") {
      out = [
        "S",
        [.../** @type {Set<unknown>} */ (value)].map((item) =>
          encode(item, blobs, seen, encodedPorts)
        ),
      ];
    } else if (type === "Object") {
      out = [
        "o",
        Object.fromEntries(
          Object.entries(/** @type {Record<string, unknown>} */ (value)).map(
            ([k, v]) => [k, encode(v, blobs, seen, encodedPorts)]
          )
        ),
      ];
    } else {
      throw new Error(`a ${type} cannot cross`);
    }
    seen.delete(value);
    return out;
  }

  /**
   * @param {unknown} node
   * @param {Uint8Array[]} blobs
   * @param {Transferable[]} transfer
   * @returns {unknown}
   */
  function decode(node, blobs, transfer) {
    if (!Array.isArray(node)) return node;
    const [tag, a, b] = node;
    switch (tag) {
      case "n":
        return a === "-0" ? -0 : Number(a);
      case "u":
        return undefined;
      case "i":
        return BigInt(a);
      case "d":
        return new Date(a);
      case "e": {
        const err = new Error(b);
        err.name = a;
        return err;
      }
      case "a":
        return a.map((/** @type {unknown} */ item) =>
          decode(item, blobs, transfer)
        );
      case "M":
        return new Map(
          a.map((/** @type {[unknown, unknown]} */ [k, v]) => [
            decode(k, blobs, transfer),
            decode(v, blobs, transfer),
          ])
        );
      case "S":
        return new Set(
          a.map((/** @type {unknown} */ item) => decode(item, blobs, transfer))
        );
      case "o":
        return Object.fromEntries(
          Object.entries(a).map(([k, v]) => [k, decode(v, blobs, transfer)])
        );
      case "b": {
        const bytes = blobs[a];
        if (!bytes) throw new Error("missing bytes on the wire");
        transfer.push(bytes.buffer);
        return bytes.buffer;
      }
      case "t": {
        if (!VIEWS.includes(a)) throw new Error("unknown typed array on the wire");
        const bytes = blobs[b];
        if (!bytes) throw new Error("missing bytes on the wire");
        transfer.push(bytes.buffer);
        if (a === "DataView") return new DataView(bytes.buffer);
        const ViewCtor = /** @type {any} */ (globalThis)[a];
        return new ViewCtor(
          bytes.buffer,
          0,
          bytes.byteLength / (ViewCtor.BYTES_PER_ELEMENT || 1)
        );
      }
      case "p": {
        const { port1, port2 } = new MessageChannel();
        carry(port1, a);
        transfer.push(port2);
        return port2;
      }
      case "r": {
        const stream = readerFor(a);
        transfer.push(/** @type {any} */ (stream));
        return stream;
      }
      case "w": {
        const stream = writerFor(a);
        transfer.push(/** @type {any} */ (stream));
        return stream;
      }
      default:
        throw new Error("unknown value on the wire");
    }
  }

  /**
   * @param {Record<string, unknown>} message
   * @param {unknown} value
   * @param {readonly MessagePort[]} [extraPorts]
   */
  const pack = (message, value, extraPorts = []) => {
    /** @type {Uint8Array[]} */
    const blobs = [];
    /** @type {Set<MessagePort>} */
    const encodedPorts = new Set();
    try {
      message.v = encode(value, blobs, new Set(), encodedPorts);
    } catch (err) {
      onerror(err instanceof Error ? err : new Error(String(err)));
      return null;
    }
    const ps = [...extraPorts]
      .filter((p) => !encodedPorts.has(p) && !p.onmessage)
      .map((p) => flip(carry(p)));
    if (ps.length) message.ps = ps;
    return post(message, blobs);
  };

  /**
   * @param {MessagePort} port
   * @param {string} [key]
   */
  function carry(port, key = "L" + ++made) {
    ports.set(key, port);
    port.onmessage = (event) => {
      pack({ t: "m", p: flip(key) }, event.data, event.ports || []);
    };
    port.addEventListener?.("close", () => {
      if (ports.delete(key)) post({ t: "pc", p: flip(key) });
    });
    return key;
  }

  /**
   * @param {ReadableStream<unknown>} stream
   * @param {string} [key]
   */
  function readFor(stream, key = "L" + ++made) {
    const reader = stream.getReader();
    const source = {
      reader,
      credit: 0,
      /** @type {(() => void) | null} */ wake: null,
      over: false,
    };
    sources.set(key, source);
    (async () => {
      try {
        for (;;) {
          while (!source.credit && !source.over) {
            await new Promise((resolve) => {
              source.wake = /** @type {() => void} */ (resolve);
            });
          }
          if (source.over) return;
          const { value, done } = await reader.read();
          if (source.over) return;
          if (done) {
            post({ t: "se", s: flip(key) });
            break;
          }
          source.credit--;
          const sent = pack({ t: "sc", s: flip(key) }, value);
          if (!sent) throw new Error("a chunk of the stream could not cross");
          await sent;
        }
      } catch (err) {
        if (!source.over) post({ t: "sx", s: flip(key), e: errorText(err) });
        reader.cancel(err).catch(() => {});
      }
      sources.delete(key);
    })();
    return key;
  }

  /** @param {string} key */
  function readerFor(key) {
    const entry = {
      /** @type {ReadableStreamDefaultController<unknown> | null} */
      controller: null,
      /** @type {(() => void) | null} */
      pulled: null,
    };
    readers.set(key, entry);
    return new ReadableStream(
      {
        start(controller) {
          entry.controller = controller;
        },
        pull() {
          post({ t: "sp", s: flip(key) });
          return new Promise((resolve) => {
            entry.pulled = /** @type {() => void} */ (resolve);
          });
        },
        cancel(reason) {
          readers.delete(key);
          post({ t: "sq", s: flip(key), e: errorText(reason) });
        },
      },
      { highWaterMark: 1 }
    );
  }

  /**
   * @param {WritableStream<unknown>} stream
   * @param {string} [key]
   */
  function writeFor(stream, key = "L" + ++made) {
    const writer = stream.getWriter();
    const sink = { writer, chain: Promise.resolve(), over: false };
    sinks.set(key, sink);
    /** @param {unknown} err */
    const failed = (err) => {
      if (sink.over) return;
      sink.over = true;
      sinks.delete(key);
      post({ t: "wx", s: flip(key), e: errorText(err) });
    };
    writer.closed.catch(failed);
    return key;
  }

  /** @param {string} key */
  function writerFor(key) {
    const entry = {
      /** @type {WritableStreamDefaultController | null} */
      controller: null,
      /** @type {Array<{ resolve: () => void, reject: (err: Error) => void }>} */
      waiting: [],
    };
    writers.set(key, entry);
    const answered = () =>
      new Promise((resolve, reject) => {
        entry.waiting.push({
          resolve: /** @type {() => void} */ (resolve),
          reject,
        });
      });
    return new WritableStream({
      start(controller) {
        entry.controller = controller;
      },
      write(chunk) {
        if (!pack({ t: "wc", s: flip(key) }, chunk)) {
          throw new Error("that chunk cannot cross");
        }
        return answered();
      },
      close() {
        post({ t: "we", s: flip(key) });
        return answered();
      },
      abort(reason) {
        writers.delete(key);
        post({ t: "wq", s: flip(key), e: errorText(reason) });
      },
    });
  }

  /**
   * @param {Record<string, any>} message
   * @param {Uint8Array[]} blobs
   */
  function receive(message, blobs) {
    const key = String(message.p || message.s || "");
    const value = () => {
      /** @type {Transferable[]} */
      const transfer = [];
      return /** @type {[unknown, Transferable[]]} */ ([
        decode(message.v, blobs, transfer),
        transfer,
      ]);
    };
    switch (message.t) {
      case "m": {
        const port = ports.get(key);
        if (port) {
          const [v, transfer] = value();
          for (const extraKey of message.ps || []) {
            const { port1, port2 } = new MessageChannel();
            carry(port1, extraKey);
            transfer.push(port2);
          }
          port.postMessage(v, transfer);
        }
        break;
      }
      case "pc": {
        const port = ports.get(key);
        if (port) {
          ports.delete(key);
          port.close();
        }
        break;
      }
      case "sp": {
        const source = sources.get(key);
        if (source) {
          source.credit++;
          source.wake?.();
        }
        break;
      }
      case "sq": {
        const source = sources.get(key);
        if (source) {
          source.over = true;
          source.wake?.();
          sources.delete(key);
          source.reader.cancel(message.e).catch(() => {});
        }
        break;
      }
      case "sc": {
        const entry = readers.get(key);
        if (entry && entry.controller) {
          entry.controller.enqueue(value()[0]);
          entry.pulled?.();
        }
        break;
      }
      case "se": {
        const entry = readers.get(key);
        if (entry && entry.controller) {
          readers.delete(key);
          entry.controller.close();
          entry.pulled?.();
        }
        break;
      }
      case "sx": {
        const entry = readers.get(key);
        if (entry && entry.controller) {
          readers.delete(key);
          entry.controller.error(new Error(message.e));
          entry.pulled?.();
        }
        break;
      }
      case "wc":
      case "we": {
        const sink = sinks.get(key);
        if (!sink) break;
        const chunk = message.t === "wc" ? value()[0] : null;
        sink.chain = sink.chain
          .then(() =>
            message.t === "wc"
              ? sink.writer.write(chunk)
              : sink.writer.close()
          )
          .then(
            () => {
              if (!sink.over) post({ t: "wa", s: flip(key) });
              if (message.t === "we") {
                sink.over = true;
                sinks.delete(key);
              }
            },
            (err) => {
              if (!sink.over) {
                sink.over = true;
                sinks.delete(key);
                post({ t: "wx", s: flip(key), e: errorText(err) });
              }
            }
          );
        break;
      }
      case "wq": {
        const sink = sinks.get(key);
        if (sink) {
          sink.over = true;
          sinks.delete(key);
          sink.writer.abort(message.e).catch(() => {});
        }
        break;
      }
      case "wa": {
        writers.get(key)?.waiting.shift()?.resolve();
        break;
      }
      case "wx": {
        const entry = writers.get(key);
        if (!entry) break;
        writers.delete(key);
        const err = new Error(message.e);
        for (const w of entry.waiting) w.reject(err);
        try {
          entry.controller?.error(err);
        } catch {}
        break;
      }
    }
  }

  /** @param {unknown} [err] */
  function shut(err) {
    if (closed) return;
    closed = true;
    const gone = new Error(
      err ? errorText(err) : "the connection to the other side closed"
    );
    for (const port of ports.values()) {
      try {
        port.close();
      } catch {}
    }
    for (const source of sources.values()) {
      source.over = true;
      source.wake?.();
      source.reader.cancel(gone).catch(() => {});
    }
    for (const entry of readers.values()) {
      try {
        entry.controller?.error(gone);
      } catch {}
      entry.pulled?.();
    }
    for (const sink of sinks.values()) {
      sink.over = true;
      sink.writer.abort(gone).catch(() => {});
    }
    for (const entry of writers.values()) {
      for (const w of entry.waiting) w.reject(gone);
      try {
        entry.controller?.error(gone);
      } catch {}
    }
    ports.clear();
    sources.clear();
    readers.clear();
    sinks.clear();
    writers.clear();
    try {
      pipe.close();
    } catch {}
    onclose(err);
  }

  const { port1, port2 } = new MessageChannel();
  carry(port1, "0");
  return {
    port: port2,
    close: () => shut(),
    get closed() {
      return closed;
    },
    get counts() {
      return {
        ports: Math.max(0, ports.size - 1),
        streams: sources.size + readers.size + sinks.size + writers.size,
        ...stats,
      };
    },
  };
}

/**
 * Creates a pair of in-memory byte pipes simulating an ordered RTCDataChannel
 * with a strict 16 KiB frame ceiling.
 */
export function createLoopbackBytePipes() {
  let closed = false;
  /** @type {Array<{ dir: "A->B" | "B->A", bytes: number, isFinal: boolean }>} */
  const wireFrames = [];

  /** @type {BytePipe} */
  const left = {
    send(bytes) {
      if (closed) return;
      const copy = new Uint8Array(bytes);
      if (copy.byteLength > 16384) {
        throw new Error(`Frame ${copy.byteLength} exceeds 16 KiB DataChannel limit`);
      }
      wireFrames.push({
        dir: "A->B",
        bytes: copy.byteLength,
        isFinal: copy[0] === 1,
      });
      queueMicrotask(() => {
        if (!closed) right.onmessage?.(copy);
      });
    },
    close() {
      if (closed) return;
      closed = true;
      queueMicrotask(() => right.onclose?.());
    },
  };

  /** @type {BytePipe} */
  const right = {
    send(bytes) {
      if (closed) return;
      const copy = new Uint8Array(bytes);
      if (copy.byteLength > 16384) {
        throw new Error(`Frame ${copy.byteLength} exceeds 16 KiB DataChannel limit`);
      }
      wireFrames.push({
        dir: "B->A",
        bytes: copy.byteLength,
        isFinal: copy[0] === 1,
      });
      queueMicrotask(() => {
        if (!closed) left.onmessage?.(copy);
      });
    },
    close() {
      if (closed) return;
      closed = true;
      queueMicrotask(() => left.onclose?.());
    },
  };

  return { left, right, wireFrames };
}

/**
 * Simulates a naive JSON.stringify / JSON.parse WebRTC DataChannel bridge
 * (matching hub.js:rtcLine) to measure silent corruption of binary buffers,
 * MessagePorts, and ReadableStreams.
 * @param {unknown} payload
 */
export function simulateNaiveJsonDataChannel(payload) {
  const wireText = JSON.stringify(payload);
  const wireBytes = new TextEncoder().encode(wireText).byteLength;
  const decoded = JSON.parse(wireText);
  return {
    wireTextPreview: wireText.slice(0, 160),
    wireBytes,
    decoded,
  };
}
