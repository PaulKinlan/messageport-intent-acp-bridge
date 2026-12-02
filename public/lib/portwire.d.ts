export interface BytePipe {
  send(bytes: Uint8Array): void | Promise<void>;
  close(): void;
  onmessage?: (data: ArrayBuffer | Uint8Array) => void;
  onclose?: () => void;
}

export interface PortwireCounts {
  ports: number;
  streams: number;
  sent: number;
  received: number;
  framesSent: number;
  framesReceived: number;
}

export interface PortwireBridge {
  port: MessagePort;
  close(): void;
  readonly closed: boolean;
  readonly counts: PortwireCounts;
}

export function bridge(
  pipe: BytePipe,
  options?: {
    onerror?: (err: Error) => void;
    onclose?: (err?: unknown) => void;
  }
): PortwireBridge;

export function createLoopbackBytePipes(): {
  left: BytePipe;
  right: BytePipe;
  wireFrames: Array<{ dir: "A->B" | "B->A"; bytes: number; isFinal: boolean }>;
};

export function simulateNaiveJsonDataChannel(payload: unknown): {
  wireTextPreview: string;
  wireBytes: number;
  decoded: unknown;
};
