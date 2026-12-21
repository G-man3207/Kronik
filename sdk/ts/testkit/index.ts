// @kronik/sdk/testkit: tests for actors, in Node.js. TestHost runs the
// project's component in an in-memory Kronik node (`kronik test-host`): the
// real scheduler, runtime and effect gate, with a clock that moves only when
// the test advances it and outgoing HTTP answered by stubs and recorded.
//
//   import { test } from "node:test";
//   import assert from "node:assert/strict";
//   import { TestHost } from "@kronik/sdk/testkit";
//
//   test("counts", async (t) => {
//     const host = await TestHost.start();
//     t.after(() => host.close());
//     const res = await host.http("POST", "/counter/alice/increment");
//     assert.deepEqual(res.json(), { n: 1 });
//   });
//
// TestHost.start() builds the project as `kronik build` does, so tests run
// the code they see. The `kronik` binary comes from the KRONIK_BIN
// environment variable or PATH. Every request waits until what it started
// has finished (messages delivered, timers that came due fired), so a test
// can check the outcome right after it.
//
// A test plays the client of WebSocket and SSE connections too:
//
//   const conn = await host.openConnection("/chat/lobby/ws?user=ada");
//   await host.sendFrame(conn, JSON.stringify({ type: "say", text: "hi" }));
//   const { frames } = await host.framesSent(conn, { clear: true });

import { spawn, type ChildProcessByStdio } from 'node:child_process';
import { createInterface } from 'node:readline';
import type { Readable, Writable } from 'node:stream';

/** How to start a test host. */
export interface StartOptions {
  /** The project to build and deploy; default the current directory, `null` for none. */
  dir?: string | null;
  /** The project's entries to build and deploy instead of package.json's `kronik.entry`: a second actor type, a variant. */
  entries?: string[];
  /** Components that are already built, deployed as well. */
  wasm?: string[];
  /** The kronik binary; default KRONIK_BIN, else `kronik` on PATH. */
  bin?: string;
  /** Seeds the host's ids and guest randomness; default KRONIK_TEST_SEED, else 0. */
  seed?: number;
}

/** A body: bytes, text, or any other value as JSON. */
export type TestBody = Uint8Array | string | unknown;

/** A response through the gateway. */
export class TestResponse {
  readonly status: number;
  readonly headers: Array<[string, string]>;
  readonly body: Uint8Array;
  /** The id of the turn that answered, such as `main:5`. */
  readonly turn: string | undefined;
  /** The blob the body was, when the actor answered with one (M25); `body` holds its bytes. */
  readonly blob: { hash: string; size: number } | undefined;

  constructor(
    status: number,
    headers: Array<[string, string]>,
    body: Uint8Array,
    turn: string | undefined,
    blob?: { hash: string; size: number },
  ) {
    this.status = status;
    this.headers = headers;
    this.body = body;
    this.turn = turn;
    this.blob = blob;
  }

  /** The first header called `name`, ignoring case. */
  header(name: string): string | undefined {
    const lower = name.toLowerCase();
    return this.headers.find(([n]) => n.toLowerCase() === lower)?.[1];
  }

  text(): string {
    return new TextDecoder().decode(this.body);
  }

  json<T = unknown>(): T {
    return JSON.parse(this.text()) as T;
  }
}

/** A WebSocket or SSE connection a test opened with `openConnection`: the client's side. */
export class TestConnection {
  /** The connection's id (`c-` and 32 hex digits), when its actor accepted it. */
  readonly connection: string | undefined;
  /** The handshake's answer: 101 for an accepted WebSocket, 200 for an accepted event stream, else the refusal or the error. */
  readonly response: TestResponse;

  constructor(connection: string | undefined, response: TestResponse) {
    this.connection = connection;
    this.response = response;
  }

  /** Whether the actor accepted the connection. */
  get accepted(): boolean {
    return this.connection !== undefined;
  }
}

/** A frame an actor sent on a connection, as `framesSent` returns it. */
export class TestFrame {
  /** Its outgoing seq on the connection, from 0. */
  readonly seq: number;
  readonly kind: 'text' | 'binary' | 'event';
  /** An event's `event` and `id` fields. */
  readonly event: string | undefined;
  readonly id: string | undefined;
  /** The text or binary data, or the event's data. */
  readonly body: Uint8Array;

  constructor(seq: number, kind: 'text' | 'binary' | 'event', body: Uint8Array, event?: string, id?: string) {
    this.seq = seq;
    this.kind = kind;
    this.body = body;
    this.event = event;
    this.id = id;
  }

  text(): string {
    return new TextDecoder().decode(this.body);
  }

  json<T = unknown>(): T {
    return JSON.parse(this.text()) as T;
  }
}

/** What an actor sent on a connection. */
export interface FramesSent {
  /** The frames since the last `clear`, oldest first. */
  frames: TestFrame[];
  /** The close the connection got, from its actor or from the host. */
  closed: { code: number; reason: string } | undefined;
}

/** How `closeConnection` ends a connection. */
export interface CloseOptions {
  /** `client` (default) or `host`. */
  initiator?: 'client' | 'host';
  /** The client's close code, default 1000; 1006 is a client that goes away without a close frame. */
  code?: number;
  /** The client's close reason. */
  reason?: string;
  /** The host's cause: `restart`, `ping-timeout`, `too-large`, `slow-consumer`, `protocol`, `operator` or `unavailable`. */
  cause?: string;
}

/** An outgoing request an actor made, as the target got it (with the secrets the host inserted). */
export interface RecordedRequest {
  method: string;
  url: string;
  headers: Array<[string, string]>;
  body: Uint8Array;
}

/**
 * An answer for the outgoing requests whose URL starts with `url`. The newest
 * stub that matches answers; a request no stub matches fails as if the
 * connection were refused.
 */
export interface Stub {
  url: string;
  /** Only requests with this method. */
  method?: string;
  /** Default 200. */
  status?: number;
  headers?: Array<[string, string]>;
  body?: TestBody;
  /** Fail instead: `connect` (not sent) or `io` (may have arrived; outcome unknown). */
  error?: 'connect' | 'io';
  /** Answer only this many requests. */
  times?: number;
}

// The answers of `kronik test-host`, as its protocol defines them
// (crates/kronik-testhost/src/protocol.rs).
interface WireBody {
  body?: string;
  body_base64?: string;
}
interface HttpAnswer extends WireBody {
  status: number;
  headers: Array<[string, string]>;
  turn: string | null;
  blob?: { hash: string; size: number };
}
interface ApiAnswer {
  status: number;
  body: unknown;
}
interface RecordedAnswer extends WireBody {
  method: string;
  url: string;
  headers: Array<[string, string]>;
}
interface OpenAnswer extends HttpAnswer {
  connection: string | null;
}
interface FrameAnswer extends WireBody {
  seq: number;
  kind: 'text' | 'binary' | 'event';
  event?: string;
  id?: string;
}
interface FramesAnswer {
  frames: FrameAnswer[];
  closed: { code: number; reason: string } | null;
}

/** The id of an accepted connection. */
function idOf(conn: TestConnection | string): string {
  if (typeof conn === 'string') return conn;
  if (conn.connection === undefined) throw new Error(`the connection was not accepted: HTTP ${conn.response.status} ${conn.response.text()}`);
  return conn.connection;
}

/** The wire fields for a body: text if it is a string, base64 for bytes, else JSON. */
function wireBody(body: TestBody): WireBody & { json: boolean } {
  if (body === undefined) return { json: false };
  if (typeof body === 'string') return { body, json: false };
  if (body instanceof Uint8Array) return { body_base64: Buffer.from(body).toString('base64'), json: false };
  return { body: JSON.stringify(body), json: true };
}

function bytesOf(wire: WireBody): Uint8Array {
  if (wire.body_base64 !== undefined) return new Uint8Array(Buffer.from(wire.body_base64, 'base64'));
  if (wire.body !== undefined) return new TextEncoder().encode(wire.body);
  return new Uint8Array();
}

function actorPath(actor: string): string {
  const slash = actor.indexOf('/');
  if (slash <= 0 || slash === actor.length - 1) {
    throw new TypeError(`${JSON.stringify(actor)} is not an actor: expected kind/key (see \`kronik explain actor\`)`);
  }
  return `/v1/actors/${encodeURIComponent(actor.slice(0, slash))}/${encodeURIComponent(actor.slice(slash + 1))}`;
}

/** The `error` of an API answer, read without trusting its shape. */
function apiError(status: number, body: unknown): Error {
  const error = typeof body === 'object' && body !== null && 'error' in body ? body.error : undefined;
  const field = (name: string) => (typeof error === 'object' && error !== null && name in error ? String(Reflect.get(error, name)) : undefined);
  return new Error(`${field('code') ?? `HTTP ${status}`}: ${field('message') ?? 'the request failed'}`);
}

/** An in-memory node running the components under test. */
export class TestHost {
  #child: ChildProcessByStdio<Writable, Readable, null>;
  #waiting: Array<PromiseWithResolvers<unknown>> = [];
  #exited: Error | undefined;

  private constructor(child: ChildProcessByStdio<Writable, Readable, null>) {
    this.#child = child;
    createInterface({ input: child.stdout }).on('line', (line) => {
      const next = this.#waiting.shift();
      if (next === undefined) return;
      let answer: unknown;
      try {
        answer = JSON.parse(line);
      } catch (e) {
        next.reject(new Error(`the test host's answer is not JSON: ${line}`, { cause: e }));
        return;
      }
      const ok = typeof answer === 'object' && answer !== null && 'ok' in answer && answer.ok === true;
      if (ok) {
        next.resolve(answer);
      } else {
        const error = typeof answer === 'object' && answer !== null && 'error' in answer ? String(answer.error) : line;
        next.reject(new Error(error));
      }
    });
    child.on('exit', (code, signal) => {
      this.#fail(new Error(`the test host exited (${signal ?? `code ${code}`}); its errors are above, on stderr`));
    });
    child.on('error', (e) => this.#fail(e));
    child.stdin.on('error', (e) => this.#fail(e));
  }

  #fail(error: Error): void {
    this.#exited ??= error;
    for (const w of this.#waiting.splice(0)) w.reject(this.#exited);
  }

  /** Builds the project (or takes built components) and starts a test host with them deployed. */
  static async start(options: StartOptions = {}): Promise<TestHost> {
    const bin = options.bin ?? process.env.KRONIK_BIN ?? 'kronik';
    const args = ['test-host'];
    const dir = options.dir === undefined ? '.' : options.dir;
    if (dir !== null) {
      args.push('--dir', dir);
      for (const entry of options.entries ?? []) args.push('--entry', entry);
    }
    for (const wasm of options.wasm ?? []) args.push('--wasm', wasm);
    const seed = options.seed ?? process.env.KRONIK_TEST_SEED;
    if (seed !== undefined) args.push('--seed', String(seed));
    const host = new TestHost(spawn(bin, args, { stdio: ['pipe', 'pipe', 'inherit'] }));
    await host.#enqueue().promise;
    return host;
  }

  #enqueue(): PromiseWithResolvers<unknown> {
    const waiter = Promise.withResolvers<unknown>();
    this.#waiting.push(waiter);
    return waiter;
  }

  #cancel(waiter: PromiseWithResolvers<unknown>, error: unknown): void {
    const index = this.#waiting.indexOf(waiter);
    if (index !== -1) this.#waiting.splice(index, 1);
    waiter.reject(error);
  }

  #call<T>(request: Record<string, unknown>): Promise<T> {
    if (this.#exited) return Promise.reject(this.#exited);
    const line = `${JSON.stringify(request)}\n`;
    const waiter = this.#enqueue();
    try {
      this.#child.stdin.write(line, (error) => {
        if (error) this.#cancel(waiter, error);
      });
    } catch (error) {
      this.#cancel(waiter, error);
    }
    // The protocol defines the shape of each answer; ok was checked above.
    return waiter.promise as Promise<T>;
  }

  /** Sends an HTTP request through the gateway, as a client would. */
  async http(method: string, path: string, init: { body?: TestBody; headers?: Record<string, string> } = {}): Promise<TestResponse> {
    const { json, ...body } = wireBody(init.body);
    const headers = Object.entries(init.headers ?? {});
    if (json && !headers.some(([n]) => n.toLowerCase() === 'content-type')) headers.push(['content-type', 'application/json']);
    const answer = await this.#call<HttpAnswer>({ op: 'http', method, path, headers, ...body });
    return new TestResponse(answer.status, answer.headers, bytesOf(answer), answer.turn ?? undefined, answer.blob ?? undefined);
  }

  /**
   * Opens a WebSocket (the default) or an event stream (`protocol: 'sse'`) at
   * `path` through the gateway, as a client would. The open turn has run
   * when this returns: `accepted` tells whether the actor accepted, and
   * `framesSent` has what its open turn sent.
   */
  async openConnection(path: string, init: { protocol?: 'websocket' | 'sse'; headers?: Record<string, string> } = {}): Promise<TestConnection> {
    const answer = await this.#call<OpenAnswer>({ op: 'open-connection', path, protocol: init.protocol ?? 'websocket', headers: Object.entries(init.headers ?? {}) });
    return new TestConnection(answer.connection ?? undefined, new TestResponse(answer.status, answer.headers, bytesOf(answer), answer.turn ?? undefined));
  }

  /** A frame from the client: a text frame for a string, a binary frame for bytes. Returns once its turn, and what that started, have finished. */
  async sendFrame(conn: TestConnection | string, frame: string | Uint8Array): Promise<void> {
    const body = typeof frame === 'string' ? { body: frame } : { body_base64: Buffer.from(frame).toString('base64') };
    await this.#call({ op: 'send-frame', connection: idOf(conn), ...body });
  }

  /** Ends a connection: by default the client closes it with 1000. Returns once the close turn, and what that started, have finished. */
  async closeConnection(conn: TestConnection | string, close: CloseOptions = {}): Promise<void> {
    await this.#call({ op: 'close-connection', connection: idOf(conn), initiator: close.initiator ?? 'client', code: close.code, reason: close.reason ?? '', cause: close.cause });
  }

  /** What the actor sent on a connection since the last `clear`, and the close it got; `clear` forgets the frames returned. */
  async framesSent(conn: TestConnection | string, options: { clear?: boolean } = {}): Promise<FramesSent> {
    const answer = await this.#call<FramesAnswer>({ op: 'frames-sent', connection: idOf(conn), clear: options.clear ?? false });
    return {
      frames: answer.frames.map((f) => new TestFrame(f.seq, f.kind, bytesOf(f), f.event, f.id)),
      closed: answer.closed ?? undefined,
    };
  }

  /** Sends the message `name` to `actor` (`"kind/key"`) as the operator; returns the API's answer (`outcome`, `reply`, `turn_id`). */
  async send(actor: string, name: string, body = ''): Promise<unknown> {
    return this.#api('POST', `${actorPath(actor)}/messages`, { name, text: body, reason: 'test' });
  }

  /** Moves the clock forward and runs the timers that came due; returns the new time in ms since the Unix epoch. */
  async advance(ms: number): Promise<number> {
    const answer = await this.#call<{ now_ms: number }>({ op: 'advance', ms });
    return answer.now_ms;
  }

  /** Adds a stub for outgoing HTTP. */
  async stub(stub: Stub): Promise<void> {
    const { json, ...body } = wireBody(stub.body);
    const headers = [...(stub.headers ?? [])];
    if (json && !headers.some(([n]) => n.toLowerCase() === 'content-type')) headers.push(['content-type', 'application/json']);
    await this.#call({ op: 'stub', url: stub.url, method: stub.method, status: stub.status ?? 200, headers, error: stub.error, times: stub.times, ...body });
  }

  /** The outgoing requests the actors made so far, oldest first; `clear` forgets them. */
  async requests(options: { clear?: boolean } = {}): Promise<RecordedRequest[]> {
    const answer = await this.#call<{ requests: RecordedAnswer[] }>({ op: 'requests', clear: options.clear ?? false });
    return answer.requests.map((r) => ({ method: r.method, url: r.url, headers: r.headers, body: bytesOf(r) }));
  }

  /**
   * Grants the actor type `kind` a capability, such as `http:api.example.com`
   * or `secret:stripe`. `http:` grants need a delivery: `idempotency-keyed`,
   * `at-most-once` or `unsafe`.
   */
  async grant(kind: string, capability: string, delivery?: string): Promise<void> {
    await this.#api('POST', '/v1/grants', { kind, capability, delivery, reason: 'test' });
  }

  /** Sets the secret `name`. */
  async secret(name: string, value: string): Promise<void> {
    await this.#api('PUT', `/v1/secrets/${name}`, { text: value, reason: 'test' });
  }

  /** The key-value state of `actor` (`"kind/key"`). */
  async state(actor: string): Promise<Map<string, Uint8Array>> {
    // GET /v1/actors/<kind>/<key> lists the state as { key, base64 } entries.
    const answer = (await this.#api('GET', actorPath(actor))) as { state: Array<{ key: string; base64: string }> };
    return new Map(answer.state.map((e) => [e.key, new Uint8Array(Buffer.from(e.base64, 'base64'))]));
  }

  /** The state value `key` of `actor` parsed as JSON, if there is one. */
  async stateJson<T = unknown>(actor: string, key: string): Promise<T | undefined> {
    const value = (await this.state(actor)).get(key);
    return value === undefined ? undefined : (JSON.parse(new TextDecoder().decode(value)) as T);
  }

  /**
   * Any request to the daemon's API, as `kronik` sends it over its socket
   * (`/v1/...`): the status and the JSON body. `path` may carry a query after
   * `?`; the host appends `query`, such as `limit=10&after=x`, to it.
   * If the body cannot be serialized as JSON, only this request rejects.
   */
  async api(method: string, path: string, body?: unknown, options: { query?: string } = {}): Promise<ApiAnswer> {
    const answer = await this.#call<ApiAnswer>({ op: 'api', method, path, query: options.query, body });
    return { status: answer.status, body: answer.body };
  }

  async #api(method: string, path: string, body?: unknown): Promise<unknown> {
    const answer = await this.api(method, path, body);
    if (answer.status !== 200) throw apiError(answer.status, answer.body);
    return answer.body;
  }

  /** Stops the test host. */
  async close(): Promise<void> {
    if (this.#exited) return;
    const exited = Promise.withResolvers<void>();
    this.#child.once('exit', () => exited.resolve());
    this.#child.stdin.end();
    await exited.promise;
  }
}
