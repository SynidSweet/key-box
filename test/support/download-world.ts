// The binary download tests' stand-in for nodejs.org, github.com and GitHub's asset host (KBOX-6): one loopback HTTP server
// that answers by the Host header and path, reached through the real egress gate with the real deploy/egress-hosts.json, a
// resolver that answers one public address, and a connector that records each host it is asked for and connects to the
// loopback server instead. Nothing leaves the machine. Run directly, this file does nothing.
import { createServer } from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { TestContext } from 'node:test';
import type { Scheduler } from '../../src/ports/clock.ts';
import { createEgress } from '../../src/shell/egress.ts';
import type { Connector, Egress } from '../../src/shell/egress.ts';
import { loadEgressHosts } from '../../src/shell/egress-system.ts';
import { loopbackConnector } from './loopback-connector.ts';

export type Answer = (req: IncomingMessage, res: ServerResponse) => void;

export interface StandIn {
  /** Each request as `<host><path>` (the query left out), in order. */
  readonly asked: readonly string[];
  /** Answers `<host><path>` (the query left out); anything else is a 404. */
  serve(hostPath: string, answer: Answer): void;
  /** The gate as core builds it, over this server: caller `update` reaches only the hosts the real list gives it. */
  readonly egress: Egress;
  /** The host names the gate let through to the connector, in order. */
  readonly connects: readonly string[];
}

/** A public documentation address: the gate's address check passes it, and the connector never dials it. */
const PUBLIC = '203.0.113.10';

export async function standIn(t: TestContext, scheduler: Scheduler): Promise<StandIn> {
  const asked: string[] = [];
  const answers = new Map<string, Answer>();
  const server = createServer((req, res) => {
    const key = `${req.headers.host ?? ''}${(req.url ?? '').split('?')[0] ?? ''}`;
    asked.push(key);
    const answer = answers.get(key);
    if (answer === undefined) {
      res.writeHead(404);
      res.end();
      return;
    }
    answer(req, res);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(
    () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  );
  const { port } = server.address() as AddressInfo;
  const connects: string[] = [];
  const loopback = loopbackConnector(port);
  const recording: Connector = {
    connect: (target, signal) => {
      connects.push(target.servername);
      return loopback.connect(target, signal);
    },
  };
  const egress = createEgress({ adapterHosts: [], listed: loadEgressHosts(), resolver: { resolve: () => Promise.resolve([PUBLIC]) }, connector: recording, scheduler });
  return { asked, serve: (hostPath, answer) => void answers.set(hostPath, answer), egress, connects };
}

/** 200 with the whole body and its length. */
export const body =
  (bytes: Uint8Array): Answer =>
  (_req, res) => {
    res.writeHead(200, { 'content-type': 'application/gzip', 'content-length': String(bytes.length) });
    res.end(bytes);
  };

/** A redirect to `location`. */
export const redirect =
  (location: string, status = 302): Answer =>
  (_req, res) => {
    res.writeHead(status, { location });
    res.end();
  };

/** 200 that declares the whole length, sends the first `at` bytes and then breaks the connection. */
export const cutAfter =
  (bytes: Uint8Array, at: number): Answer =>
  (req, res) => {
    res.writeHead(200, { 'content-length': String(bytes.length) });
    res.write(bytes.subarray(0, at), () => req.socket.destroy());
  };

/** 200 that sends the first `at` bytes and then nothing more, the connection left open. */
export const stallAfter =
  (bytes: Uint8Array, at: number): Answer =>
  (_req, res) => {
    res.writeHead(200, { 'content-length': String(bytes.length) });
    res.write(bytes.subarray(0, at));
  };
