// The one module of `kbox` that touches the network: one HTTPS request to the box, its answer read whole. It tells apart a request of
// which nothing left this machine (no connection, or a certificate that did not hold: the bytes are written only once the TLS handshake
// is verified) from an answer lost after sending. Redirects are not followed, and no error text of Node is passed on, only its code.
import { request } from 'node:https';
import type { TLSSocket } from 'node:tls';
import { getCACertificates } from 'node:tls';
import { osErrorCode } from '../../src/pure/errors.ts';

export interface Sending {
  /** `https://host[:port]`, already checked. */
  readonly origin: string;
  readonly method: 'GET' | 'POST';
  /** Path and query. */
  readonly path: string;
  /** Sent as `Authorization: Bearer`; absent on the enrol route, which takes none. */
  readonly token?: string;
  readonly body?: Uint8Array;
  readonly type?: string;
  /** How long the connection may stay silent. */
  readonly idleMs: number;
}

export type Exchange =
  | { readonly kind: 'answer'; readonly status: number; readonly version: string | undefined; readonly body: Buffer }
  | { readonly kind: 'not_sent'; readonly why: string }
  | { readonly kind: 'lost'; readonly why: string };

export type Transport = (sending: Sending) => Promise<Exchange>;

const ANSWER_LIMIT = 8 * 1024 * 1024;
/** The codes of Node's TLS and socket errors are names; anything else is not repeated. */
const codeOf = (error: Error): string => osErrorCode(error) ?? ('code' in error && typeof error.code === 'string' && /^[A-Z][A-Z0-9_]{2,60}$/.test(error.code) ? error.code : 'no code');

export const httpsTransport: Transport = (sending) =>
  new Promise((resolve) => {
    let sent = false;
    const failed = (why: string): void => resolve({ kind: sent ? 'lost' : 'not_sent', why });
    const body = sending.body ?? new Uint8Array();
    const req = request(
      new URL(sending.path, sending.origin),
      {
        method: sending.method,
        agent: false,
        // The system's certificates beside Node's own (NODE_EXTRA_CA_CERTS is among the latter).
        ca: [...getCACertificates('default'), ...getCACertificates('system')],
        headers: {
          ...(sending.token === undefined ? {} : { authorization: `Bearer ${sending.token}` }),
          ...(sending.type === undefined ? {} : { 'content-type': sending.type }),
          ...(sending.method === 'GET' ? {} : { 'content-length': body.length }),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        res.on('data', (chunk: Buffer) => {
          total += chunk.length;
          if (total > ANSWER_LIMIT) req.destroy(new Error('answer too large'));
          else chunks.push(chunk);
        });
        res.on('error', (error) => failed(codeOf(error)));
        res.on('close', () => {
          if (!res.complete) return failed('the answer was cut off');
          const version = res.headers['kb-api-version'];
          resolve({ kind: 'answer', status: res.statusCode ?? 0, version: typeof version === 'string' ? version : undefined, body: Buffer.concat(chunks) });
        });
      },
    );
    req.setTimeout(sending.idleMs, () => {
      failed('no answer in time');
      req.destroy();
    });
    req.on('error', (error) => failed(codeOf(error)));
    req.on('socket', (socket) => {
      (socket as TLSSocket).once('secureConnect', () => {
        sent = true;
        req.end(body);
      });
    });
  });
