// vm-rehearsal: stands in for codeload.github.com for the one commit under rehearsal, over TLS with the rehearsal's authority.
// Usage: node codeload.mjs <commit> <tarball> <crt> <key>
import { createServer } from 'node:https';
import { readFileSync } from 'node:fs';

const [commit, tarball, crt, key] = process.argv.slice(2);
if (commit === undefined || tarball === undefined || crt === undefined || key === undefined) throw new Error('usage: codeload.mjs <commit> <tarball> <crt> <key>');
const body = readFileSync(tarball);
createServer({ cert: readFileSync(crt), key: readFileSync(key) }, (req, res) => {
  const found = req.method === 'GET' && req.url === `/SynidSweet/key-box/tar.gz/${commit}`;
  console.log(`${new Date().toISOString()} ${req.method} ${req.url} ${found ? 200 : 404}`);
  res.writeHead(found ? 200 : 404, { 'content-type': found ? 'application/x-gzip' : 'text/plain' });
  res.end(found ? body : 'not here\n');
}).listen(443, '127.0.0.1', () => console.log('codeload stand-in listens'));
