// Harmless canary echo Node backend.
// Node lowercases header names and does not fold '-'/'_'/'.' together.
'use strict';

const http = require('http');

const port = Number(process.env.PORT || 8080);

const server = http.createServer((req, res) => {
  const raw = {};
  for (const key of Object.keys(req.headers).sort()) {
    raw[key] = req.headers[key];
  }
  const body = JSON.stringify({
    backend: 'node',
    remote_user: req.headers['remote-user'] ?? null,
    remote_groups: req.headers['remote-groups'] ?? null,
    x_authenticated_user: req.headers['x-authenticated-user'] ?? null,
    x_legit_trace: req.headers['x_legit_trace'] ?? null,
    x_team_role: req.headers['x-team-role'] ?? null,
    http: raw,
  });
  res.writeHead(200, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
});

server.listen(port, '0.0.0.0');
