'use strict';
/*
 * TechVision WireGuard VPN — control channel between the two gateways.
 *
 * The two gateways are WireGuard peers, so they can talk to each other
 * over the tunnel (10.0.0.x) with no LAN or router port at all. This
 * file is the tiny HTTP server + client for that channel. It carries
 * two commands today: remote NAT start and remote NAT stop — when the
 * user presses Start NAT service on one gateway, the other gateway's
 * NAT service starts by itself, and when the user presses Stop NAT
 * service, the other gateway's NAT service stops too, with zero
 * configuration typed there (its config is auto-detected + carried
 * in the start command; see nat-gateway.js buildRemoteStartCommand /
 * buildRemoteNatConfig). A stop is never blocked by the remote side:
 * if the other gateway cannot be reached, the failure is reported
 * and the local stop still goes ahead (main.js wg-nat-stop).
 *
 * Authentication: the server binds to the local tunnel address ONLY,
 * so it is reachable through the tunnel and nowhere else, and it
 * accepts a command only from a tunnel-internal source address other
 * than its own (the tunnel is WireGuard-authenticated — only a peer
 * holding the tunnel keys can send a packet through it). When the
 * local machine is a server with known peers, the source must also
 * be one of the peer tunnel IPs (peerTunnelIps). No shared secret:
 * the tunnel keys ARE the credential.
 *
 * That transport check alone cannot tell WHICH peer sent a command:
 * a listed peer could claim to be a different peer
 * (command.initiatorTunnelIp) and the handler would act on the
 * claim. So the verified socket source is passed into the handler
 * as a second argument — handleNatStart(command, sourceTunnelIp) /
 * handleNatStop(command, sourceTunnelIp) — and the handler compares
 * it with the claimed initiator before doing anything. A mismatch
 * is an authentication rejection: the handler answers
 * { ok: false, rejected: true, ... } and the server sends it as
 * HTTP 403, the same as a non-peer source. Residual risk: a peer
 * can still REPLAY its own genuine command (same peer, same
 * initiator) — there is no HMAC or nonce on the channel, by design
 * (no shared secret exists to key one); a replay only repeats an
 * action that peer was already allowed to ask for.
 *
 * The listener starts when the tunnel comes up (server running or
 * client connected) and stops when the tunnel goes down — main.js
 * owns that lifecycle (refreshWgControl). A bind failure (e.g. the
 * tunnel address is not a local interface yet) is soft: the tunnel
 * still works, only the remote-start command cannot be received.
 *
 * The client (sendRemoteNatStart / sendRemoteNatStop) has two
 * timeouts: a short connect timeout (the peer is unreachable — fail
 * fast instead of hanging on a dead tunnel) and a long total timeout
 * (the remote start runs an elevated setup on the remote machine, so
 * the remote user gets time to answer the UAC prompt; the stop total
 * is shorter — teardown is one elevated script, and the local stop
 * must not wait on a remote prompt forever).
 *
 * Dependency-free except Node builtins (http). The http module is
 * injectable so the harness can drive the round-trip on loopback.
 */
const http = require('http');

const WG_CONTROL_PORT = 51821;
const WG_CONTROL_PATH = '/nat-start';
const WG_CONTROL_STOP_PATH = '/nat-stop';
const CONNECT_TIMEOUT_MS = 10000;
const TOTAL_TIMEOUT_MS = 150000;
const NAT_STOP_TOTAL_TIMEOUT_MS = 60000;

function isTunnelSource(addr, tunnelIp, tunnelSubnet, peerTunnelIps) {
  if (!addr || typeof addr !== 'string') return false;
  if (addr === tunnelIp) return false;
  /* A mapped IPv6 loopback from a local test client is not a tunnel
     peer — only dotted IPv4 tunnel addresses count. */
  if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(addr)) return false;
  if (Array.isArray(peerTunnelIps) && peerTunnelIps.length > 0) {
    return peerTunnelIps.indexOf(addr) >= 0;
  }
  if (!tunnelSubnet) return false;
  const parts = tunnelSubnet.split('/');
  if (parts.length !== 2) return false;
  const prefix = parseInt(parts[1], 10);
  if (prefix !== 24) return false;
  return addr.split('.').slice(0, 3).join('.') === parts[0].split('.').slice(0, 3).join('.');
}

/* One control server. opts: { http (injectable), logger }.
 * start(cfg) takes { tunnelIp, tunnelSubnet, peerTunnelIps,
 * handleNatStart, handleNatStop } — handleNatStart(command,
 * sourceTunnelIp) and handleNatStop(command, sourceTunnelIp)
 * return the ack object; sourceTunnelIp is the verified socket
 * source address (see the Authentication note above) and the
 * handler must compare it with command.initiatorTunnelIp. An ack
 * with rejected: true is sent as HTTP 403. Idempotent:
 * starting on the same tunnel address is a no-op, a changed
 * address restarts the listener. */
function createControlServer(opts) {
  const mod = (opts && opts.http) || http;
  const log = (opts && opts.logger) || (() => {});
  let server = null;
  let bound = null; /* { tunnelIp, tunnelSubnet } */

  function status() {
    return { running: !!server, port: WG_CONTROL_PORT, tunnelIp: bound ? bound.tunnelIp : null };
  }

  function stop() {
    if (!server) return;
    const s = server;
    server = null;
    bound = null;
    try { s.close(); } catch (e) {}
  }

  async function start(cfg) {
    const tunnelIp = cfg && cfg.tunnelIp;
    if (!tunnelIp) { stop(); return { success: false, error: 'No tunnel address to listen on.' }; }
    if (server && bound && bound.tunnelIp === tunnelIp) return { success: true, alreadyRunning: true };
    stop();
    const tunnelSubnet = cfg.tunnelSubnet || null;
    const peerTunnelIps = cfg.peerTunnelIps || null;
    const handleNatStart = cfg.handleNatStart;
    const handleNatStop = cfg.handleNatStop;
    const srv = mod.createServer((req, res) => {
      const send = (code, obj) => {
        try {
          res.writeHead(code, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(obj));
        } catch (e) {}
      };
      /* Two commands, one auth check: /nat-start wakes the remote
         NAT service, /nat-stop stops it again. Anything else is
         not a control command. */
      const isStart = req.method === 'POST' && req.url === WG_CONTROL_PATH;
      const isStop = req.method === 'POST' && req.url === WG_CONTROL_STOP_PATH;
      if (!isStart && !isStop) { send(404, { ok: false, error: 'Unknown control path.' }); return; }
      const src = req.socket && req.socket.remoteAddress;
      if (!isTunnelSource(src, tunnelIp, tunnelSubnet, peerTunnelIps)) {
        send(403, { ok: false, error: 'Rejected: not a tunnel peer.' });
        return;
      }
      let body = '';
      req.on('data', (chunk) => { body += chunk.toString('utf8'); if (body.length > 65536) { try { req.destroy(); } catch (e) {} } });
      req.on('end', async () => {
        let command = null;
        try { command = JSON.parse(body); } catch (e) { send(400, { ok: false, error: 'Bad command (not JSON).' }); return; }
        try {
          const handler = isStop ? handleNatStop : handleNatStart;
          if (typeof handler !== 'function') {
            send(200, { ok: false, error: isStop ? 'Remote NAT stop is not available on this gateway.' : 'Remote NAT start is not available on this gateway.' });
            return;
          }
          // The verified socket source goes to the handler as a
          // second argument: only the handler knows which peer the
          // command claims to come from (initiatorTunnelIp), and
          // only this server knows where the packet really came
          // from — the two must match (see handleRemoteNatStart in
          // main.js). The handler answers { rejected: true } for a
          // mismatch, which is sent as HTTP 403, same as a
          // non-peer source above.
          const ack = await handler(command, src);
          if (ack && typeof ack === 'object' && ack.rejected) { send(403, ack); return; }
          send(200, ack && typeof ack === 'object' ? ack : { ok: false, error: 'Bad acknowledgement.' });
        } catch (e) {
          send(500, { ok: false, error: e && e.message ? e.message : (isStop ? 'Remote NAT stop failed.' : 'Remote NAT start failed.') });
        }
      });
    });
    srv.on('error', (err) => { log('WireGuard control channel failed: ' + (err && err.message ? err.message : String(err))); });
    try {
      await new Promise((resolve, reject) => {
        srv.once('error', reject);
        srv.listen(WG_CONTROL_PORT, tunnelIp, () => { srv.removeListener('error', reject); resolve(); });
      });
    } catch (e) {
      try { srv.close(); } catch (e2) {}
      return { success: false, error: 'Could not listen on the tunnel address ' + tunnelIp + ':' + WG_CONTROL_PORT + ' (' + (e && e.message ? e.message : String(e)) + ').' };
    }
    server = srv;
    bound = { tunnelIp, tunnelSubnet };
    return { success: true };
  }

  return { start, stop, status };
}

/* POST a command to the peer gateway over the tunnel.
 * Returns the parsed ack ({ ok, ... }) or { ok: false, error }.
 * Never rejects: every failure comes back as an ack, so the caller
 * (main.js wg-nat-stop) can log it and carry on with the local stop.
 * opts: { http (injectable), connectTimeoutMs, timeoutMs,
 * localAddress (tests only — forces the source address) }. */
function sendRemoteCommand(remoteTunnelIp, path, command, opts, totalTimeoutMs, timeoutError) {
  const o = opts || {};
  const mod = o.http || http;
  const connectTimeoutMs = o.connectTimeoutMs || CONNECT_TIMEOUT_MS;
  const totalMs = o.timeoutMs || totalTimeoutMs;
  return new Promise((resolve) => {
    let done = false;
    const finish = (obj) => { if (!done) { done = true; resolve(obj); } };
    let req;
    try {
      req = mod.request({
        host: remoteTunnelIp,
        port: WG_CONTROL_PORT,
        path,
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        localAddress: o.localAddress || undefined,
      }, (res) => {
        let body = '';
        res.on('data', (chunk) => { body += chunk.toString('utf8'); });
        res.on('end', () => {
          try {
            const ack = JSON.parse(body);
            finish(ack && typeof ack === 'object' ? ack : { ok: false, error: 'Bad acknowledgement from the other gateway.' });
          } catch (e) {
            finish({ ok: false, error: 'Bad acknowledgement from the other gateway.' });
          }
        });
      });
    } catch (e) {
      finish({ ok: false, error: 'Could not reach the other gateway at ' + remoteTunnelIp + ' (' + (e && e.message ? e.message : String(e)) + ').' });
      return;
    }
    const connectTimer = setTimeout(() => {
      try { req.destroy(new Error('connect timeout')); } catch (e) {}
      finish({ ok: false, error: 'The other gateway at ' + remoteTunnelIp + ' did not answer — its tunnel may be down or the WireGuard control channel is not running there.' });
    }, connectTimeoutMs);
    const totalTimer = setTimeout(() => {
      try { req.destroy(new Error('total timeout')); } catch (e) {}
      finish({ ok: false, error: timeoutError });
    }, totalMs);
    req.on('socket', (socket) => {
      socket.on('connect', () => clearTimeout(connectTimer));
    });
    req.on('error', (err) => {
      clearTimeout(connectTimer);
      clearTimeout(totalTimer);
      finish({ ok: false, error: 'Could not reach the other gateway at ' + remoteTunnelIp + ' (' + (err && err.message ? err.message : String(err)) + ').' });
    });
    req.on('response', () => { clearTimeout(connectTimer); });
    req.on('close', () => { clearTimeout(connectTimer); clearTimeout(totalTimer); });
    try {
      req.end(JSON.stringify(command || {}));
    } catch (e) {
      clearTimeout(connectTimer);
      clearTimeout(totalTimer);
      finish({ ok: false, error: 'Could not reach the other gateway at ' + remoteTunnelIp + ' (' + (e && e.message ? e.message : String(e)) + ').' });
    }
  });
}

async function sendRemoteNatStart(remoteTunnelIp, command, opts) {
  return sendRemoteCommand(remoteTunnelIp, WG_CONTROL_PATH, command, opts, TOTAL_TIMEOUT_MS,
    'The other gateway at ' + remoteTunnelIp + ' did not finish starting its NAT service in time (its administrator prompt may still be waiting).');
}

/* The mirror of sendRemoteNatStart: tell the peer gateway to stop
 * its NAT service. The command carries this gateway's tunnel
 * address as initiatorTunnelIp (opts.initiatorTunnelIp) so the
 * remote side can check the stop really comes from the gateway
 * that started the NAT — the same binding check as the start.
 * The command otherwise carries no payload — the remote side
 * stops whatever it is running. Same connect timeout as the start
 * (a dead tunnel fails fast); a shorter total timeout, since
 * teardown is one elevated script and the local stop must not wait
 * on a remote prompt forever. */
async function sendRemoteNatStop(remoteTunnelIp, opts) {
  const command = { type: 'nat-stop' };
  if (opts && typeof opts.initiatorTunnelIp === 'string' && opts.initiatorTunnelIp.trim()) command.initiatorTunnelIp = opts.initiatorTunnelIp.trim();
  return sendRemoteCommand(remoteTunnelIp, WG_CONTROL_STOP_PATH, command, opts, NAT_STOP_TOTAL_TIMEOUT_MS,
    'The other gateway at ' + remoteTunnelIp + ' did not finish stopping its NAT service in time (its administrator prompt may still be waiting).');
}

module.exports = {
  WG_CONTROL_PORT,
  WG_CONTROL_PATH,
  WG_CONTROL_STOP_PATH,
  CONNECT_TIMEOUT_MS,
  TOTAL_TIMEOUT_MS,
  NAT_STOP_TOTAL_TIMEOUT_MS,
  isTunnelSource,
  createControlServer,
  sendRemoteNatStart,
  sendRemoteNatStop,
};
