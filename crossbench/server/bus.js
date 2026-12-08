// Tiny pub/sub for WebSocket clients.
let sockets = new Set();

function attach(ws) {
  sockets.add(ws);
  ws.on('close', () => sockets.delete(ws));
}

function broadcast(obj) {
  const msg = JSON.stringify(obj);
  for (const ws of sockets) {
    if (ws.readyState === 1) { try { ws.send(msg); } catch { /* ignore */ } }
  }
}

module.exports = { attach, broadcast };
