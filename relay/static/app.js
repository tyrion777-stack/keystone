// The demo screen: asks the relay for a room, shows the QR code, waits for the phone's answer.
// The room's desktop secret stays on this page; only the phone secret goes in the QR code.

const WS_BASE = `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws`;

let ws = null;

function randomChallenge() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function setStatus(text, spinning) {
  const status = document.getElementById('status');
  status.textContent = '';
  if (spinning) {
    const spinner = document.createElement('span');
    spinner.className = 'spinner';
    status.appendChild(spinner);
  }
  status.appendChild(document.createTextNode(text));
  status.style.display = '';
}

async function start() {
  document.getElementById('result').classList.remove('show');
  document.getElementById('qr').textContent = '';
  setStatus('Opening a room…', true);

  let room;
  try {
    const res = await fetch('/rooms', { method: 'POST' });
    if (!res.ok) throw new Error(`relay answered ${res.status}`);
    room = await res.json();
  } catch (e) {
    setStatus(`Could not open a room: ${e.message}`, false);
    return;
  }

  const payload = JSON.stringify({
    type: 'ks_sign',
    challenge: randomChallenge(),
    origin: location.host || 'keystone-relay-demo',
    relay: WS_BASE,
    requestId: room.room,
    relaySecret: room.phone_secret,
  });

  new QRCode(document.getElementById('qr'), {
    text: payload,
    width: 228,
    height: 228,
    colorDark: '#000',
    colorLight: '#fff',
    correctLevel: QRCode.CorrectLevel.M,
  });
  setStatus('Waiting for phone to scan…', true);

  ws = new WebSocket(`${WS_BASE}/${room.room}`);
  ws.onopen = () => {
    ws.send(JSON.stringify({ type: 'ks_join', role: 'desktop', secret: room.desktop_secret }));
  };
  ws.onmessage = (e) => {
    let data = {};
    try { data = JSON.parse(e.data); } catch { /* shown as dashes */ }
    document.getElementById('res-pubkey').textContent = data.pubkey ?? '—';
    document.getElementById('res-sig').textContent = data.signature ?? '—';
    document.getElementById('status').style.display = 'none';
    document.getElementById('result').classList.add('show');
  };
  ws.onclose = (e) => {
    if (e.code === 1000) return;
    const why = { 4408: 'The room expired.', 4410: 'The phone left without answering.' };
    setStatus(why[e.code] ?? `Relay closed the room (${e.code}).`, false);
  };
}

function reset() {
  if (ws) {
    ws.onclose = null;
    ws.close();
  }
  start();
}

document.getElementById('again').addEventListener('click', reset);
start();
