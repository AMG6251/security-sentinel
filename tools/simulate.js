// Plays against a running QuizArena to produce real logs for testing the rules.
//   node tools/simulate.js normal --url=http://localhost:3000
//   node tools/simulate.js attack --url=http://localhost:3000
//
// "normal" is what real players do, including their mistakes: a mistyped code, a
// refreshed page, a double-clicked answer. It should raise no alerts.
// "attack" repeats the attacks from QuizArena's Stage 3 audit.
import { io } from 'socket.io-client';

const scenario = process.argv[2];
const url = (process.argv.find((a) => a.startsWith('--url=')) ?? '--url=http://localhost:3000').slice(6);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function open(options = {}) {
  const socket = io(url, { transports: ['websocket'], forceNew: true, reconnection: false, ...options });
  socket.latest = null;
  socket.on('state', (state) => {
    socket.latest = state;
  });
  return socket;
}

function opened(socket, timeoutMs = 3000) {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(false), timeoutMs);
    socket.once('connect', () => (clearTimeout(timer), resolve(true)));
    socket.once('connect_error', () => (clearTimeout(timer), resolve(false)));
  });
}

async function call(socket, event, payload) {
  if (!socket.connected) return { ok: false, error: 'disconnected' };
  try {
    return await socket.timeout(3000).emitWithAck(event, payload);
  } catch {
    return { ok: false, error: 'no reply' };
  }
}

async function until(socket, check, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (socket.latest && check(socket.latest)) return socket.latest;
    await sleep(20);
  }
  throw new Error('timed out');
}

async function normal() {
  for (let game = 0; game < 3; game += 1) {
    const host = open();
    await opened(host);
    const { code } = await call(host, 'host:create', { quizId: game % 2 ? 'how-the-internet-works' : 'web-security' });
    const players = [];
    for (let i = 0; i < 8; i += 1) {
      const player = open();
      await opened(player);
      if (i === 2) await call(player, 'player:join', { code: code.slice(0, 5) + 'X', name: `p${i}` }); // A typo first.
      if (i === 3) await call(player, 'player:join', { code, name: 'p2' }); // A name already taken.
      const reply = await call(player, 'player:join', { code, name: `p${i}${i === 3 ? 'b' : ''}` });
      player.session = { code, token: reply.token };
      players.push(player);
      await sleep(100);
    }
    await call(host, 'host:start');
    for (let q = 1; q <= 5; q += 1) {
      await until(host, (s) => s.phase === 'question' && s.questionNumber === q);
      for (const [i, player] of players.entries()) {
        await sleep(50 + Math.random() * 200);
        if (i === 0 && q === 2) {
          // Refreshes the page in the middle of a question and rejoins.
          player.disconnect();
          const again = open();
          await opened(again);
          await call(again, 'session:resume', player.session);
          players[i] = Object.assign(again, { session: player.session });
        }
        const choice = Math.floor(Math.random() * 4);
        await call(players[i], 'player:answer', { choice });
        if (i === 1) await call(players[i], 'player:answer', { choice }); // A double-click.
      }
      await until(host, (s) => s.phase === 'reveal' && s.questionNumber === q);
      await call(host, 'host:next', { fromQuestion: q });
    }
    await until(host, (s) => s.phase === 'finished');
    [host, ...players].forEach((socket) => socket.disconnect());
    console.log(`normal game ${game + 1} finished`);
  }
}

async function attack() {
  // 1. Guess codes, reconnecting each time the connection is closed.
  for (let round = 0; round < 5; round += 1) {
    const socket = open();
    if (!(await opened(socket))) continue;
    for (let g = 0; g < 12; g += 1) await call(socket, 'session:resume', { code: `ZZZZ${round}${g % 10}`, token: 'x' });
    socket.disconnect();
  }
  console.log('code guessing done');
  // 2. Flood one connection with join requests.
  const host = open();
  await opened(host);
  const { code } = await call(host, 'host:create', { quizId: 'web-security' });
  for (let burst = 0; burst < 3; burst += 1) {
    const bot = open();
    await opened(bot);
    await Promise.all(Array.from({ length: 120 }, (_, i) => call(bot, 'player:join', { code, name: `bot${burst}_${i}` })));
    bot.disconnect();
  }
  console.log('request flood done');
  // 3. A page on another website trying to connect.
  for (let i = 0; i < 3; i += 1) await opened(open({ extraHeaders: { Origin: 'https://evil.example' } }));
  console.log('cross-site attempts done');
  // 4. Open many connections at once.
  const flood = Array.from({ length: 80 }, () => open());
  await Promise.all(flood.map((socket) => opened(socket)));
  await sleep(500);
  flood.forEach((socket) => socket.disconnect());
  host.disconnect();
  console.log('connection flood done');
}

if (scenario === 'normal') await normal();
else if (scenario === 'attack') await attack();
else console.log('Usage: node tools/simulate.js normal|attack --url=http://localhost:3000');
process.exit(0);
