# Mymensingh Strangers

Anonymous text-only stranger chat, shudhu **Mymensingh division**-er manuser jonno
(Mymensingh, Jamalpur, Sherpur, Netrokona). No signup, no profile, chat temporary —
leave korlei delete. Shudhu report kora chat admin review-er jonno save hoy. 18+ only.

## Features
- Ekta division-wide queue: Start chaplei random stranger-er sathe immediate match (district select nai, stranger-er district-o dekhano hoy na)
- Online count, typing indicator, Next Stranger / End / Report / Block
- Safety: 18+ gate, message length + rate limit, phone-number share korle warning,
  block = 30 minute temporary ban, connection rate limit
- Admin report viewer: `/admin?token=YOUR_ADMIN_TOKEN`
- Kaan Pete Roi helpline (+880 9612-119911) ar 999 site-e dekhano hoy

## Local-e chalano (Run locally)
```bash
npm install
ADMIN_TOKEN=my-secret-token npm start
# browser-e kholo: http://localhost:3000
```
Test korte 2 ta browser tab / window khule duijayga thekei Start Chat chapo — match hoye jabe.

## Free deploy — Render (recommended)
1. [render.com](https://render.com)-e free account kholo (GitHub diye sign up shohoj).
2. Ei project-ta GitHub-e ekta repository-te upload koro (node_modules chara).
3. Render dashboard → **New → Web Service** → tomar GitHub repo select koro.
   - Runtime: **Node**
   - Build Command: `npm install`
   - Start Command: `npm start`
   - Instance Type: **Free**
   (Repo-te `render.yaml` ache, tai "Blueprint" diyeo ek click-e deploy hobe.)
4. Environment variables set koro:
   - `ADMIN_TOKEN` = lomba random secret (report dekhar jonno)
   - `GEO_CHECK` = `off` (ba `warn` / `block`, niche dekho)
5. Deploy hole Render ekta public link dibe, jemon `https://mymensingh-strangers.onrender.com` — eitai share koro.

**Free tier-er limit:** kichukkhon keu na ele server ghumiye jay (sleep), porer prothom visitor-er
30–60 second lagte pare site khulte. User barle paid plan (~$7/month theke) nile ghumabe na.

## Railway alternative
[railway.app](https://railway.app) → New Project → Deploy from GitHub repo →
start command `npm start`, env vars uporer motoi. Railway-te free credit sesh hole paid lagte pare.

## Custom domain connect kora
1. Domain keno (`.com` bochore ~$10–15; `.bd` domain BTCL theke nite hoy, process lomba).
2. Render dashboard → tomar service → **Settings → Custom Domains → Add** → domain likho.
3. Render je DNS record (CNAME) dibe, seta domain provider-er DNS settings-e bosao.
4. Kichukkhon (koyek minute theke koyek ghonta) pore domain-e site khulbe, HTTPS auto hobe.

## GEO_CHECK — region restriction
- `off` (default): kono geo check nai; site Mymensingh division-er jonno bole prochar kora hoy, district select-o nai.
- `warn`: IP location Mymensingh division-er baire mone hole warning dekhay.
- `block`: baire mone hole dhukte dey na.
**Honest limit:** IP location approximate — mobile network-e bhul jayga dekhate pare,
ar VPN diye keu chaile bypass korte parbe. Ke ashole Mymensingh-er, 100% verify kora jay na.

## Safety / moderation — tomar dayitto
Site public korle tumi-i admin. Niyomito `/admin?token=...` khule report gula dekho,
kharap behaviour hole sei IP ban list-e thakbe (block theke auto 30 min; lomba ban
chaile code-e `BAN_MS` baraw). 18+ gate ar personal-info warning ache, kintu anonymous
chat-e risk puropuri shesh hoy na — helpline number site-e rakha ache, sorio na.
Report file gula `reports/` folder-e JSON hisebe save hoy (free hosting-e server
restart hole muche jete pare — guruttopurno hole download kore rekho).

## Tech
Node.js + `ws` (WebSocket). Ekta matro dependency. Chat memory-te thake, database nai.
