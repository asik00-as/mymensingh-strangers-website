# Security — Mymensingh Strangers

## সৎ কথা আগে / Honest note first
কোনো website-ই literally "100% unbreakable" হয় না — বড় বড় company-র site-ও hack হয়।
এই site-এ যত রকমের practical protection দেওয়া যায়, সব দেওয়া হয়েছে, যাতে সাধারণ
attacker, spammer বা troll সহজে site নষ্ট করতে, admin দখল করতে বা অন্যের chat পড়তে না পারে।
No website is literally 100% unbreakable. This site has every practical protection
that fits its size, so casual attackers/spammers/trolls cannot easily destroy it,
take over admin, or read other people's chats.

## যা যা protection আছে / Protections in place
- **Admin:** token শুধু environment variable থেকে আসে, code/repo-তে কোনো token নেই।
  Token 24 character-এর ছোট হলে `/admin` পুরোপুরি বন্ধ। Token check timing-safe
  (`crypto.timingSafeEqual` + hash), ভুল token বারবার দিলে IP lockout (10 বার/10 min → 429)।
- **XSS:** সব user text `textContent` দিয়ে দেখানো হয়, `innerHTML` একদম নেই।
  সাথে nonce-based Content-Security-Policy — বাইরের script চলবেই না।
- **Security headers:** CSP, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`
  (clickjacking বন্ধ), Referrer-Policy, Permissions-Policy (camera/mic/location বন্ধ),
  HSTS, COOP/CORP।
- **WebSocket abuse:** origin check (অন্য site থেকে connect করা যাবে না), max payload 16 KB,
  per-IP connection limit (20/min + একসাথে সর্বোচ্চ 4টা), message limit (30/min, 1000 char),
  typing/action flood limit, queue cap, global client cap, heartbeat + 5-min idle timeout
  (dead connection queue আটকে রাখতে পারে না)।
- **IP spoofing:** `x-forwarded-for` শুধু Render-এর মতো known proxy-র পেছনে থাকলেই বিশ্বাস
  করা হয় (`TRUST_PROXY`), নাহলে কেউ fake IP দিয়ে ban/rate-limit এড়াতে পারত।
- **Crash protection:** ভুল JSON, `null`, array, অজানা message type — সব drop হয়, server crash করে না।
  Slowloris guard (header/request timeout), শুধু GET/HEAD, শুধু নির্দিষ্ট 3টা route —
  কোনো static file serving নেই, তাই path traversal / directory listing-এর সুযোগই নেই।
- **Report disk-fill guard:** প্রতি IP থেকে ঘণ্টায় সর্বোচ্চ 5টা report save হয়,
  মোট report file 500-র বেশি হলে পুরনো delete হয়। Report file-এর নাম server নিজে বানায়
  (user input path-এ যায় না), permission `600`।
- **Privacy:** chat memory-তে থাকে, leave করলেই delete। শুধু report/block করা chat save হয়।
  Control character strip করা হয়। Dependency মাত্র একটা (`ws`), `npm audit` clean।

## Owner হিসেবে তোমাকে যা করতে হবে / Owner must-do list
1. **ADMIN_TOKEN গোপন রাখো।** Chat-এ share হয়ে গেলে সাথে সাথে Render dashboard-এ নতুন
   লম্বা random token বসাও (কমপক্ষে 32 character)। Token যার কাছে, report করা chat তার কাছে।
   `/admin?token=...` link কারো সাথে share করো না — সম্ভব হলে Bearer header use করো।
2. **GitHub + Render account-এ 2FA (two-factor authentication) চালু করো।** Site-এর আসল
   চাবি এই দুইটা account — এগুলো দখল হলে site-ও দখল হবে। শক্ত password + 2FA = সবচেয়ে বড় security।
3. Repo public থাকলেও সমস্যা নেই — code-এ কোনো secret নেই। কিন্তু কখনো `.env` বা আসল
   token repo-তে তুলো না (`.gitignore` সেটা আটকায়, তবু খেয়াল রাখো)।
4. **Moderation তোমার দায়িত্ব:** নিয়মিত `/admin`-এ report check করো, খারাপ user block/ban
   হচ্ছে কিনা দেখো। 18+ gate self-declared — কেউ মিথ্যা বললে ধরার উপায় নেই, report-ই ভরসা।
5. মাঝে মাঝে `npm audit` চালিয়ে dependency update করো, Render-এ redeploy করো।

## সীমাবদ্ধতা / Honest limits
- **বড় DDoS attack** (হাজার হাজার fake connection) free tier-এ পুরোপুরি আটকানো যায় না —
  সেটার জন্য Cloudflare-এর মতো CDN/paid protection লাগে। ছোটখাটো flood rate-limit-এই আটকে যাবে।
- **Region check:** district select নেই, stranger-এর district-ও কখনো দেখানো হয় না; IP geo check optional (`GEO_CHECK`) আর VPN দিয়ে
  bypass করা যায়। কেউ আসলেই ময়মনসিংহের কিনা 100% verify করার উপায় নেই।
- **Ban memory-তে থাকে** — server restart/redeploy হলে ban list মুছে যায় (30-min ban এমনিতেই
  temporary)। Free tier ঘুমিয়ে গেলে প্রথম load-এ ~50 second লাগতে পারে।
- Report করা chat `reports/` folder-এ থাকে — Render free tier-এর disk ephemeral, redeploy হলে
  report মুছে যেতে পারে। গুরুত্বপূর্ণ report থাকলে নিজে copy করে রাখো।
- 18+ আর personal-info warning user-এর সততার উপর নির্ভর করে; phone number filter pattern-based,
  চালাকি করে লিখলে (যেমন কথায় সংখ্যা) ধরা নাও পড়তে পারে।
