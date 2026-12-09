// src/util.js
var now = () => Date.now();
function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers }
  });
}
function html(body, status = 200, headers = {}) {
  return new Response(body, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-frame-options": "SAMEORIGIN",
      "referrer-policy": "strict-origin-when-cross-origin",
      ...headers
    }
  });
}
function redirect(url, headers = {}) {
  return new Response(null, { status: 302, headers: { location: url, ...headers } });
}
var esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
function randToken(bytes = 24) {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return b64url(a);
}
function randCode() {
  const a = new Uint32Array(1);
  crypto.getRandomValues(a);
  return String(a[0] % 1e6).padStart(6, "0");
}
function b64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function fromB64url(str) {
  const s = str.replace(/-/g, "+").replace(/_/g, "/");
  const pad = s.length % 4 ? "=".repeat(4 - s.length % 4) : "";
  const bin = atob(s + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function sha256(text) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function aesKey(env) {
  const raw = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(env.ENC_KEY || ""));
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}
async function encrypt(env, plain) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await aesKey(env);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(plain));
  return b64url(iv) + "." + b64url(new Uint8Array(ct));
}
async function decrypt(env, blob) {
  if (!blob) return null;
  const [ivs, cts] = blob.split(".");
  const key = await aesKey(env);
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromB64url(ivs) }, key, fromB64url(cts));
  return new TextDecoder().decode(pt);
}
async function hashPassword(pw, saltB64) {
  const salt = saltB64 ? fromB64url(saltB64) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 1e5 }, key, 256);
  return `pbkdf2$${b64url(salt)}$${b64url(new Uint8Array(bits))}`;
}
async function verifyPassword(pw, stored) {
  if (!stored) return false;
  const [, salt, hash] = stored.split("$");
  const again = await hashPassword(pw, salt);
  return timingSafeEqual(again.split("$")[2], hash);
}
function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
function getCookie(req, name) {
  const c = req.headers.get("cookie") || "";
  for (const part of c.split(/;\s*/)) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i) === name) return decodeURIComponent(part.slice(i + 1));
  }
  return null;
}
function sessionCookie(token, maxAge = 60 * 60 * 24 * 30) {
  return `bv_s=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}
var isEmail = (e) => /^[^\s@<>(),;:"]+@[^\s@<>(),;:"]+\.[a-z]{2,}$/i.test(e || "");
async function readBody(req) {
  const ct = req.headers.get("content-type") || "";
  if (ct.includes("application/json")) return req.json().catch(() => ({}));
  if (ct.includes("form")) {
    const f = await req.formData();
    return Object.fromEntries(f.entries());
  }
  return {};
}
async function logEvent(env, account_id, type, { booking_id = null, event_type_id = null, detail = null } = {}) {
  await env.DB.prepare(
    "INSERT INTO events_log (account_id, booking_id, event_type_id, type, detail, ts) VALUES (?,?,?,?,?,?)"
  ).bind(account_id, booking_id, event_type_id, type, detail ? String(detail).slice(0, 500) : null, now()).run();
}
async function rateLimit(env, key, limit, windowSec) {
  const bucket = Math.floor(now() / 1e3 / windowSec);
  const k = `rl:${key}:${bucket}`;
  const cur = parseInt(await env.KV.get(k) || "0", 10);
  if (cur >= limit) return false;
  await env.KV.put(k, String(cur + 1), { expirationTtl: Math.max(60, windowSec + 60) });
  return true;
}

// src/time.js
var dtfCache = /* @__PURE__ */ new Map();
function dtf(tz) {
  let f = dtfCache.get(tz);
  if (!f) {
    f = new Intl.DateTimeFormat("en-US", {
      timeZone: tz,
      hourCycle: "h23",
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      weekday: "short"
    });
    dtfCache.set(tz, f);
  }
  return f;
}
var WD = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };
function isValidTz(tz) {
  if (typeof tz !== "string" || !tz) return false;
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}
function partsIn(ts, tz) {
  const p = {};
  for (const { type, value } of dtf(tz).formatToParts(new Date(ts))) p[type] = value;
  const hour = Number(p.hour) % 24;
  return {
    y: Number(p.year),
    m: Number(p.month),
    d: Number(p.day),
    hour,
    minute: Number(p.minute),
    second: Number(p.second),
    weekday: WD[p.weekday],
    minutes: hour * 60 + Number(p.minute),
    date: `${p.year}-${p.month}-${p.day}`
  };
}
function offsetAt(ts, tz) {
  const p = partsIn(ts, tz);
  const asUtc = Date.UTC(p.y, p.m - 1, p.d, p.hour, p.minute, p.second);
  return asUtc - Math.floor(ts / 1e3) * 1e3;
}
function zonedToUtc(dateStr, minutes, tz) {
  const [y, m, d] = dateStr.split("-").map(Number);
  const guess = Date.UTC(y, m - 1, d, 0, minutes);
  const off1 = offsetAt(guess, tz);
  let ts = guess - off1;
  const off2 = offsetAt(ts, tz);
  if (off2 !== off1) {
    const alt = guess - off2;
    const pa = partsIn(alt, tz);
    ts = pa.date === dateStr && pa.minutes === minutes ? alt : Math.max(ts, alt);
  }
  return ts;
}
function addDays(dateStr, n) {
  const [y, m, d] = dateStr.split("-").map(Number);
  const t = new Date(Date.UTC(y, m - 1, d + n));
  return t.toISOString().slice(0, 10);
}
function weekdayOf(dateStr) {
  const [y, m, d] = dateStr.split("-").map(Number);
  return new Date(Date.UTC(y, m - 1, d)).getUTCDay();
}
function fmtWhen(ts, tz, opts = {}) {
  return new Intl.DateTimeFormat("en-US", {
    timeZone: tz,
    weekday: "long",
    month: "long",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
    timeZoneName: "short",
    ...opts
  }).format(new Date(ts));
}

// src/slots.js
function windowsForDate(rules2, dateStr) {
  const overrides = rules2.filter((r) => r.override_date === dateStr);
  if (overrides.length) return overrides.filter((r) => r.start_min != null).map((r) => [r.start_min, r.end_min]);
  const wd = weekdayOf(dateStr);
  return rules2.filter((r) => r.override_date == null && r.weekday === wd && r.start_min != null).map((r) => [r.start_min, r.end_min]);
}
function stepFor(duration) {
  if (duration <= 15) return 15;
  if (duration <= 30) return 30;
  return 30;
}
function computeSlots({ event, rules: rules2, tz, busy, now: now2, fromDate, days, bookingsPerDay = {} }) {
  const dur = event.duration_min * 6e4;
  const before = (event.buffer_before || 0) * 6e4;
  const after = (event.buffer_after || 0) * 6e4;
  const earliest = now2 + (event.min_notice_min || 0) * 6e4;
  const todayHost = partsIn(now2, tz).date;
  const lastDate = addDays(todayHost, event.horizon_days || 30);
  const step = stepFor(event.duration_min) * 6e4;
  const out = {};
  for (let i = 0; i < days; i++) {
    const date = addDays(fromDate, i);
    if (date < todayHost || date > lastDate) continue;
    if (event.max_per_day && (bookingsPerDay[date] || 0) >= event.max_per_day) continue;
    const list = [];
    for (const [s, e] of windowsForDate(rules2, date)) {
      const wStart = zonedToUtc(date, s, tz);
      const wEnd = zonedToUtc(date, e, tz);
      for (let t = wStart; t + dur <= wEnd; t += step) {
        if (t < earliest) continue;
        const end = t + dur;
        const clash = busy.some((b) => t - before < b.end && end + after > b.start);
        if (!clash) list.push(t);
      }
    }
    if (list.length) out[date] = [...new Set(list)].sort((a, b) => a - b);
  }
  return out;
}

// src/calendar.js
var G_AUTH = "https://accounts.google.com/o/oauth2/v2/auth";
var G_TOKEN = "https://oauth2.googleapis.com/token";
var G_SCOPES = [
  "openid",
  "email",
  "https://www.googleapis.com/auth/calendar.events",
  "https://www.googleapis.com/auth/calendar.freebusy"
].join(" ");
var M_AUTH = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize";
var M_TOKEN = "https://login.microsoftonline.com/common/oauth2/v2.0/token";
var M_SCOPES = "openid email offline_access User.Read Calendars.ReadWrite";
function providerReady(env, provider) {
  if (provider === "google") return !!(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET);
  if (provider === "microsoft") return !!(env.MS_CLIENT_ID && env.MS_CLIENT_SECRET);
  return false;
}
function redirectUri(env, provider) {
  return `${env.PUBLIC_BASE}/oauth/${provider}/callback`;
}
function authUrl(env, provider, state) {
  const p = new URLSearchParams({ response_type: "code", state, redirect_uri: redirectUri(env, provider) });
  if (provider === "google") {
    p.set("client_id", env.GOOGLE_CLIENT_ID);
    p.set("scope", G_SCOPES);
    p.set("access_type", "offline");
    p.set("prompt", "consent");
    p.set("include_granted_scopes", "true");
    return `${G_AUTH}?${p}`;
  }
  p.set("client_id", env.MS_CLIENT_ID);
  p.set("scope", M_SCOPES);
  p.set("response_mode", "query");
  p.set("prompt", "select_account");
  return `${M_AUTH}?${p}`;
}
async function tokenRequest(env, provider, params) {
  const body = new URLSearchParams({
    ...params,
    client_id: provider === "google" ? env.GOOGLE_CLIENT_ID : env.MS_CLIENT_ID,
    client_secret: provider === "google" ? env.GOOGLE_CLIENT_SECRET : env.MS_CLIENT_SECRET
  });
  if (provider === "microsoft") body.set("scope", M_SCOPES);
  const r = await fetch(provider === "google" ? G_TOKEN : M_TOKEN, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(`${provider} token error: ${data.error_description || data.error || r.status}`);
  return data;
}
function emailFromIdToken(idToken) {
  try {
    const payload = JSON.parse(atob(idToken.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
    return payload.email || payload.preferred_username || null;
  } catch {
    return null;
  }
}
async function exchangeCode(env, provider, code) {
  const t = await tokenRequest(env, provider, {
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectUri(env, provider)
  });
  return {
    access_token: t.access_token,
    refresh_token: t.refresh_token,
    expires_at: now() + (t.expires_in || 3600) * 1e3 - 6e4,
    email: t.id_token ? emailFromIdToken(t.id_token) : null
  };
}
async function accessToken(env, cal) {
  const tok = JSON.parse(await decrypt(env, cal.tokens_enc));
  if (tok.expires_at > now()) return tok.access_token;
  const t = await tokenRequest(env, cal.provider, { grant_type: "refresh_token", refresh_token: tok.refresh_token });
  const next = {
    ...tok,
    access_token: t.access_token,
    refresh_token: t.refresh_token || tok.refresh_token,
    expires_at: now() + (t.expires_in || 3600) * 1e3 - 6e4
  };
  await env.DB.prepare("UPDATE calendars SET tokens_enc = ?, status = ? WHERE id = ?").bind(await encrypt(env, JSON.stringify(next)), "ok", cal.id).run();
  return next.access_token;
}
async function markBroken(env, cal, err) {
  await env.DB.prepare("UPDATE calendars SET status = ? WHERE id = ?").bind("error: " + String(err).slice(0, 120), cal.id).run();
}
async function busyFor(env, cal, from, to) {
  const key = `busy:${cal.id}:${Math.floor(from / 36e5)}:${Math.floor(to / 36e5)}`;
  const cached = await env.KV.get(key, "json");
  if (cached) return cached;
  let busy = [];
  try {
    const at = await accessToken(env, cal);
    if (cal.provider === "google") {
      const r = await fetch("https://www.googleapis.com/calendar/v3/freeBusy", {
        method: "POST",
        headers: { authorization: `Bearer ${at}`, "content-type": "application/json" },
        body: JSON.stringify({ timeMin: new Date(from).toISOString(), timeMax: new Date(to).toISOString(), items: [{ id: "primary" }] })
      });
      const d = await r.json();
      if (!r.ok) throw new Error(d.error?.message || r.status);
      busy = (d.calendars?.primary?.busy || []).map((b) => ({ start: Date.parse(b.start), end: Date.parse(b.end) }));
    } else {
      let url = `https://graph.microsoft.com/v1.0/me/calendarView?startDateTime=${encodeURIComponent(new Date(from).toISOString())}&endDateTime=${encodeURIComponent(new Date(to).toISOString())}&$select=start,end,showAs,isCancelled&$top=200`;
      for (let page2 = 0; url && page2 < 5; page2++) {
        const r = await fetch(url, { headers: { authorization: `Bearer ${at}`, Prefer: 'outlook.timezone="UTC"' } });
        const d = await r.json();
        if (!r.ok) throw new Error(d.error?.message || r.status);
        for (const ev of d.value || []) {
          if (ev.isCancelled || ev.showAs === "free" || ev.showAs === "workingElsewhere") continue;
          busy.push({ start: Date.parse(ev.start.dateTime + "Z"), end: Date.parse(ev.end.dateTime + "Z") });
        }
        url = d["@odata.nextLink"] || null;
      }
    }
    await env.KV.put(key, JSON.stringify(busy), { expirationTtl: 120 });
  } catch (e) {
    await markBroken(env, cal, e.message || e);
    throw e;
  }
  return busy;
}
async function createEvent(env, cal, { title, description, start, end, attendee, location, wantVideo }) {
  const at = await accessToken(env, cal);
  if (cal.provider === "google") {
    const body2 = {
      summary: title,
      description,
      start: { dateTime: new Date(start).toISOString() },
      end: { dateTime: new Date(end).toISOString() },
      attendees: [{ email: attendee.email, displayName: attendee.name }],
      location: location || void 0,
      reminders: { useDefault: true }
    };
    if (wantVideo) body2.conferenceData = { createRequest: { requestId: crypto.randomUUID(), conferenceSolutionKey: { type: "hangoutsMeet" } } };
    const r2 = await fetch(
      "https://www.googleapis.com/calendar/v3/calendars/primary/events?sendUpdates=all&conferenceDataVersion=1",
      { method: "POST", headers: { authorization: `Bearer ${at}`, "content-type": "application/json" }, body: JSON.stringify(body2) }
    );
    const d2 = await r2.json();
    if (!r2.ok) throw new Error(d2.error?.message || r2.status);
    const meet = d2.hangoutLink || d2.conferenceData?.entryPoints?.find((e) => e.entryPointType === "video")?.uri || null;
    return { id: d2.id, meet_url: meet };
  }
  const body = {
    subject: title,
    body: { contentType: "text", content: description || "" },
    start: { dateTime: new Date(start).toISOString().replace("Z", ""), timeZone: "UTC" },
    end: { dateTime: new Date(end).toISOString().replace("Z", ""), timeZone: "UTC" },
    attendees: [{ emailAddress: { address: attendee.email, name: attendee.name }, type: "required" }]
  };
  if (location) body.location = { displayName: location };
  if (wantVideo) {
    body.isOnlineMeeting = true;
    body.onlineMeetingProvider = "teamsForBusiness";
  }
  const r = await fetch("https://graph.microsoft.com/v1.0/me/events", {
    method: "POST",
    headers: { authorization: `Bearer ${at}`, "content-type": "application/json" },
    body: JSON.stringify(body)
  });
  const d = await r.json();
  if (!r.ok) throw new Error(d.error?.message || r.status);
  return { id: d.id, meet_url: d.onlineMeeting?.joinUrl || null };
}
async function deleteEvent(env, cal, eventId) {
  const at = await accessToken(env, cal);
  if (cal.provider === "google") {
    await fetch(`https://www.googleapis.com/calendar/v3/calendars/primary/events/${encodeURIComponent(eventId)}?sendUpdates=all`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${at}` }
    });
    return;
  }
  const r = await fetch(`https://graph.microsoft.com/v1.0/me/events/${encodeURIComponent(eventId)}/cancel`, {
    method: "POST",
    headers: { authorization: `Bearer ${at}`, "content-type": "application/json" },
    body: JSON.stringify({ comment: "This meeting was cancelled." })
  });
  if (!r.ok && r.status !== 404) {
    await fetch(`https://graph.microsoft.com/v1.0/me/events/${encodeURIComponent(eventId)}`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${at}` }
    });
  }
}

// src/email.js
async function resendFor(env, account) {
  if (!account.resend_key_enc || !account.from_email) return null;
  const key = await decrypt(env, account.resend_key_enc);
  return { key, from: account.from_email, reply_to: account.reply_to || void 0, base: env.RESEND_BASE || void 0 };
}
async function sendMail(sender, { to, subject, html: html2, text, attachments, reply_to }) {
  const r = await fetch((sender.base || "https://api.resend.com") + "/emails", {
    method: "POST",
    headers: { authorization: `Bearer ${sender.key}`, "content-type": "application/json" },
    body: JSON.stringify({
      from: sender.from,
      to: Array.isArray(to) ? to : [to],
      subject,
      html: html2,
      text,
      reply_to: reply_to || sender.reply_to,
      attachments
    })
  });
  if (!r.ok) {
    const d = await r.json().catch(() => ({}));
    throw new Error("Email failed: " + (d.message || r.status));
  }
  return r.json();
}
var icsDate = (ts) => new Date(ts).toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
var icsText = (s) => String(s || "").replace(/\\/g, "\\\\").replace(/\n/g, "\\n").replace(/[,;]/g, (c) => "\\" + c);
function buildIcs({ uid, method = "REQUEST", start, end, title, description, location, organizer, attendee, sequence = 0 }) {
  const lines = [
    "BEGIN:VCALENDAR",
    "VERSION:2.0",
    "PRODID:-//Bookvyo//EN",
    `METHOD:${method}`,
    "BEGIN:VEVENT",
    `UID:${uid}`,
    `SEQUENCE:${sequence}`,
    `DTSTAMP:${icsDate(Date.now())}`,
    `DTSTART:${icsDate(start)}`,
    `DTEND:${icsDate(end)}`,
    `SUMMARY:${icsText(title)}`,
    `DESCRIPTION:${icsText(description)}`,
    location ? `LOCATION:${icsText(location)}` : null,
    `ORGANIZER;CN=${icsText(organizer.name)}:mailto:${organizer.email}`,
    `ATTENDEE;CN=${icsText(attendee.name)};RSVP=FALSE:mailto:${attendee.email}`,
    method === "CANCEL" ? "STATUS:CANCELLED" : "STATUS:CONFIRMED",
    "END:VEVENT",
    "END:VCALENDAR"
  ].filter(Boolean);
  return lines.join("\r\n");
}
var toBase64 = (s) => btoa(unescape(encodeURIComponent(s)));
function shell(inner) {
  return `<!doctype html><html><body style="margin:0;background:#f6f1e7;font-family:-apple-system,Segoe UI,Helvetica,Arial,sans-serif;color:#14233a">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:28px 14px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:520px;background:#fbf8f2;border:2px solid #14233a;border-radius:6px">
<tr><td style="padding:26px 28px">${inner}</td></tr></table>
<p style="font-size:12px;color:#4c5566;margin:14px 0 0">Sent by Bookvyo</p></td></tr></table></body></html>`;
}
function inviteEmail({ workspace, inviter, name, link }) {
  return {
    subject: `${inviter} invited you to ${workspace} on Bookvyo`,
    html: shell(`<p style="margin:0 0 8px;font-size:15px">Hi ${esc(String(name || "").split(" ")[0] || "there")},</p>
<p style="margin:0 0 18px;font-size:15px">${esc(inviter)} added you to <b>${esc(workspace)}</b> on Bookvyo, so people can book meetings with you from the team's booking pages.</p>
<p style="margin:0 0 18px"><a href="${esc(link)}" style="display:inline-block;background:#14233a;color:#fbf8f2;padding:12px 20px;border-radius:6px;font-weight:700;text-decoration:none">Join ${esc(workspace)}</a></p>
<p style="margin:0;font-size:14px;color:#4c5566">Then connect your calendar and set your hours. The link works for 14 days.</p>`),
    text: `${inviter} added you to ${workspace} on Bookvyo.

Join here: ${link}

Then connect your calendar and set your hours. The link works for 14 days.`
  };
}
function codeEmail({ code, hostName, title }) {
  return {
    subject: `${code} is your code to confirm your meeting`,
    html: shell(`<p style="margin:0 0 8px;font-size:15px">Confirm your meeting with ${esc(hostName)}</p>
<p style="margin:0 0 18px;font-size:15px;color:#4c5566">${esc(title)}</p>
<p style="margin:0 0 18px;font-size:40px;font-weight:800;letter-spacing:8px">${code}</p>
<p style="margin:0;font-size:14px;color:#4c5566">Enter this code on the booking page. It works for 10 minutes. If you didn't try to book, ignore this email.</p>`),
    text: `Your code: ${code}

Enter it on the booking page to confirm your meeting with ${hostName}. It works for 10 minutes.`
  };
}
function details({ booking, event, host, tz, manageUrl, location }) {
  const when = fmtWhen(booking.start_utc, tz);
  return `<p style="margin:0 0 4px;font-size:20px;font-weight:700">${esc(event.title)}</p>
<p style="margin:0 0 14px;font-size:15px">${esc(when)} &middot; ${event.duration_min} min</p>
<p style="margin:0 0 6px;font-size:14px"><b>With:</b> ${esc(host)}</p>
${location ? `<p style="margin:0 0 6px;font-size:14px"><b>Where:</b> ${location.startsWith("http") ? `<a href="${esc(location)}">${esc(location)}</a>` : esc(location)}</p>` : ""}
${booking.notes ? `<p style="margin:0 0 6px;font-size:14px"><b>Notes:</b> ${esc(booking.notes)}</p>` : ""}
${manageUrl ? `<p style="margin:18px 0 0;font-size:14px"><a href="${esc(manageUrl)}" style="color:#c7340f">Reschedule or cancel</a></p>` : ""}`;
}
function confirmEmail(ctx) {
  return {
    subject: `Confirmed: ${ctx.event.title} with ${ctx.hostName}`,
    html: shell(`<p style="margin:0 0 16px;font-size:15px;color:#4c5566">You're booked.</p>` + details({ ...ctx, host: ctx.hostName, tz: ctx.booking.booker_tz || ctx.hostTz })),
    text: `You're booked: ${ctx.event.title} with ${ctx.hostName}, ${fmtWhen(ctx.booking.start_utc, ctx.booking.booker_tz || ctx.hostTz)}.
Reschedule or cancel: ${ctx.manageUrl}`
  };
}
function hostNewEmail(ctx) {
  return {
    subject: `New booking: ${ctx.booking.booker_name}, ${fmtWhen(ctx.booking.start_utc, ctx.hostTz, { weekday: "short", month: "short" })}`,
    html: shell(`<p style="margin:0 0 16px;font-size:15px;color:#4c5566">New booking from ${esc(ctx.booking.booker_name)} (${esc(ctx.booking.booker_email)}), email verified.</p>` + details({ ...ctx, host: ctx.booking.booker_name, tz: ctx.hostTz, manageUrl: `${ctx.base}/app` })),
    text: `New booking from ${ctx.booking.booker_name} <${ctx.booking.booker_email}>: ${fmtWhen(ctx.booking.start_utc, ctx.hostTz)}`
  };
}
function reminderEmail(ctx, label) {
  return {
    subject: `Reminder: ${ctx.event.title} ${label}`,
    html: shell(`<p style="margin:0 0 16px;font-size:15px;color:#4c5566">Your meeting starts ${esc(label)}.</p>` + details({ ...ctx, host: ctx.hostName, tz: ctx.booking.booker_tz || ctx.hostTz })),
    text: `Reminder: ${ctx.event.title} with ${ctx.hostName} starts ${label}.
Reschedule or cancel: ${ctx.manageUrl}`
  };
}
function cancelEmail(ctx, byHost) {
  return {
    subject: `Cancelled: ${ctx.event.title}`,
    html: shell(`<p style="margin:0 0 16px;font-size:15px;color:#4c5566">${byHost ? `${esc(ctx.hostName)} cancelled this meeting.` : "This meeting is cancelled."}</p>` + details({ ...ctx, host: ctx.hostName, tz: ctx.booking.booker_tz || ctx.hostTz, manageUrl: null }) + `<p style="margin:18px 0 0;font-size:14px"><a href="${esc(ctx.bookUrl)}" style="color:#c7340f">Book a new time</a></p>`),
    text: `Cancelled: ${ctx.event.title}. Book a new time: ${ctx.bookUrl}`
  };
}

// src/booking.js
var HOLD_MS = 10 * 6e4;
async function bvResolve(env, handle) {
  const account = await env.DB.prepare("SELECT * FROM accounts WHERE handle = ?").bind(handle).first();
  if (account) return { account, handle };
  const w = await env.DB.prepare("SELECT account_id, member_id FROM workspace_members WHERE handle = ?").bind(handle).first();
  if (w) {
    const [acc, pin] = await Promise.all([
      env.DB.prepare("SELECT * FROM accounts WHERE id = ?").bind(w.account_id).first(),
      env.DB.prepare("SELECT * FROM members WHERE id = ?").bind(w.member_id).first()
    ]);
    if (acc && pin) return { account: acc, pin, handle };
  }
  const old = await env.DB.prepare("SELECT account_id, member_id FROM handle_redirects WHERE old_handle = ?").bind(handle).first();
  if (old) {
    const cur = old.member_id ? await env.DB.prepare("SELECT handle FROM workspace_members WHERE account_id = ? AND member_id = ?").bind(old.account_id, old.member_id).first() : await env.DB.prepare("SELECT handle FROM accounts WHERE id = ?").bind(old.account_id).first();
    if (cur && cur.handle && cur.handle !== handle) return { moved: cur.handle };
  }
  return null;
}
async function bvLoadEvent(env, r, slug) {
  const account = r.account;
  const event = await env.DB.prepare("SELECT * FROM event_types WHERE account_id = ? AND slug = ? AND active = 1").bind(account.id, slug).first();
  if (!event) return { account };
  const owner = await env.DB.prepare("SELECT * FROM members WHERE id = ?").bind(event.member_id).first();
  const hosts = await eventHosts(env, event, owner);
  if (r.pin) {
    const mine = hosts.filter((h) => h.id === r.pin.id)[0];
    if (!mine) return { account };
    return { account, event, member: mine, hosts: [mine], handle: r.handle };
  }
  return { account, event, member: owner, hosts, handle: account.handle };
}
async function bvHandleTaken(env, h, accountId, memberId) {
  const a = await env.DB.prepare("SELECT id FROM accounts WHERE handle = ?").bind(h).first();
  if (a && !(memberId == null && a.id === accountId)) return true;
  const w = await env.DB.prepare("SELECT account_id, member_id FROM workspace_members WHERE handle = ?").bind(h).first();
  if (w && !(memberId != null && w.account_id === accountId && w.member_id === memberId)) return true;
  const o = await env.DB.prepare("SELECT account_id, member_id FROM handle_redirects WHERE old_handle = ?").bind(h).first();
  if (o && !(o.account_id === accountId && (o.member_id || null) === (memberId == null ? null : memberId))) return true;
  return false;
}
async function bvKeepOld(env, old, next, accountId, memberId) {
  const stmts = [];
  if (next) stmts.push(env.DB.prepare("DELETE FROM handle_redirects WHERE old_handle = ?").bind(next));
  if (old && next) stmts.push(env.DB.prepare("INSERT OR REPLACE INTO handle_redirects (old_handle, account_id, member_id, created_at) VALUES (?,?,?,?)").bind(old, accountId, memberId == null ? null : memberId, Date.now()));
  if (stmts.length) await env.DB.batch(stmts);
}
async function bvMine(env, accountId, memberId) {
  const w = await env.DB.prepare("SELECT handle, role FROM workspace_members WHERE account_id = ? AND member_id = ?").bind(accountId, memberId).first();
  return { handle: w && w.handle || null, role: w && w.role || "owner" };
}
async function bvAutoHandle(env, accountId, memberId) {
  try {
    const w = await env.DB.prepare("SELECT handle FROM workspace_members WHERE account_id = ? AND member_id = ?").bind(accountId, memberId).first();
    if (!w || w.handle) return;
    const m = await env.DB.prepare("SELECT name FROM members WHERE id = ?").bind(memberId).first();
    const base = String(m && m.name || "").toLowerCase().replace(/[^a-z0-9]+/g, "").slice(0, 36);
    if (base.length < 2) return;
    for (const h of [base, base + "2", base + "3", base + "4", base + "5"]) {
      if (!SLUG.test(h) || RESERVED.has(h) || await bvHandleTaken(env, h, accountId, memberId)) continue;
      await env.DB.prepare("UPDATE workspace_members SET handle = ? WHERE account_id = ? AND member_id = ?").bind(h, accountId, memberId).run();
      return;
    }
  } catch (e) {
  }
}
async function loadEvent(env, handle, slug) {
  const bvR = await bvResolve(env, handle);
  if (!bvR) return null;
  if (bvR.moved) return { moved: bvR.moved };
  return bvLoadEvent(env, bvR, slug);
}
async function bvLoadEventOld(env, handle, slug) {
  const account = await env.DB.prepare("SELECT * FROM accounts WHERE handle = ?").bind(handle).first();
  if (!account) return null;
  const event = await env.DB.prepare("SELECT * FROM event_types WHERE account_id = ? AND slug = ? AND active = 1").bind(account.id, slug).first();
  if (!event) return { account };
  const member = await env.DB.prepare("SELECT * FROM members WHERE id = ?").bind(event.member_id).first();
  const hosts = await eventHosts(env, event, member);
  return { account, event, member, hosts };
}
async function eventHosts(env, event, member) {
  const r = await env.DB.prepare(
    `SELECT m.* FROM event_hosts h JOIN members m ON m.id = h.member_id
       JOIN workspace_members w ON w.member_id = m.id AND w.account_id = ?
     WHERE h.event_type_id = ? ORDER BY h.pos, (m.id = ?) DESC, m.id`
  ).bind(event.account_id, event.id, event.member_id).all();
  return r.results.length ? r.results : member ? [member] : [];
}
function pickPool(ctx, hostId) {
  const hosts = ctx.hosts && ctx.hosts.length ? ctx.hosts : [ctx.member];
  const id = Number(hostId);
  if (id) {
    const h = hosts.filter((x) => x.id === id);
    if (h.length) return h;
  }
  return hosts;
}
async function fairOrder(env, event, hosts) {
  if (hosts.length < 2) return hosts;
  if (event.assign_mode === "priority") return hosts;
  const r = await env.DB.prepare(
    `SELECT member_id, COUNT(*) AS n FROM bookings WHERE event_type_id = ? AND status = 'confirmed' AND created_at > ? GROUP BY member_id`
  ).bind(event.id, now() - 30 * 864e5).all();
  const n = Object.fromEntries(r.results.map((x) => [x.member_id, x.n]));
  return hosts.map((h) => ({ h, k: (n[h.id] || 0) / Math.max(h.weight || 1, 1), r: Math.random() })).sort((a, b) => a.k - b.k || a.r - b.r).map((x) => x.h);
}
async function memberBusy(env, member, from, to, { skipCalendars = false } = {}) {
  const t = now();
  const rows = await env.DB.prepare(
    `SELECT start_utc, end_utc FROM bookings WHERE member_id = ?
       AND (status = 'confirmed' OR (status = 'pending' AND hold_until > ?))
       AND start_utc < ? AND end_utc > ?`
  ).bind(member.id, t, to, from).all();
  const busy = rows.results.map((r) => ({ start: r.start_utc, end: r.end_utc }));
  if (!skipCalendars) {
    const cals = await env.DB.prepare("SELECT * FROM calendars WHERE member_id = ? AND check_busy = 1").bind(member.id).all();
    const results = await Promise.allSettled(cals.results.map((c) => busyFor(env, c, from, to)));
    for (const r of results) if (r.status === "fulfilled") busy.push(...r.value);
  }
  return busy;
}
async function perDayCounts(env, event, tz, from, to) {
  if (!event.max_per_day) return {};
  const rows = await env.DB.prepare(
    `SELECT start_utc FROM bookings WHERE event_type_id = ? AND status = 'confirmed' AND start_utc >= ? AND start_utc < ?`
  ).bind(event.id, from, to).all();
  const out = {};
  for (const r of rows.results) {
    const d = partsIn(r.start_utc, tz).date;
    out[d] = (out[d] || 0) + 1;
  }
  return out;
}
async function rules(env, member) {
  const r = await env.DB.prepare("SELECT weekday, override_date, start_min, end_min FROM availability WHERE member_id = ?").bind(member.id).all();
  return r.results;
}
async function openByHost(env, ctx, fromDate, days, hostId) {
  const { event, member } = ctx;
  const tz = member.time_zone;
  const t = now();
  const today = partsIn(t, tz).date;
  const start = fromDate && fromDate > today ? fromDate : today;
  const span = Math.min(Math.max(days || 35, 1), 62);
  const from = t;
  const to = t + (span + 2) * 864e5 + (start > today ? Date.parse(start) - Date.parse(today) : 0);
  const pool = pickPool(ctx, hostId);
  const counts = await perDayCounts(env, event, tz, from, to);
  return Promise.all(
    pool.map(async (h) => {
      const [busy, rs] = await Promise.all([memberBusy(env, h, from, to), rules(env, h)]);
      return { host: h, slots: computeSlots({ event, rules: rs, tz: h.time_zone, busy, now: t, fromDate: start, days: span, bookingsPerDay: counts }) };
    })
  );
}
async function slotsFor(env, ctx, fromDate, days, hostId) {
  const tz = ctx.member.time_zone;
  const list = await openByHost(env, ctx, fromDate, days, hostId);
  if (list.length === 1 && list[0].host.time_zone === tz) return list[0].slots;
  const all = /* @__PURE__ */ new Set();
  for (const x of list) for (const k in x.slots) for (const ts of x.slots[k]) all.add(ts);
  const out = {};
  for (const ts of [...all].sort((a, b) => a - b)) {
    const d = partsIn(ts, tz).date;
    (out[d] = out[d] || []).push(ts);
  }
  return out;
}
async function handleSlots(env, ctx, url) {
  const slots = await slotsFor(env, ctx, url.searchParams.get("from"), parseInt(url.searchParams.get("days") || "35", 10), url.searchParams.get("host"));
  return json({ host_tz: ctx.member.time_zone, slots });
}
async function turnstileOk(env, token, ip) {
  if (!env.TURNSTILE_SECRET) return true;
  if (!token) return false;
  const body = new FormData();
  body.append("secret", env.TURNSTILE_SECRET);
  body.append("response", token);
  if (ip) body.append("remoteip", ip);
  const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body });
  const d = await r.json().catch(() => ({}));
  return !!d.success;
}
async function isBlocked(env, accountId, email, ip) {
  const domain = email.split("@")[1];
  const row = await env.DB.prepare(
    `SELECT kind, value FROM blocks WHERE account_id = ? AND ((kind='email' AND value=?) OR (kind='domain' AND value=?) OR (kind='ip' AND value=?)) LIMIT 1`
  ).bind(accountId, email, domain, ip || "").first();
  return row;
}
async function reserve(env, p) {
  const t = now();
  const r = await env.DB.prepare(
    `INSERT INTO bookings (account_id, event_type_id, member_id, booker_name, booker_email, booker_phone, booker_tz, notes,
       start_utc, end_utc, status, hold_until, manage_token, ip, created_at)
     SELECT ?,?,?,?,?,?,?,?,?,?,'pending',?,?,?,?
     WHERE NOT EXISTS (
       SELECT 1 FROM bookings WHERE member_id = ?
         AND (status = 'confirmed' OR (status = 'pending' AND hold_until > ?))
         AND start_utc < ? AND end_utc > ?)`
  ).bind(
    p.account_id,
    p.event_type_id,
    p.member_id,
    p.booker_name,
    p.booker_email,
    p.booker_phone,
    p.booker_tz,
    p.notes,
    p.start,
    p.end,
    p.hold_until,
    p.manage_token,
    p.ip,
    t,
    p.member_id,
    t,
    p.end + p.after,
    p.start - p.before
  ).run();
  return r.meta.changes ? { ok: true, id: r.meta.last_row_id } : { ok: false };
}
async function handleStart(env, ctx, req, body) {
  const { account, event, member } = ctx;
  const ip = req.headers.get("cf-connecting-ip") || "";
  const email = String(body.email || "").trim().toLowerCase();
  const name = String(body.name || "").trim().slice(0, 120);
  const notes = String(body.notes || "").trim().slice(0, 1e3);
  const phone = String(body.phone || "").trim().slice(0, 40);
  const start = Number(body.start);
  const booker_tz = isValidTz(body.tz) ? body.tz : member.time_zone;
  if (!name || !isEmail(email)) return json({ error: "Please enter your name and a real email address." }, 400);
  if (event.location_type === "phone" && !phone) return json({ error: "Please add a phone number for the call." }, 400);
  if (!Number.isFinite(start)) return json({ error: "Pick a time first." }, 400);
  if (!await rateLimit(env, `start-ip:${ip}`, 8, 3600)) {
    await logEvent(env, account.id, "blocked", { event_type_id: event.id, detail: `rate limit ip ${ip}` });
    return json({ error: "Too many tries. Please wait a while and try again." }, 429);
  }
  if (!await turnstileOk(env, body.turnstile, ip)) {
    await logEvent(env, account.id, "blocked", { event_type_id: event.id, detail: `bot check failed ${email}` });
    return json({ error: "The bot check did not pass. Reload the page and try again." }, 400);
  }
  const blocked = await isBlocked(env, account.id, email, ip);
  if (blocked) {
    await logEvent(env, account.id, "blocked", { event_type_id: event.id, detail: `${blocked.kind} ${blocked.value}` });
    return json({ error: "This calendar is not taking bookings from this address." }, 403);
  }
  if (!await rateLimit(env, `start-email:${email}`, 4, 3600)) return json({ error: "Too many tries for this email. Please wait an hour." }, 429);
  const existing = await env.DB.prepare(
    `SELECT start_utc FROM bookings WHERE account_id = ? AND booker_email = ? AND status = 'confirmed' AND start_utc > ? LIMIT 1`
  ).bind(account.id, email, now()).first();
  if (existing) {
    return json({ error: "You already have a meeting booked. Use the link in your confirmation email to reschedule or cancel it." }, 409);
  }
  const sender = await resendFor(env, account);
  if (!sender) return json({ error: "This calendar is not set up to take bookings yet." }, 503);
  const tz = member.time_zone;
  const date = partsIn(start, tz).date;
  const list = await openByHost(env, ctx, addDays(date, -1), 3, body.host);
  const free = list.filter((x) => (x.slots[partsIn(start, x.host.time_zone).date] || []).includes(start)).map((x) => x.host);
  if (!free.length) return json({ error: "That time was just taken. Please pick another." }, 409);
  const order = await fairOrder(env, event, free);
  await env.DB.prepare(`UPDATE bookings SET status = 'abandoned' WHERE account_id = ? AND booker_email = ? AND status = 'pending'`).bind(account.id, email).run();
  const code = randCode();
  const manage_token = randToken(24);
  const end = start + event.duration_min * 6e4;
  const base = {
    account_id: account.id,
    event_type_id: event.id,
    booker_name: name,
    booker_email: email,
    booker_phone: phone || null,
    booker_tz,
    notes: notes || null,
    start,
    end,
    before: (event.buffer_before || 0) * 6e4,
    after: (event.buffer_after || 0) * 6e4,
    hold_until: now() + HOLD_MS,
    manage_token,
    ip
  };
  let res = { ok: false };
  let host = null;
  for (const h of order) {
    res = await reserve(env, { ...base, member_id: h.id });
    if (res.ok) {
      host = h;
      break;
    }
  }
  if (!res.ok) return json({ error: "That time was just taken. Please pick another." }, 409);
  const hctx = { ...ctx, member: host };
  await env.DB.prepare("UPDATE bookings SET code_hash = ? WHERE id = ?").bind(await sha256(`${res.id}:${code}`), res.id).run();
  if (account.require_code === 0) {
    await logEvent(env, account.id, "code_sent", { booking_id: res.id, event_type_id: event.id });
    const v = await handleVerify(env, hctx, { booking: res.id, code });
    const vd = await v.json();
    return json({ ...vd, booking: res.id, confirmed: !!vd.ok }, v.status);
  }
  try {
    const m = codeEmail({ code, hostName: host.name, title: event.title });
    await sendMail(sender, { to: email, ...m });
  } catch (e) {
    await env.DB.prepare(`UPDATE bookings SET status = 'abandoned' WHERE id = ?`).bind(res.id).run();
    return json({ error: "We could not send the code to that address. Check the spelling and try again." }, 502);
  }
  await logEvent(env, account.id, "code_sent", { booking_id: res.id, event_type_id: event.id });
  return json({ ok: true, booking: res.id, hold_until: now() + HOLD_MS, host: host.name });
}
function locationFor(event, booking) {
  if (event.location_type === "phone") return booking.booker_phone ? `Phone call to ${booking.booker_phone}` : event.location_detail || "Phone call";
  if (event.location_type === "in_person") return event.location_detail || "In person";
  if (event.location_type === "custom") return event.location_detail || "";
  return event.location_detail || "";
}
async function handleVerify(env, ctx, body) {
  const { account, event } = ctx;
  const id = Number(body.booking);
  const code = String(body.code || "").replace(/\D/g, "");
  const b = await env.DB.prepare("SELECT * FROM bookings WHERE id = ? AND account_id = ?").bind(id, account.id).first();
  if (!b || b.status !== "pending") return json({ error: "This booking attempt has expired. Please pick a time again." }, 410);
  const member = b.member_id === ctx.member.id ? ctx.member : await env.DB.prepare("SELECT * FROM members WHERE id = ?").bind(b.member_id).first() || ctx.member;
  if (b.hold_until < now()) return json({ error: "The code expired. Please pick a time again." }, 410);
  if (b.code_tries >= 5) return json({ error: "Too many wrong codes. Please pick a time again." }, 429);
  await env.DB.prepare("UPDATE bookings SET code_tries = code_tries + 1 WHERE id = ?").bind(id).run();
  if (await sha256(`${id}:${code}`) !== b.code_hash) return json({ error: "That code is not right. Check the email and try again." }, 400);
  const t = now();
  const upd = await env.DB.prepare(`UPDATE bookings SET status = 'confirmed', confirmed_at = ?, code_hash = NULL WHERE id = ? AND status = 'pending'`).bind(t, id).run();
  if (!upd.meta.changes) return json({ error: "This booking attempt has expired. Please pick a time again." }, 410);
  await logEvent(env, account.id, "booked", { booking_id: id, event_type_id: event.id });
  const booking = { ...b, status: "confirmed" };
  let location = locationFor(event, booking);
  let wroteCalendar = false;
  const cal = await env.DB.prepare("SELECT * FROM calendars WHERE member_id = ? AND write_to = 1 ORDER BY id LIMIT 1").bind(member.id).first();
  if (cal) {
    try {
      const ev = await createEvent(env, cal, {
        title: `${event.title}: ${b.booker_name}`,
        description: [b.notes, `Booked through Bookvyo. Manage: ${env.PUBLIC_BASE}/m/${b.manage_token}`].filter(Boolean).join("\n\n"),
        start: b.start_utc,
        end: b.end_utc,
        attendee: { email: b.booker_email, name: b.booker_name },
        location: location || void 0,
        wantVideo: event.location_type === "video" && !event.location_detail
      });
      wroteCalendar = true;
      if (ev.meet_url) location = ev.meet_url;
      await env.DB.prepare("UPDATE bookings SET ext_provider = ?, ext_event_id = ?, ext_calendar_id = ?, meet_url = ? WHERE id = ?").bind(cal.provider, ev.id, cal.id, ev.meet_url, id).run();
    } catch (e) {
      await logEvent(env, account.id, "calendar_error", { booking_id: id, detail: e.message });
    }
  }
  const sender = await resendFor(env, account);
  const manageUrl = `${env.PUBLIC_BASE}/m/${b.manage_token}`;
  const mctx = { booking, event, hostName: member.name, hostTz: member.time_zone, manageUrl, location, base: env.PUBLIC_BASE };
  if (sender) {
    const conf = confirmEmail(mctx);
    const attachments = wroteCalendar ? void 0 : [
      {
        filename: "invite.ics",
        content: toBase64(
          buildIcs({
            uid: `bookvyo-${id}@bookvyo.com`,
            start: b.start_utc,
            end: b.end_utc,
            title: `${event.title} with ${member.name}`,
            description: `Reschedule or cancel: ${manageUrl}`,
            location,
            organizer: { name: member.name, email: member.email },
            attendee: { name: b.booker_name, email: b.booker_email }
          })
        )
      }
    ];
    await Promise.allSettled([
      sendMail(sender, { to: b.booker_email, ...conf, attachments, reply_to: member.email }),
      sendMail(sender, { to: member.email, ...hostNewEmail(mctx), reply_to: b.booker_email })
    ]);
  }
  return json({ ok: true, start: b.start_utc, end: b.end_utc, location, manage: `/m/${b.manage_token}`, host: member.name });
}
async function cancelBooking(env, booking, { byHost }) {
  if (!["confirmed"].includes(booking.status)) return false;
  const t = now();
  await env.DB.prepare(`UPDATE bookings SET status = 'cancelled', cancelled_at = ? WHERE id = ?`).bind(t, booking.id).run();
  const event = await env.DB.prepare("SELECT * FROM event_types WHERE id = ?").bind(booking.event_type_id).first();
  const member = await env.DB.prepare("SELECT * FROM members WHERE id = ?").bind(booking.member_id).first();
  const account = await env.DB.prepare("SELECT * FROM accounts WHERE id = ?").bind(booking.account_id).first();
  await logEvent(env, account.id, byHost ? "cancelled_host" : "cancelled_booker", { booking_id: booking.id, event_type_id: event.id });
  if (booking.ext_calendar_id && booking.ext_event_id) {
    const cal = await env.DB.prepare("SELECT * FROM calendars WHERE id = ?").bind(booking.ext_calendar_id).first();
    if (cal) await deleteEvent(env, cal, booking.ext_event_id).catch((e) => logEvent(env, account.id, "calendar_error", { booking_id: booking.id, detail: e.message }));
  }
  const sender = await resendFor(env, account);
  if (sender) {
    const ctx = {
      booking,
      event,
      hostName: member.name,
      hostTz: member.time_zone,
      location: booking.meet_url || locationFor(event, booking),
      bookUrl: `${env.PUBLIC_BASE}/${account.handle}/${event.slug}`
    };
    const m = cancelEmail(ctx, byHost);
    const to = byHost ? booking.booker_email : member.email;
    const attachments = booking.ext_event_id ? void 0 : [
      {
        filename: "cancel.ics",
        content: toBase64(
          buildIcs({
            uid: `bookvyo-${booking.id}@bookvyo.com`,
            method: "CANCEL",
            sequence: 1,
            start: booking.start_utc,
            end: booking.end_utc,
            title: `${event.title} with ${member.name}`,
            description: "Cancelled",
            organizer: { name: member.name, email: member.email },
            attendee: { name: booking.booker_name, email: booking.booker_email }
          })
        )
      }
    ];
    await sendMail(sender, { to, ...m, attachments: byHost ? attachments : void 0 }).catch(() => {
    });
  }
  return true;
}

// src/owner.js
var SLUG = /^[a-z0-9][a-z0-9-]{1,39}$/;
var RESERVED = /* @__PURE__ */ new Set(["app", "api", "login", "logout", "setup", "oauth", "m", "static", "admin", "pricing", "github", "docs", "about", "privacy", "terms", "media", "bookvyo", "workspace", "workspaces", "logo", "join", "photo", "og", "signup", "billing"]);
async function currentMember(env, req) {
  const tok = getCookie(req, "bv_s");
  if (!tok) return null;
  const row = await env.DB.prepare(
    `SELECT m.*, s.expires_at, s.account_id AS session_account FROM sessions s JOIN members m ON m.id = s.member_id WHERE s.token = ?`
  ).bind(tok).first();
  if (!row || row.expires_at < now()) return null;
  if (row.session_account && row.session_account !== row.account_id) {
    const ok = await env.DB.prepare("SELECT 1 FROM workspace_members WHERE account_id = ? AND member_id = ?").bind(row.session_account, row.id).first();
    if (ok) row.account_id = row.session_account;
  }
  row.session_token = tok;
  return row;
}
async function newSession(env, memberId) {
  const token = randToken(32);
  await env.DB.prepare("INSERT INTO sessions (token, member_id, expires_at) VALUES (?,?,?)").bind(token, memberId, now() + 30 * 864e5).run();
  return token;
}
function dataImage(data, types, max) {
  const d = String(data || "");
  const ci = d.indexOf(";base64,");
  const type = ci > 5 ? d.slice(5, ci) : "";
  if (d.slice(0, 5) !== "data:" || !types.includes(type)) return { error: "Upload a PNG, JPG or WebP image." };
  let bytes;
  try {
    bytes = Uint8Array.from(atob(d.slice(ci + 8)), (c) => c.charCodeAt(0));
  } catch (e) {
    return { error: "That file could not be read." };
  }
  if (!bytes.length || bytes.length > max) return { error: "That image is too big." };
  return { type, bytes };
}
var OG_DESIGN = 3;
var INVITE_DAYS = 14;
async function wsRole(env, accountId, memberId) {
  const r = await env.DB.prepare("SELECT role FROM workspace_members WHERE account_id = ? AND member_id = ?").bind(accountId, memberId).first();
  return r ? r.role : null;
}
async function loadInvite(env, token) {
  if (!token) return null;
  const inv = await env.DB.prepare(
    `SELECT i.*, a.name AS workspace, a.handle FROM invites i JOIN accounts a ON a.id = i.account_id WHERE i.token = ? AND i.accepted_at IS NULL`
  ).bind(String(token)).first();
  if (!inv || inv.created_at < now() - INVITE_DAYS * 864e5) return null;
  const existing = await env.DB.prepare("SELECT id, name FROM members WHERE email = ?").bind(inv.email).first();
  return { ...inv, existing };
}
async function handleJoin(env, req, body) {
  const ip = req.headers.get("cf-connecting-ip") || "";
  if (!await rateLimit(env, `join:${ip}`, 10, 900)) return json({ error: "Too many tries. Wait 15 minutes." }, 429);
  const inv = await loadInvite(env, body.token);
  if (!inv) return json({ error: "This invite is no longer valid. Ask for a new one." }, 410);
  const t = now();
  let memberId;
  if (inv.existing) {
    const m = await env.DB.prepare("SELECT * FROM members WHERE id = ?").bind(inv.existing.id).first();
    if (!await verifyPassword(String(body.password || ""), m.pass_hash)) return json({ error: "That password is not right." }, 401);
    memberId = m.id;
  } else {
    const name = String(body.name || "").trim().slice(0, 80);
    if (!name) return json({ error: "Add your name." }, 400);
    if (String(body.password || "").length < 10) return json({ error: "Use a password of 10 or more characters." }, 400);
    const tz = isValidTz(body.tz) ? body.tz : "America/New_York";
    const mem = await env.DB.prepare(
      "INSERT INTO members (account_id, name, email, pass_hash, time_zone, role, created_at) VALUES (?,?,?,?,?,?,?)"
    ).bind(inv.account_id, name, inv.email, await hashPassword(String(body.password)), tz, "member", t).run();
    memberId = mem.meta.last_row_id;
    await env.DB.batch(
      [1, 2, 3, 4, 5].map(
        (wd) => env.DB.prepare("INSERT INTO availability (account_id, member_id, weekday, start_min, end_min) VALUES (?,?,?,?,?)").bind(inv.account_id, memberId, wd, 540, 1020)
      )
    );
  }
  await env.DB.batch([
    env.DB.prepare("INSERT OR IGNORE INTO workspace_members (account_id, member_id, role, created_at) VALUES (?,?,?,?)").bind(inv.account_id, memberId, "member", t),
    env.DB.prepare("UPDATE invites SET accepted_at = ? WHERE token = ?").bind(t, inv.token)
  ]);
  const token = await newSession(env, memberId);
  await bvAutoHandle(env, inv.account_id, memberId);
  await env.DB.prepare("UPDATE sessions SET account_id = ? WHERE token = ?").bind(inv.account_id, token).run();
  return json({ ok: true }, 200, { "set-cookie": sessionCookie(token) });
}
async function handleSetup(env, req, body) {
  const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM accounts").first();
  if (count.n > 0) return json({ error: "This Bookvyo is already set up. Log in instead." }, 403);
  if (!env.SETUP_TOKEN || body.token !== env.SETUP_TOKEN) return json({ error: "Setup link is not valid." }, 403);
  const handle = String(body.handle || "").trim().toLowerCase();
  const email = String(body.email || "").trim().toLowerCase();
  const tz = isValidTz(body.tz) ? body.tz : "America/New_York";
  if (!SLUG.test(handle) || RESERVED.has(handle)) return json({ error: "Pick a link name with letters, numbers and dashes." }, 400);
  if (!isEmail(email)) return json({ error: "Enter a real email." }, 400);
  if (String(body.password || "").length < 10) return json({ error: "Use a password of at least 10 characters." }, 400);
  const t = now();
  const acc = await env.DB.prepare("INSERT INTO accounts (name, handle, created_at) VALUES (?,?,?)").bind(String(body.account || body.name || handle).slice(0, 80), handle, t).run();
  const accountId = acc.meta.last_row_id;
  const mem = await env.DB.prepare(
    "INSERT INTO members (account_id, name, email, pass_hash, time_zone, role, created_at) VALUES (?,?,?,?,?,?,?)"
  ).bind(accountId, String(body.name || "").slice(0, 80) || handle, email, await hashPassword(String(body.password)), tz, "owner", t).run();
  const memberId = mem.meta.last_row_id;
  const stmts = [1, 2, 3, 4, 5].map(
    (wd) => env.DB.prepare("INSERT INTO availability (account_id, member_id, weekday, start_min, end_min) VALUES (?,?,?,?,?)").bind(accountId, memberId, wd, 540, 1020)
  );
  stmts.push(
    env.DB.prepare(
      `INSERT INTO event_types (account_id, member_id, slug, title, description, duration_min, location_type, min_notice_min, created_at)
       VALUES (?,?,?,?,?,?,?,?,?)`
    ).bind(accountId, memberId, "30min", "30 minute meeting", "A quick call to talk it through.", 30, "video", 240, t)
  );
  stmts.push(env.DB.prepare("INSERT INTO workspace_members (account_id, member_id, role, created_at) VALUES (?,?,?,?)").bind(accountId, memberId, "owner", t));
  await env.DB.batch(stmts);
  const token = await newSession(env, memberId);
  return json({ ok: true, handle }, 200, { "set-cookie": sessionCookie(token) });
}
var hosted = (env) => env.HOSTED === "1";
var TRIAL_DAYS = 14;
var stripeReady = (env) => !!(env.STRIPE_SECRET_KEY && env.STRIPE_PRICE);
function billingState(env, acc) {
  if (!hosted(env)) return { hosted: false, plan: "free", ok: true };
  if (!acc || acc.plan === "owner") return { hosted: true, plan: "free", ok: true };
  const left = acc.trial_ends ? Math.ceil((acc.trial_ends - now()) / 864e5) : 0;
  const ok = acc.plan === "active" || acc.plan === "past_due" || acc.plan === "trial" && acc.trial_ends > now();
  return { hosted: true, plan: acc.plan, ok, trial_ends: acc.trial_ends || null, days_left: Math.max(left, 0), subscribed: !!acc.stripe_sub && (acc.plan === "active" || acc.plan === "past_due"), ready: stripeReady(env) };
}
async function stripeCall(env, method, path, params) {
  const r = await fetch("https://api.stripe.com/v1" + path, {
    method,
    body: params ? new URLSearchParams(params).toString() : void 0,
    headers: { authorization: `Bearer ${env.STRIPE_SECRET_KEY}`, "content-type": "application/x-www-form-urlencoded" }
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error && d.error.message || "Stripe answered " + r.status);
  return d;
}
async function billingCheckout(env, acc, me) {
  if (!hosted(env)) return json({ error: "This Bookvyo is self-hosted. There is nothing to pay." }, 400);
  if (acc.plan === "owner") return json({ error: "This workspace is free." }, 400);
  if (!stripeReady(env)) return json({ error: "Payments are not switched on yet. You can keep using your free trial." }, 503);
  try {
    if (acc.stripe_sub && ["active", "past_due"].includes(acc.plan)) return billingPortal(env, acc);
    let customer = acc.stripe_customer;
    if (!customer) {
      const c = await stripeCall(env, "POST", "/customers", { email: me.email, name: acc.name, "metadata[ws]": String(acc.id) });
      customer = c.id;
      await env.DB.prepare("UPDATE accounts SET stripe_customer = ? WHERE id = ?").bind(customer, acc.id).run();
    }
    const s = await stripeCall(env, "POST", "/checkout/sessions", {
      mode: "subscription",
      customer,
      client_reference_id: String(acc.id),
      "line_items[0][price]": env.STRIPE_PRICE,
      "line_items[0][quantity]": "1",
      "subscription_data[metadata][ws]": String(acc.id),
      ...acc.trial_ends && acc.trial_ends > now() + 2 * 864e5 ? { "subscription_data[trial_end]": String(Math.floor(acc.trial_ends / 1e3)) } : {},
      allow_promotion_codes: "true",
      success_url: `${env.PUBLIC_BASE}/app#settings?tab=billing`,
      cancel_url: `${env.PUBLIC_BASE}/app#settings?tab=billing`
    });
    return json({ url: s.url });
  } catch (e) {
    return json({ error: "Stripe: " + e.message }, 502);
  }
}
async function billingPortal(env, acc) {
  if (!stripeReady(env) || !acc.stripe_customer) return json({ error: "There is no subscription to manage yet." }, 400);
  try {
    const p = await stripeCall(env, "POST", "/billing_portal/sessions", { customer: acc.stripe_customer, return_url: `${env.PUBLIC_BASE}/app#settings?tab=billing` });
    return json({ url: p.url });
  } catch (e) {
    return json({ error: "Stripe: " + e.message }, 502);
  }
}
async function stripeSigOk(env, req, body) {
  const h = req.headers.get("stripe-signature") || "";
  const t = (h.split(",").find((p) => p.startsWith("t=")) || "").slice(2);
  const sigs = h.split(",").filter((p) => p.startsWith("v1=")).map((p) => p.slice(3));
  if (!t || !sigs.length || !env.STRIPE_WEBHOOK_SECRET) return false;
  if (Math.abs(now() / 1e3 - Number(t)) > 600) return false;
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.STRIPE_WEBHOOK_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = [...new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${t}.${body}`)))].map((b) => b.toString(16).padStart(2, "0")).join("");
  return sigs.some((s) => timingSafeEqual(s, mac));
}
async function stripeHook(req, env) {
  const body = await req.text();
  if (!await stripeSigOk(env, req, body)) return json({ error: "bad signature" }, 400);
  const ev = JSON.parse(body);
  const o = ev.data && ev.data.object;
  if (!o) return json({ ok: true });
  if (ev.type === "checkout.session.completed" && o.mode === "subscription" && o.client_reference_id) {
    const id = Number(o.client_reference_id);
    await env.DB.prepare("UPDATE accounts SET stripe_customer = ?, stripe_sub = ?, plan = 'active' WHERE id = ? AND plan != 'owner'").bind(o.customer, o.subscription, id).run();
    await logEvent(env, id, "subscribed");
  } else if (String(ev.type).startsWith("customer.subscription.")) {
    const row = await env.DB.prepare("SELECT id FROM accounts WHERE id = ? OR stripe_sub = ? OR stripe_customer = ? LIMIT 1").bind(Number(o.metadata && o.metadata.ws) || 0, o.id, o.customer).first();
    if (!row) return json({ ok: true, unknown: true });
    const plan = ev.type === "customer.subscription.deleted" ? "canceled" : o.status === "active" || o.status === "trialing" ? "active" : o.status === "past_due" || o.status === "unpaid" ? "past_due" : "canceled";
    await env.DB.prepare("UPDATE accounts SET stripe_sub = ?, stripe_customer = ?, plan = ? WHERE id = ? AND plan != 'owner'").bind(o.id, o.customer, plan, row.id).run();
    await logEvent(env, row.id, "billing_" + plan, { detail: o.status });
  }
  return json({ ok: true });
}
async function handleSignup(env, req, body) {
  if (!hosted(env)) return json({ error: "Not found" }, 404);
  const ip = req.headers.get("cf-connecting-ip") || "";
  if (!await rateLimit(env, `signup:${ip}`, 5, 3600)) return json({ error: "Too many tries. Please wait a while." }, 429);
  if (!await turnstileOk(env, body.turnstile, ip)) return json({ error: "The bot check did not pass. Reload the page and try again." }, 400);
  const handle = String(body.handle || "").trim().toLowerCase();
  const email = String(body.email || "").trim().toLowerCase();
  const name = String(body.name || "").trim().slice(0, 80);
  const company = String(body.company || "").trim().slice(0, 80) || name;
  const tz = isValidTz(body.tz) ? body.tz : "America/New_York";
  if (!name) return json({ error: "Enter your name." }, 400);
  if (!SLUG.test(handle) || RESERVED.has(handle)) return json({ error: "The link needs 2-40 letters, numbers or dashes." }, 400);
  if (!isEmail(email)) return json({ error: "Enter a real email." }, 400);
  if (String(body.password || "").length < 10) return json({ error: "Use a password of at least 10 characters." }, 400);
  if (await env.DB.prepare("SELECT 1 FROM members WHERE email = ?").bind(email).first()) return json({ error: "You already have an account with that email. Log in instead." }, 409);
  if (await bvHandleTaken(env, handle, 0, null)) return json({ error: "That link is taken. Try another." }, 409);
  const t = now();
  const acc = await env.DB.prepare("INSERT INTO accounts (name, handle, plan, trial_ends, created_at) VALUES (?,?,?,?,?)").bind(company, handle, "trial", t + TRIAL_DAYS * 864e5, t).run();
  const accountId = acc.meta.last_row_id;
  const mem = await env.DB.prepare("INSERT INTO members (account_id, name, email, pass_hash, time_zone, role, created_at) VALUES (?,?,?,?,?,?,?)").bind(accountId, name, email, await hashPassword(String(body.password)), tz, "owner", t).run();
  const memberId = mem.meta.last_row_id;
  const stmts = [1, 2, 3, 4, 5].map((wd) => env.DB.prepare("INSERT INTO availability (account_id, member_id, weekday, start_min, end_min) VALUES (?,?,?,?,?)").bind(accountId, memberId, wd, 540, 1020));
  stmts.push(env.DB.prepare(
    `INSERT INTO event_types (account_id, member_id, slug, title, description, duration_min, location_type, min_notice_min, created_at)
     VALUES (?,?,?,?,?,?,?,?,?)`
  ).bind(accountId, memberId, "30min", "30 minute meeting", "A quick call to talk it through.", 30, "video", 240, t));
  stmts.push(env.DB.prepare("INSERT INTO workspace_members (account_id, member_id, role, created_at) VALUES (?,?,?,?)").bind(accountId, memberId, "owner", t));
  await env.DB.batch(stmts);
  await logEvent(env, accountId, "signup");
  const token = await newSession(env, memberId);
  return json({ ok: true, handle }, 200, { "set-cookie": sessionCookie(token) });
}
async function handleLogin(env, req, body) {
  const ip = req.headers.get("cf-connecting-ip") || "";
  if (!await rateLimit(env, `login:${ip}`, 10, 900)) return json({ error: "Too many tries. Wait 15 minutes." }, 429);
  const email = String(body.email || "").trim().toLowerCase();
  const m = await env.DB.prepare("SELECT * FROM members WHERE email = ?").bind(email).first();
  if (!m || !await verifyPassword(String(body.password || ""), m.pass_hash)) return json({ error: "Email or password is wrong." }, 401);
  const token = await newSession(env, m.id);
  return json({ ok: true }, 200, { "set-cookie": sessionCookie(token) });
}
async function handleLogout(env, req) {
  const tok = getCookie(req, "bv_s");
  if (tok) await env.DB.prepare("DELETE FROM sessions WHERE token = ?").bind(tok).run();
  return redirect("/login", { "set-cookie": sessionCookie("", 0) });
}
async function ownerApi(env, req, me, path, url) {
  const method = req.method;
  const body = method === "GET" || method === "DELETE" ? {} : await req.json().catch(() => ({}));
  const acc = await env.DB.prepare("SELECT * FROM accounts WHERE id = ?").bind(me.account_id).first();
  const A = me.account_id;
  let m;
  if (path === "photo" && method === "POST") {
    const img = dataImage(body.data, ["image/png", "image/jpeg", "image/webp"], 1048576);
    if (img.error) return json(img, 400);
    await env.KV.put(`photo:${me.id}`, img.bytes, { metadata: { type: img.type } });
    const pv = now();
    await env.DB.prepare("UPDATE members SET photo_v = ? WHERE id = ?").bind(pv, me.id).run();
    return json({ ok: true, url: `/photo/${me.id}?v=${pv}` });
  }
  if (path === "photo" && method === "DELETE") {
    await env.KV.delete(`photo:${me.id}`);
    await env.DB.prepare("UPDATE members SET photo_v = NULL WHERE id = ?").bind(me.id).run();
    return json({ ok: true });
  }
  if (path === "og" && method === "GET") {
    const ev = await env.DB.prepare("SELECT id, slug, title, headline, duration_min, member_id, og_key, og_v, active FROM event_types WHERE account_id = ? ORDER BY active DESC, id").bind(A).all();
    const out = [];
    for (const e of ev.results) {
      let hosts = await eventHosts(env, { id: e.id, account_id: A, member_id: e.member_id }, null);
      if (!hosts.length) {
        const one = await env.DB.prepare("SELECT * FROM members WHERE id = ?").bind(e.member_id).first();
        if (one) hosts = [one];
      }
      const h = hosts.map((x) => ({ id: x.id, name: x.name, photo: x.photo_v ? `/photo/${x.id}?v=${x.photo_v}` : null }));
      const key = (await sha256(JSON.stringify([OG_DESIGN, e.title, e.headline || "", e.duration_min, e.slug, acc.handle, acc.logo_v || 0, h]))).slice(0, 16);
      out.push({ id: e.id, slug: e.slug, title: e.title, headline: e.headline || "", duration: e.duration_min, active: e.active, hosts: h, key, og_key: e.og_key, og: e.og_v ? `/og/${e.id}.jpg?v=${e.og_v}` : null });
    }
    return json({ handle: acc.handle, name: acc.name, logo: acc.logo_v ? `/logo/${A}?v=${acc.logo_v}` : null, base: env.PUBLIC_BASE, events: out });
  }
  if (path.startsWith("og/settings/") && method === "PUT") {
    const id = parseInt(path.slice(12), 10);
    const ev = await env.DB.prepare("SELECT id FROM event_types WHERE id = ? AND account_id = ?").bind(id, A).first();
    if (!ev) return json({ error: "Meeting type not found." }, 404);
    const headline = String(body.headline || "").trim().slice(0, 90) || null;
    const dur = parseInt(body.duration_min, 10);
    if (!(dur >= 5 && dur <= 480)) return json({ error: "Pick a length between 5 minutes and 8 hours." }, 400);
    await env.DB.prepare("UPDATE event_types SET headline = ?, duration_min = ? WHERE id = ?").bind(headline, dur, id).run();
    return json({ ok: true });
  }
  if (path.startsWith("og/") && method === "PUT") {
    const id = parseInt(path.slice(3), 10);
    const ev = await env.DB.prepare("SELECT id FROM event_types WHERE id = ? AND account_id = ?").bind(id, A).first();
    if (!ev) return json({ error: "Meeting type not found." }, 404);
    const img = dataImage(body.data, ["image/jpeg", "image/png"], 1572864);
    if (img.error) return json(img, 400);
    await env.KV.put(`og:${id}`, img.bytes, { metadata: { type: img.type } });
    const v = now();
    await env.DB.prepare("UPDATE event_types SET og_v = ?, og_key = ? WHERE id = ?").bind(v, String(body.key || "").slice(0, 40), id).run();
    return json({ ok: true, url: `/og/${id}.jpg?v=${v}` });
  }
  if (path === "team" && method === "GET") {
    const [mem, inv, ev, hosts, role] = await Promise.all([
      env.DB.prepare(
        `SELECT m.id, m.name, m.email, m.time_zone, w.role, w.handle, (SELECT COUNT(*) FROM calendars c WHERE c.member_id = m.id) AS calendars
         FROM members m JOIN workspace_members w ON w.member_id = m.id WHERE w.account_id = ? ORDER BY (w.role = 'owner') DESC, m.id`
      ).bind(A).all(),
      env.DB.prepare("SELECT token, email, name, created_at FROM invites WHERE account_id = ? AND accepted_at IS NULL AND created_at > ? ORDER BY created_at DESC").bind(A, now() - INVITE_DAYS * 864e5).all(),
      env.DB.prepare("SELECT id, slug, title, member_id, active, assign_mode, guest_pick FROM event_types WHERE account_id = ? ORDER BY active DESC, id").bind(A).all(),
      env.DB.prepare("SELECT h.event_type_id, h.member_id FROM event_hosts h JOIN event_types e ON e.id = h.event_type_id WHERE e.account_id = ? ORDER BY h.pos, h.member_id").bind(A).all(),
      wsRole(env, A, me.id)
    ]);
    const inWs = new Set(mem.results.map((x) => x.id));
    return json({
      me: me.id,
      role: role || "owner",
      handle: acc.handle,
      base: env.PUBLIC_BASE,
      members: mem.results,
      invites: inv.results.map((i) => ({ ...i, link: `${env.PUBLIC_BASE}/join/${i.token}` })),
      events: ev.results.map((e) => {
        const h = hosts.results.filter((x) => x.event_type_id === e.id && inWs.has(x.member_id)).map((x) => x.member_id);
        return { ...e, hosts: h.length ? h : [e.member_id] };
      })
    });
  }
  if (path === "team/invite" && method === "POST") {
    if (await wsRole(env, A, me.id) === "member") return json({ error: "Only the workspace owner can invite people." }, 403);
    const email = String(body.email || "").trim().toLowerCase();
    const name = String(body.name || "").trim().slice(0, 80);
    if (!isEmail(email)) return json({ error: "Enter a real email address." }, 400);
    const already = await env.DB.prepare("SELECT 1 FROM members m JOIN workspace_members w ON w.member_id = m.id WHERE w.account_id = ? AND m.email = ?").bind(A, email).first();
    if (already) return json({ error: "That person is already on the team." }, 409);
    const token = randToken(24);
    await env.DB.batch([
      env.DB.prepare("DELETE FROM invites WHERE account_id = ? AND email = ? AND accepted_at IS NULL").bind(A, email),
      env.DB.prepare("INSERT INTO invites (token, account_id, email, name, invited_by, created_at) VALUES (?,?,?,?,?,?)").bind(token, A, email, name || null, me.id, now())
    ]);
    const link = `${env.PUBLIC_BASE}/join/${token}`;
    let emailed = false;
    const sender = await resendFor(env, acc);
    if (sender) {
      try {
        await sendMail(sender, { to: email, ...inviteEmail({ workspace: acc.name, inviter: me.name, name, link }), reply_to: me.email });
        emailed = true;
      } catch (e) {
      }
    }
    return json({ ok: true, link, emailed });
  }
  if (path.startsWith("team/invite/") && method === "DELETE") {
    if (await wsRole(env, A, me.id) === "member") return json({ error: "Only the workspace owner can do that." }, 403);
    await env.DB.prepare("DELETE FROM invites WHERE token = ? AND account_id = ?").bind(path.slice(12), A).run();
    return json({ ok: true });
  }
  if (path.startsWith("team/member/") && method === "DELETE") {
    if (await wsRole(env, A, me.id) === "member") return json({ error: "Only the workspace owner can remove people." }, 403);
    const id = parseInt(path.slice(12), 10);
    if (!id || id === me.id) return json({ error: "You cannot remove yourself." }, 400);
    if (await wsRole(env, A, id) === "owner") return json({ error: "The owner cannot be removed." }, 400);
    await env.DB.batch([
      env.DB.prepare("DELETE FROM workspace_members WHERE account_id = ? AND member_id = ?").bind(A, id),
      env.DB.prepare("DELETE FROM event_hosts WHERE member_id = ? AND event_type_id IN (SELECT id FROM event_types WHERE account_id = ?)").bind(id, A),
      env.DB.prepare("UPDATE event_types SET member_id = ? WHERE account_id = ? AND member_id = ?").bind(me.id, A, id),
      env.DB.prepare("DELETE FROM sessions WHERE member_id = ?").bind(id)
    ]);
    const left = await env.DB.prepare("SELECT 1 FROM workspace_members WHERE member_id = ?").bind(id).first();
    if (!left) await env.DB.prepare("UPDATE members SET pass_hash = NULL WHERE id = ?").bind(id).run();
    return json({ ok: true });
  }
  if (path === "team/hosts" && method === "PUT") {
    const ev = await env.DB.prepare("SELECT * FROM event_types WHERE id = ? AND account_id = ?").bind(Number(body.event_type_id), A).first();
    if (!ev) return json({ error: "Meeting type not found." }, 404);
    const ws = await env.DB.prepare("SELECT member_id FROM workspace_members WHERE account_id = ?").bind(A).all();
    const ok = new Set(ws.results.map((x) => x.member_id));
    const ids = [...new Set((Array.isArray(body.member_ids) ? body.member_ids : []).map(Number))].filter((x) => ok.has(x));
    if (!ids.length) return json({ error: "Pick at least one person." }, 400);
    const stmts = [env.DB.prepare("DELETE FROM event_hosts WHERE event_type_id = ?").bind(ev.id)];
    const bvMode = body.assign_mode === "priority" || body.assign_mode === "balanced" ? body.assign_mode : ev.assign_mode || "balanced";
    const bvPick = body.guest_pick === void 0 ? (ev.guest_pick === 0 ? 0 : 1) : body.guest_pick ? 1 : 0;
    stmts.push(env.DB.prepare("UPDATE event_types SET assign_mode = ?, guest_pick = ? WHERE id = ?").bind(bvMode, bvPick, ev.id));
    if (ids.length === 1) stmts.push(env.DB.prepare("UPDATE event_types SET member_id = ? WHERE id = ?").bind(ids[0], ev.id));
    else {
      if (!ids.includes(ev.member_id)) stmts.push(env.DB.prepare("UPDATE event_types SET member_id = ? WHERE id = ?").bind(ids[0], ev.id));
      ids.forEach((id, i) => stmts.push(env.DB.prepare("INSERT INTO event_hosts (event_type_id, member_id, pos) VALUES (?,?,?)").bind(ev.id, id, i)));
    }
    await env.DB.batch(stmts);
    return json({ ok: true });
  }
  if (path === "logo" && method === "POST") {
    const d = String(body.data || "");
    const ci = d.indexOf(";base64,");
    const type = ci > 5 ? d.slice(5, ci) : "";
    if (d.slice(0, 5) !== "data:" || !["image/png", "image/jpeg", "image/webp", "image/svg+xml"].includes(type)) return json({ error: "Upload a PNG, JPG, WebP or SVG image." }, 400);
    let bytes;
    try {
      bytes = Uint8Array.from(atob(d.slice(ci + 8)), (c) => c.charCodeAt(0));
    } catch (e) {
      return json({ error: "That file could not be read." }, 400);
    }
    if (!bytes.length || bytes.length > 1048576) return json({ error: "Keep the logo under 1 MB." }, 400);
    await env.KV.put(`logo:${A}`, bytes, { metadata: { type } });
    const lv = now();
    await env.DB.prepare("UPDATE accounts SET logo_v = ? WHERE id = ?").bind(lv, A).run();
    return json({ ok: true, url: `/logo/${A}?v=${lv}` });
  }
  if (path === "logo" && method === "DELETE") {
    await env.KV.delete(`logo:${A}`);
    await env.DB.prepare("UPDATE accounts SET logo_v = NULL WHERE id = ?").bind(A).run();
    return json({ ok: true });
  }
  if (path === "workspaces" && method === "GET") {
    const r = await env.DB.prepare(
      `SELECT a.id, a.name, a.handle FROM accounts a JOIN workspace_members w ON w.account_id = a.id WHERE w.member_id = ? ORDER BY a.id`
    ).bind(me.id).all();
    return json({ workspaces: r.results, current: A });
  }
  if (path === "workspaces" && method === "POST") {
    const name = String(body.name || "").trim().slice(0, 80);
    const handle = String(body.handle || "").trim().toLowerCase();
    if (!name) return json({ error: "Give the workspace a name." }, 400);
    if (!SLUG.test(handle) || RESERVED.has(handle)) return json({ error: "The link needs 2-40 letters, numbers or dashes." }, 400);
    const taken = await bvHandleTaken(env, handle, 0, null);
    if (taken) return json({ error: "That link is taken. Try another." }, 409);
    const t = now();
    const bvTrial = hosted(env) && acc.plan !== "owner";
    const r = await env.DB.prepare("INSERT INTO accounts (name, handle, resend_key_enc, from_email, reply_to, plan, trial_ends, created_at) VALUES (?,?,?,?,?,?,?,?)").bind(name, handle, acc.resend_key_enc || null, acc.from_email || null, acc.reply_to || null, bvTrial ? "trial" : "owner", bvTrial ? t + TRIAL_DAYS * 864e5 : null, t).run();
    const id = r.meta.last_row_id;
    await env.DB.batch([
      env.DB.prepare("INSERT INTO workspace_members (account_id, member_id, role, created_at) VALUES (?,?,?,?)").bind(id, me.id, "owner", t),
      env.DB.prepare(
        `INSERT INTO event_types (account_id, member_id, slug, title, description, duration_min, location_type, min_notice_min, created_at)
         VALUES (?,?,?,?,?,?,?,?,?)`
      ).bind(id, me.id, "30min", "30 minute meeting", "A quick call to talk it through.", 30, "video", 240, t),
      env.DB.prepare("UPDATE sessions SET account_id = ? WHERE token = ?").bind(id, me.session_token)
    ]);
    return json({ ok: true, id, handle });
  }
  if (path === "workspaces/switch" && method === "POST") {
    const id = Number(body.account_id);
    const ok = await env.DB.prepare("SELECT 1 FROM workspace_members WHERE account_id = ? AND member_id = ?").bind(id, me.id).first();
    if (!ok) return json({ error: "Not found" }, 404);
    await env.DB.prepare("UPDATE sessions SET account_id = ? WHERE token = ?").bind(id, me.session_token).run();
    return json({ ok: true });
  }
  if (path === "me" && method === "GET") {
    return json({
      member: { id: me.id, ...await bvMine(env, A, me.id), name: me.name, email: me.email, time_zone: me.time_zone, photo: me.photo_v ? `/photo/${me.id}?v=${me.photo_v}` : null },
      account: { name: acc.name, handle: acc.handle, from_email: acc.from_email, reply_to: acc.reply_to, resend: !!acc.resend_key_enc, require_code: acc.require_code !== 0, theme: acc.theme || "dark", logo: acc.logo_v ? `/logo/${acc.id}?v=${acc.logo_v}` : null },
      providers: { google: providerReady(env, "google"), microsoft: providerReady(env, "microsoft") },
      base: env.PUBLIC_BASE,
      github: env.GITHUB_URL || null,
      billing: billingState(env, acc)
    });
  }
  if (path === "billing" && method === "GET") return json(billingState(env, acc));
  if (path === "billing/checkout" && method === "POST" || path === "billing/portal" && method === "POST") {
    if (await wsRole(env, A, me.id) === "member") return json({ error: "Only the workspace owner can manage billing." }, 403);
    return path === "billing/checkout" ? billingCheckout(env, acc, me) : billingPortal(env, acc);
  }
  if (path === "bookings" && method === "GET") {
    const range = url.searchParams.get("range") || "upcoming";
    const t = now();
    if (range === "recent") {
      const r2 = await env.DB.prepare(
        `SELECT b.*, e.title AS event_title FROM bookings b JOIN event_types e ON e.id = b.event_type_id
           WHERE b.account_id = ? AND b.status IN ('confirmed','cancelled','no_show','held') ORDER BY b.created_at DESC LIMIT 8`
      ).bind(A).all();
      return json({ bookings: r2.results.map(publicBooking) });
    }
    const q = range === "past" ? `SELECT b.*, e.title AS event_title FROM bookings b JOIN event_types e ON e.id = b.event_type_id
             WHERE b.account_id = ? AND b.status IN ('confirmed','cancelled','no_show','held') AND b.start_utc < ? ORDER BY b.start_utc DESC LIMIT 100` : `SELECT b.*, e.title AS event_title FROM bookings b JOIN event_types e ON e.id = b.event_type_id
             WHERE b.account_id = ? AND b.status = 'confirmed' AND b.end_utc >= ? ORDER BY b.start_utc ASC LIMIT 200`;
    const r = await env.DB.prepare(q).bind(A, t).all();
    return json({ bookings: r.results.map(publicBooking) });
  }
  if ((m = path.match(/^bookings\/(\d+)\/(cancel|noshow|held)$/)) && method === "POST") {
    const b = await env.DB.prepare("SELECT * FROM bookings WHERE id = ? AND account_id = ?").bind(Number(m[1]), A).first();
    if (!b) return json({ error: "Not found" }, 404);
    if (m[2] === "cancel") {
      const ok = await cancelBooking(env, b, { byHost: true });
      return json({ ok });
    }
    const status = m[2] === "noshow" ? "no_show" : "held";
    await env.DB.prepare("UPDATE bookings SET status = ? WHERE id = ?").bind(status, b.id).run();
    await logEvent(env, A, status, { booking_id: b.id, event_type_id: b.event_type_id });
    return json({ ok: true });
  }
  if (path === "requests" && method === "GET") {
    const since = now() - 30 * 864e5;
    const [abandoned, blocked] = await Promise.all([
      env.DB.prepare(
        `SELECT b.id, b.booker_name, b.booker_email, b.start_utc, b.created_at, e.title AS event_title FROM bookings b
           JOIN event_types e ON e.id = b.event_type_id WHERE b.account_id = ? AND b.status = 'abandoned' AND b.created_at > ?
           ORDER BY b.created_at DESC LIMIT 100`
      ).bind(A, since).all(),
      env.DB.prepare(`SELECT id, detail, ts FROM events_log WHERE account_id = ? AND type = 'blocked' AND ts > ? ORDER BY ts DESC LIMIT 100`).bind(A, since).all()
    ]);
    return json({ abandoned: abandoned.results, blocked: blocked.results });
  }
  if (path === "activity" && method === "GET") {
    const days = url.searchParams.get("days") === "30" ? 30 : 7;
    const tz = isValidTz(me.time_zone) ? me.time_zone : "UTC";
    const key = (ts) => new Intl.DateTimeFormat("en-CA", { timeZone: tz, year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date(ts));
    const out = [];
    const idx = {};
    for (let i = days - 1; i >= 0; i--) {
      const ts = now() - i * 864e5;
      const k = key(ts);
      if (idx[k] !== void 0) continue;
      const label = days === 7 ? new Intl.DateTimeFormat("en-US", { timeZone: tz, weekday: "short" }).format(new Date(ts)) : new Intl.DateTimeFormat("en-US", { timeZone: tz, month: "short", day: "numeric" }).format(new Date(ts));
      idx[k] = out.length;
      out.push({ date: k, label, visits: 0, bots: 0, started: 0, booked: 0, blocked: 0 });
    }
    const since = now() - (days + 1) * 864e5;
    const r = await env.DB.prepare(
      `SELECT type, ts, detail FROM events_log WHERE account_id = ? AND ts > ? AND type IN ('page_view','code_sent','booked','blocked')`
    ).bind(A, since).all();
    const col = { page_view: "visits", code_sent: "started", booked: "booked", blocked: "blocked" };
    for (const x of r.results) {
      const i = idx[key(x.ts)];
      if (i === void 0) continue;
      if (x.type === "page_view" && x.detail !== null && x.detail !== "human") out[i].bots++;
      else out[i][col[x.type]]++;
    }
    return json({ days: out });
  }
  if (path === "stats" && method === "GET") {
    const since = now() - 30 * 864e5;
    const r = await env.DB.prepare(`SELECT type, COUNT(*) AS n FROM events_log WHERE account_id = ? AND ts > ? GROUP BY type`).bind(A, since).all();
    const s = Object.fromEntries(r.results.map((x) => [x.type, x.n]));
    return json({ booked: s.booked || 0, blocked: s.blocked || 0, abandoned: s.abandoned || 0, no_show: s.no_show || 0, held: s.held || 0 });
  }
  if (path === "events" && method === "GET") {
    const r = await env.DB.prepare("SELECT * FROM event_types WHERE account_id = ? ORDER BY active DESC, id").bind(A).all();
    return json({ events: r.results });
  }
  if (path === "events" && method === "POST" || (m = path.match(/^events\/(\d+)$/)) && method === "PUT") {
    const e = cleanEvent(body);
    if (e.error) return json(e, 400);
    if (path === "events") {
      try {
        const r = await env.DB.prepare(
          `INSERT INTO event_types (account_id, member_id, slug, title, description, duration_min, location_type, location_detail,
             buffer_before, buffer_after, min_notice_min, max_per_day, horizon_days, gate_level, active, created_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
        ).bind(
          A,
          me.id,
          e.slug,
          e.title,
          e.description,
          e.duration_min,
          e.location_type,
          e.location_detail,
          e.buffer_before,
          e.buffer_after,
          e.min_notice_min,
          e.max_per_day,
          e.horizon_days,
          "open",
          e.active,
          now()
        ).run();
        return json({ ok: true, id: r.meta.last_row_id });
      } catch {
        return json({ error: "You already have an event with that link." }, 409);
      }
    }
    try {
      await env.DB.prepare(
        `UPDATE event_types SET slug=?, title=?, description=?, duration_min=?, location_type=?, location_detail=?, buffer_before=?,
           buffer_after=?, min_notice_min=?, max_per_day=?, horizon_days=?, active=? WHERE id = ? AND account_id = ?`
      ).bind(
        e.slug,
        e.title,
        e.description,
        e.duration_min,
        e.location_type,
        e.location_detail,
        e.buffer_before,
        e.buffer_after,
        e.min_notice_min,
        e.max_per_day,
        e.horizon_days,
        e.active,
        Number(m[1]),
        A
      ).run();
    } catch {
      return json({ error: "You already have an event with that link." }, 409);
    }
    return json({ ok: true });
  }
  if (path === "availability" && method === "GET") {
    const r = await env.DB.prepare("SELECT weekday, override_date, start_min, end_min FROM availability WHERE member_id = ? ORDER BY weekday, start_min").bind(me.id).all();
    return json({ rules: r.results, time_zone: me.time_zone });
  }
  if (path === "availability" && method === "PUT") {
    const rows = Array.isArray(body.rules) ? body.rules : [];
    const clean = [];
    for (const r of rows.slice(0, 200)) {
      const s = Number(r.start_min), en = Number(r.end_min);
      const od = r.override_date && /^\d{4}-\d{2}-\d{2}$/.test(r.override_date) ? r.override_date : null;
      if (od && r.start_min == null) {
        clean.push([null, od, null, null]);
        continue;
      }
      if (!Number.isInteger(s) || !Number.isInteger(en) || s < 0 || en > 1440 || en <= s) continue;
      const wd = od ? null : Number(r.weekday);
      if (!od && !(wd >= 0 && wd <= 6)) continue;
      clean.push([wd, od, s, en]);
    }
    const stmts = [env.DB.prepare("DELETE FROM availability WHERE member_id = ?").bind(me.id)];
    for (const [wd, od, s, en] of clean) {
      stmts.push(
        env.DB.prepare("INSERT INTO availability (account_id, member_id, weekday, override_date, start_min, end_min) VALUES (?,?,?,?,?,?)").bind(A, me.id, wd, od, s, en)
      );
    }
    await env.DB.batch(stmts);
    return json({ ok: true });
  }
  if (path === "settings" && method === "PUT") {
    const sets = [];
    if (body.name) await env.DB.prepare("UPDATE members SET name = ? WHERE id = ?").bind(String(body.name).slice(0, 80), me.id).run();
    if (body.account_name && String(body.account_name).trim()) sets.push(["name", String(body.account_name).trim().slice(0, 80)]);
    if (body.my_handle !== void 0) {
      const bvOld = (await bvMine(env, A, me.id)).handle || "";
      const bvNew = String(body.my_handle || "").trim().toLowerCase();
      if (bvNew !== bvOld) {
        if (bvNew) {
          if (!SLUG.test(bvNew) || RESERVED.has(bvNew)) return json({ error: "Your personal link needs 2-40 letters, numbers or dashes." }, 400);
          if (await bvHandleTaken(env, bvNew, A, me.id)) return json({ error: "That personal link is taken. Try another." }, 409);
        }
        await bvKeepOld(env, bvOld, bvNew, A, me.id);
        await env.DB.prepare("UPDATE workspace_members SET handle = ? WHERE account_id = ? AND member_id = ?").bind(bvNew || null, A, me.id).run();
      }
    }
    if (body.account_handle !== void 0 && String(body.account_handle).trim().toLowerCase() !== acc.handle) {
      if (await wsRole(env, A, me.id) === "member") return json({ error: "Only the workspace owner can change the workspace link. Use your personal link instead." }, 403);
      const h = String(body.account_handle).trim().toLowerCase();
      if (!SLUG.test(h) || RESERVED.has(h)) return json({ error: "The link needs 2-40 letters, numbers or dashes." }, 400);
      const taken = await bvHandleTaken(env, h, A, null);
      if (taken) return json({ error: "That link is taken. Try another." }, 409);
      await bvKeepOld(env, acc.handle, h, A, null);
      sets.push(["handle", h]);
    }
    if (body.require_code !== void 0) sets.push(["require_code", body.require_code ? 1 : 0]);
    if (body.theme === "light" || body.theme === "dark") sets.push(["theme", body.theme]);
    if (body.time_zone) {
      if (!isValidTz(body.time_zone)) return json({ error: "Unknown time zone." }, 400);
      await env.DB.prepare("UPDATE members SET time_zone = ? WHERE id = ?").bind(body.time_zone, me.id).run();
    }
    if (body.from_email !== void 0) {
      const f = String(body.from_email).trim();
      if (f && !/@/.test(f)) return json({ error: 'From address must include an email, like "Jacob <jacob@yourdomain.com>".' }, 400);
      sets.push(["from_email", f || null]);
    }
    if (body.reply_to !== void 0) sets.push(["reply_to", String(body.reply_to).trim() || null]);
    if (body.resend_key) {
      if (!/^re_[A-Za-z0-9_]{10,}$/.test(body.resend_key.trim())) return json({ error: "That does not look like a Resend API key (starts with re_)." }, 400);
      sets.push(["resend_key_enc", await encrypt(env, body.resend_key.trim())]);
    }
    for (const [col, val] of sets) await env.DB.prepare(`UPDATE accounts SET ${col} = ? WHERE id = ?`).bind(val, A).run();
    return json({ ok: true });
  }
  if (path === "settings/test-email" && method === "POST") {
    const sender = await resendFor(env, acc);
    if (!sender) return json({ error: "Add your Resend key and From address first." }, 400);
    try {
      await sendMail(sender, {
        to: me.email,
        subject: "Bookvyo test email",
        html: "<p>Your Bookvyo email is working. Booking codes, confirmations and reminders will go out from this address.</p>",
        text: "Your Bookvyo email is working."
      });
      return json({ ok: true });
    } catch (e) {
      return json({ error: e.message }, 502);
    }
  }
  if (path === "password" && method === "PUT") {
    if (!await verifyPassword(String(body.current || ""), me.pass_hash)) return json({ error: "Current password is wrong." }, 400);
    if (String(body.next || "").length < 10) return json({ error: "Use at least 10 characters." }, 400);
    await env.DB.prepare("UPDATE members SET pass_hash = ? WHERE id = ?").bind(await hashPassword(String(body.next)), me.id).run();
    return json({ ok: true });
  }
  if (path === "calendars" && method === "GET") {
    const r = await env.DB.prepare("SELECT id, provider, account_email, check_busy, write_to, status FROM calendars WHERE member_id = ?").bind(me.id).all();
    return json({ calendars: r.results });
  }
  if ((m = path.match(/^calendars\/(\d+)$/)) && method === "PUT") {
    const id = Number(m[1]);
    if (body.write_to) await env.DB.prepare("UPDATE calendars SET write_to = 0 WHERE member_id = ?").bind(me.id).run();
    await env.DB.prepare("UPDATE calendars SET check_busy = ?, write_to = ? WHERE id = ? AND member_id = ?").bind(body.check_busy ? 1 : 0, body.write_to ? 1 : 0, id, me.id).run();
    return json({ ok: true });
  }
  if ((m = path.match(/^calendars\/(\d+)$/)) && method === "DELETE") {
    await env.DB.prepare("DELETE FROM calendars WHERE id = ? AND member_id = ?").bind(Number(m[1]), me.id).run();
    return json({ ok: true });
  }
  if (path === "blocks" && method === "GET") {
    const r = await env.DB.prepare("SELECT id, kind, value, reason, created_at FROM blocks WHERE account_id = ? ORDER BY id DESC").bind(A).all();
    return json({ blocks: r.results });
  }
  if (path === "blocks" && method === "POST") {
    let kind = body.kind, value = String(body.value || "").trim().toLowerCase();
    if (!kind) kind = value.startsWith("@") ? "domain" : value.includes("@") ? "email" : /^[\d.:a-f]+$/.test(value) && /[.:]/.test(value) && !/[g-z]/.test(value) ? "ip" : "domain";
    value = value.replace(/^@/, "");
    if (!["email", "domain", "ip"].includes(kind) || !value) return json({ error: "Enter an email, a domain or an IP." }, 400);
    await env.DB.prepare("INSERT OR IGNORE INTO blocks (account_id, kind, value, reason, created_at) VALUES (?,?,?,?,?)").bind(A, kind, value, String(body.reason || "").slice(0, 200) || null, now()).run();
    return json({ ok: true });
  }
  if ((m = path.match(/^blocks\/(\d+)$/)) && method === "DELETE") {
    await env.DB.prepare("DELETE FROM blocks WHERE id = ? AND account_id = ?").bind(Number(m[1]), A).run();
    return json({ ok: true });
  }
  return json({ error: "Not found" }, 404);
}
function publicBooking(b) {
  return {
    id: b.id,
    event_title: b.event_title,
    name: b.booker_name,
    email: b.booker_email,
    phone: b.booker_phone,
    notes: b.notes,
    start: b.start_utc,
    end: b.end_utc,
    status: b.status,
    meet_url: b.meet_url,
    tz: b.booker_tz
  };
}
function cleanEvent(b) {
  const slug = String(b.slug || "").trim().toLowerCase();
  if (!SLUG.test(slug)) return { error: "Link must be 2-40 letters, numbers or dashes." };
  const title = String(b.title || "").trim().slice(0, 80);
  if (!title) return { error: "Give the event a name." };
  const int = (v, d, min, max) => {
    const n = parseInt(v, 10);
    return Number.isFinite(n) ? Math.min(Math.max(n, min), max) : d;
  };
  const lt = ["video", "phone", "in_person", "custom"].includes(b.location_type) ? b.location_type : "video";
  return {
    slug,
    title,
    description: String(b.description || "").slice(0, 1e3) || null,
    duration_min: int(b.duration_min, 30, 5, 480),
    location_type: lt,
    location_detail: String(b.location_detail || "").trim().slice(0, 300) || null,
    buffer_before: int(b.buffer_before, 0, 0, 240),
    buffer_after: int(b.buffer_after, 0, 0, 240),
    min_notice_min: int(b.min_notice_min, 240, 0, 60 * 24 * 30),
    max_per_day: b.max_per_day ? int(b.max_per_day, null, 1, 50) : null,
    horizon_days: int(b.horizon_days, 30, 1, 365),
    active: b.active === false || b.active === 0 ? 0 : 1
  };
}
async function oauthStart(env, me, provider) {
  if (!providerReady(env, provider)) return json({ error: `${provider} is not configured on this server yet.` }, 503);
  const state = randToken(18);
  await env.KV.put(`oauth:${state}`, JSON.stringify({ member: me.id, account: me.account_id, provider }), { expirationTtl: 600 });
  return redirect(authUrl(env, provider, state));
}
async function oauthCallback(env, provider, url) {
  const state = url.searchParams.get("state");
  const code = url.searchParams.get("code");
  const saved = state && await env.KV.get(`oauth:${state}`, "json");
  if (!saved || saved.provider !== provider) return redirect("/app#availability?cal=expired");
  await env.KV.delete(`oauth:${state}`);
  if (!code) return redirect("/app#availability?cal=denied");
  try {
    const tok = await exchangeCode(env, provider, code);
    if (!tok.refresh_token) return redirect("/app#availability?cal=norefresh");
    const has = await env.DB.prepare("SELECT COUNT(*) AS n FROM calendars WHERE member_id = ? AND write_to = 1").bind(saved.member).first();
    const existing = tok.email ? await env.DB.prepare("SELECT id FROM calendars WHERE member_id = ? AND provider = ? AND account_email = ?").bind(saved.member, provider, tok.email).first() : null;
    const enc = await encrypt(env, JSON.stringify(tok));
    if (existing) {
      await env.DB.prepare(`UPDATE calendars SET tokens_enc = ?, status = 'ok' WHERE id = ?`).bind(enc, existing.id).run();
    } else {
      await env.DB.prepare(
        "INSERT INTO calendars (account_id, member_id, provider, account_email, tokens_enc, check_busy, write_to, created_at) VALUES (?,?,?,?,?,?,?,?)"
      ).bind(saved.account, saved.member, provider, tok.email, enc, 1, has.n ? 0 : 1, now()).run();
    }
    return redirect("/app#availability?cal=ok");
  } catch (e) {
    return redirect("/app#availability?cal=error");
  }
}

// src/ui/base.css.gen.js
var base_css_gen_default = String.raw`:root{--bg:#0b0c0f;--panel:#121419;--panel2:#171a20;--raise:#1d2027;--line:#2a2e36;--line2:#3a3f49;--text:#f3f4f6;--muted:#9ba1ab;--dim:#6b717c;--lime:#d4f75a;--lime-ink:#0b0c0f;--lime-soft:rgba(212,247,90,.12);--lav:#a39dff;--lav-soft:rgba(163,157,255,.16);--red:#ff6b57;--ok:#d4f75a;--sans:"Plus Jakarta Sans",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;--mono:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,monospace}*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}body{margin:0;background:var(--bg);color:var(--text);font:16px/1.5 var(--sans);-webkit-font-smoothing:antialiased}a{color:inherit}:focus-visible{outline:2px solid var(--lime);outline-offset:2px}button,input,select,textarea{font:inherit;color:inherit}[hidden]{display:none!important}.logo{display:inline-flex;align-items:center;gap:10px;font:800 26px/1 var(--sans);letter-spacing:-.04em;text-decoration:none;color:var(--text)}.logo svg{width:40px;height:20px;flex:none}.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;background:var(--lime);color:var(--lime-ink);text-decoration:none;font-weight:700;font-size:16px;padding:0 22px;min-height:48px;border-radius:10px;border:0;cursor:pointer;transition:filter .15s}.btn:hover{filter:brightness(1.06)}.btn:disabled{opacity:.45;cursor:default;filter:none}.btn.ghost{background:transparent;color:var(--text);border:1.5px solid var(--line2)}.btn.ghost:hover{border-color:var(--text);filter:none}.btn.danger{background:transparent;color:var(--red);border:1.5px solid rgba(255,107,87,.45)}.btn.small{min-height:36px;padding:0 14px;font-size:14px;border-radius:8px}.btn.wide{width:100%}.link{background:none;border:0;padding:0;color:var(--lime);font-weight:600;text-decoration:none;cursor:pointer}.link:hover{text-decoration:underline;text-underline-offset:3px}label{display:block;font-weight:600;font-size:14px;margin:16px 0 7px;color:var(--text)}input[type=text],input[type=email],input[type=password],input[type=tel],input[type=number],input[type=date],input[type=time],select,textarea{width:100%;background:var(--panel2);border:1.5px solid var(--line);border-radius:10px;padding:12px 14px;font-size:16px;color:var(--text);color-scheme:dark}input::placeholder,textarea::placeholder{color:var(--dim)}input:focus,select:focus,textarea:focus{border-color:var(--lime);outline:none}select{appearance:none;background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23f3f4f6' stroke-width='2' stroke-linecap='round'%3E%3Cpath d='M6 9l6 6 6-6'/%3E%3C/svg%3E");background-repeat:no-repeat;background-position:right 12px center;background-size:18px;padding-right:40px}textarea{min-height:96px;resize:vertical}.hint{font-size:13px;color:var(--muted);margin-top:6px}.err{background:rgba(255,107,87,.1);border:1px solid rgba(255,107,87,.4);color:#ffb3a8;border-radius:10px;padding:11px 14px;font-size:14px;margin:14px 0}.note{background:var(--lime-soft);border:1px solid rgba(212,247,90,.35);color:var(--lime);border-radius:10px;padding:11px 14px;font-size:14px;margin:14px 0}.card{background:var(--panel);border:1px solid var(--line);border-radius:16px}.eyebrow{font-size:12px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:var(--muted)}.mono{font-family:var(--mono)}.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}.avatar{display:inline-grid;place-items:center;border-radius:50%;font-weight:800;color:var(--lime-ink);flex:none}.pill{display:inline-flex;align-items:center;font-size:13px;font-weight:700;border-radius:999px;padding:4px 12px}.pill.ok{background:var(--lime);color:var(--lime-ink)}.pill.off{background:var(--raise);color:var(--muted)}.pill.bad{background:rgba(255,107,87,.15);color:var(--red)}.pill.lav{background:var(--lav-soft);color:var(--lav)}[data-theme=light]{--bg:#f6f5f1;--panel:#ffffff;--panel2:#f3f2ee;--raise:#eae9e3;--line:#e2e0d8;--line2:#cbc9c0;--text:#15171c;--muted:#5a5f69;--dim:#8a8f98;--lime-ink:#15171c;--lime-soft:rgba(150,190,20,.14);--lav:#5b52d6;--lav-soft:rgba(91,82,214,.1);--red:#c8351f;color-scheme:light}[data-theme=light] .link,[data-theme=light] .slot.on,[data-theme=light] .stepper li.on .dot,[data-theme=light] .ev .go{color:#4a6a00}[data-theme=light] .note{color:#3f5a00;border-color:rgba(110,150,0,.35)}[data-theme=light] .slot.on,[data-theme=light] .stepper li.on .dot,[data-theme=light] input:focus,[data-theme=light] select:focus,[data-theme=light] textarea:focus{border-color:#8fb31a}[data-theme=light] .day.open:hover{box-shadow:inset 0 0 0 1.5px #8fb31a}[data-theme=light] .err{color:#a8281a;background:rgba(200,53,31,.07);border-color:rgba(200,53,31,.3)}[data-theme=light] .card{box-shadow:0 1px 3px rgba(21,23,28,.05)}[data-theme=light] .logo svg path{fill:#a8cf24}[data-theme=light] select{background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%2315171c' stroke-width='2' stroke-linecap='round'%3E%3Cpath d='M6 9l6 6 6-6'/%3E%3C/svg%3E")}`;

// src/ui/book.client.gen.js
var book_client_gen_default = String.raw`(function(){var m=JSON.parse(document.getElementById("bv-data").textContent),t=function(e){return document.querySelector(e)},A="/api/p/"+m.handle+"/"+m.slug,h=Intl.DateTimeFormat().resolvedOptions().timeZone||m.host_tz,u={},p=[],o=null,l=null,c=null,I=null,w=null,g=null,H=!1,k=new URLSearchParams(location.search),M='<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>';function v(e,n,a){var i=document.createElement(e);for(var r in n||{}){var d=n[r];d==null||d===!1||(r==="class"?i.className=d:r==="text"?i.textContent=d:r==="html"?i.innerHTML=d:r.slice(0,2)==="on"?i.addEventListener(r.slice(2),d):i.setAttribute(r,d===!0?"":d))}return(a||[]).forEach(function(f){f&&i.appendChild(typeof f=="string"?document.createTextNode(f):f)}),i}function C(e,n){return new Intl.DateTimeFormat("en-US",Object.assign({timeZone:h},n)).format(new Date(e))}function j(e){var n={};return new Intl.DateTimeFormat("en-CA",{timeZone:h,year:"numeric",month:"2-digit",day:"2-digit"}).formatToParts(new Date(e)).forEach(function(a){n[a.type]=a.value}),n.year+"-"+n.month+"-"+n.day}function s(e,n){var a=t(e);a.textContent=n||"",a.hidden=!n}function y(e){["details","time","confirm"].forEach(function(n,a){t("#step-"+n).hidden=a+1!==e;var i=t("#st-"+(a+1));i.className=a+1<e?"done":a+1===e?"on":"",i.querySelector(".dot").innerHTML=a+1<e?M:String(a+1)}),document.querySelector(".shell").setAttribute("data-step",e),window.scrollTo({top:0,behavior:"smooth"}),window.parent!==window&&window.parent.postMessage({bookvyo:"step",step:e},"*")}k.get("name")&&(t("#name").value=k.get("name")),k.get("email")&&(t("#email").value=k.get("email")),t("#details").addEventListener("submit",function(e){e.preventDefault();var n=t("#name").value.trim(),a=t("#email").value.trim();if(!n)return s("#details-err","Please enter your name.");if(!/^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i.test(a))return s("#details-err","Please enter a real email address. We send a code to it.");if(t("#phone")&&!t("#phone").value.trim())return s("#details-err","Please add a phone number for the call.");s("#details-err"),y(2),H||T()});var U=[h,"America/New_York","America/Chicago","America/Denver","America/Phoenix","America/Los_Angeles","America/Anchorage","Pacific/Honolulu","Europe/London","Europe/Copenhagen","Europe/Berlin","Asia/Dubai","Asia/Kolkata","Asia/Singapore","Australia/Sydney"],S=t("#tz");U.filter(function(e,n){return U.indexOf(e)===n}).forEach(function(e){S.appendChild(v("option",{value:e,text:e.replace(/_/g," ")}))}),S.value=h,S.addEventListener("change",function(){h=S.value,c=null,Z()});function Z(){u={},p.forEach(function(n){var a=j(n);(u[a]=u[a]||[]).push(n)});var e=Object.keys(u).sort();o||(o=(e[0]||j(Date.now())).slice(0,7)),(!l||!u[l])&&(l=e[0]||null),l&&l.slice(0,7)!==o&&!e.some(function(n){return n.slice(0,7)===o})&&(o=l.slice(0,7)),E(),P()}function T(){t("#loading").hidden=!1,fetch(A+"/slots?days=60").then(function(e){return e.json()}).then(function(e){p=[],Object.keys(e.slots||{}).forEach(function(n){p=p.concat(e.slots[n])}),H=!0,t("#loading").hidden=!0,t("#none").hidden=p.length>0,Z()}).catch(function(){t("#loading").textContent="Could not load times. Refresh to try again."})}function E(){var e=+o.slice(0,4),n=+o.slice(5,7),a=new Date(Date.UTC(e,n-1,1)),i=new Date(Date.UTC(e,n,0)).getUTCDate();t("#month-label").textContent=new Intl.DateTimeFormat("en-US",{month:"long",year:"numeric",timeZone:"UTC"}).format(a);var r=Object.keys(u).sort(),d=r.length?r[0].slice(0,7):o,f=r.length?r[r.length-1].slice(0,7):o;t("#prev").disabled=o<=d,t("#next").disabled=o>=f;var L=t("#grid");L.innerHTML="",["Mo","Tu","We","Th","Fr","Sa","Su"].forEach(function(O){L.appendChild(v("div",{class:"dow",text:O,"aria-hidden":"true"}))});for(var K=(a.getUTCDay()+6)%7,z=0;z<K;z++)L.appendChild(v("div"));for(var x=1;x<=i;x++){var b=o+"-"+String(x).padStart(2,"0"),N=!!u[b],F=v("button",{type:"button",class:"day"+(N?" open":"")+(b===l?" on":""),"aria-label":b+(N?", times available":", no times"),"aria-pressed":b===l?"true":null,onclick:function(O){return function(){l=O,c=null,E(),P()}}(b),text:String(x)});F.disabled=!N,L.appendChild(F)}}t("#prev").addEventListener("click",function(){var e=+o.slice(0,4),n=+o.slice(5,7)-1;n<1&&(n=12,e--),o=e+"-"+String(n).padStart(2,"0"),E()}),t("#next").addEventListener("click",function(){var e=+o.slice(0,4),n=+o.slice(5,7)+1;n>12&&(n=1,e++),o=e+"-"+String(n).padStart(2,"0"),E()});function P(){var e=t("#slots");e.innerHTML="",t("#day-label").textContent=l?C(u[l][0],{weekday:"long",month:"long",day:"numeric"}):"Pick a day",l&&u[l].forEach(function(n){var a=n===c;e.appendChild(v("button",{type:"button",class:"slot"+(a?" on":""),"aria-pressed":a?"true":"false",html:"<span>"+C(n,{hour:"numeric",minute:"2-digit"})+"</span>"+(a?M:""),onclick:function(){c=n,P()}}))}),t("#continue").disabled=!c}var D=null;function _(e){if(D){var n=D;D=null,n(e)}}function B(){return new Promise(function(e){if(!m.sitekey||!window.turnstile)return e("");D=e,w===null?w=window.turnstile.render("#ts",{sitekey:m.sitekey,theme:"dark",appearance:"interaction-only",execution:"execute",callback:_,"error-callback":function(){_("")},"expired-callback":function(){}}):window.turnstile.reset(w),window.turnstile.execute(w)})}t("#continue").addEventListener("click",function(){if(c){var e=t("#continue");e.disabled=!0,e.textContent="Holding your time...",s("#time-err"),B().then(function(n){var a={start:c,tz:h,turnstile:n,name:t("#name").value,email:t("#email").value,notes:t("#notes").value,phone:t("#phone")?t("#phone").value:""};return fetch(A+"/start",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify(a)}).then(function(i){return i.json().then(function(r){return{ok:i.ok,d:r,status:i.status}})}).then(function(i){if(e.textContent="Continue",!i.ok){e.disabled=!1,s("#time-err",i.d.error||"Something went wrong."),i.status===409&&(c=null,T());return}I=i.d.booking;if(i.d.confirmed){bvShowDone(i.d);return}t("#code-to").textContent=a.email,t("#confirm-when").textContent=C(c,{weekday:"long",month:"long",day:"numeric",hour:"numeric",minute:"2-digit",timeZoneName:"short"}),t("#code").value="",s("#code-err"),t("#code-view").hidden=!1,t("#done-view").hidden=!0,y(3),t("#code").focus(),J(i.d.hold_until)})}).catch(function(){e.disabled=!1,e.textContent="Continue",s("#time-err","Network error. Try again.")})}}),t("#back-details").addEventListener("click",function(){y(1)});function J(e){clearInterval(g);var n=function(){var a=Math.max(0,Math.round((e-Date.now())/1e3));t("#hold").textContent=a>0?"Held for you for "+Math.floor(a/60)+":"+String(a%60).padStart(2,"0"):"Time ran out. Go back and pick a time again.",a||clearInterval(g)};n(),g=setInterval(n,1e3)}t("#code").addEventListener("input",function(){this.value=this.value.replace(/\D/g,"").slice(0,6),this.value.length===6&&t("#codeform").requestSubmit()}),t("#codeform").addEventListener("submit",function(e){e.preventDefault();var n=t("#confirm");n.disabled=!0,fetch(A+"/verify",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({booking:I,code:t("#code").value})}).then(function(a){return a.json().then(function(i){return{ok:a.ok,d:i}})}).then(function(a){if(n.disabled=!1,!a.ok){s("#code-err",a.d.error||"Something went wrong.");return}clearInterval(g),t("#done-when").textContent=C(a.d.start,{weekday:"long",month:"long",day:"numeric",hour:"numeric",minute:"2-digit",timeZoneName:"short"});var i=a.d.location||"";if(t("#done-where").hidden=!i,i){var r=t("#done-where-v");r.innerHTML="",/^https?:/.test(i)?r.appendChild(v("a",{href:i,text:i,target:"_blank",rel:"noopener",class:"link"})):r.textContent=i}t("#done-manage").href=a.d.manage;var d=new URLSearchParams({action:"TEMPLATE",text:m.title+" with "+m.host,dates:q(a.d.start)+"/"+q(a.d.end),details:location.origin+a.d.manage,location:i});t("#gcal").href="https://calendar.google.com/calendar/render?"+d,t("#code-view").hidden=!0,t("#done-view").hidden=!1;var f=t("#st-3");f.className="done",f.querySelector(".dot").innerHTML=M;window.parent!==window&&window.parent.postMessage({bookvyo:"booked"},"*")}).catch(function(){n.disabled=!1,s("#code-err","Network error. Try again.")})}),t("#restart").addEventListener("click",function(){clearInterval(g),c=null,y(2),T()});function bvShowDone(d){y(3),t("#done-when").textContent=C(d.start,{weekday:"long",month:"long",day:"numeric",hour:"numeric",minute:"2-digit",timeZoneName:"short"});var i=d.location||"";if(t("#done-where").hidden=!i,i){var r=t("#done-where-v");r.innerHTML="",/^https?:/.test(i)?r.appendChild(v("a",{href:i,text:i,target:"_blank",rel:"noopener",class:"link"})):r.textContent=i}t("#done-manage").href=d.manage,t("#gcal").href="https://calendar.google.com/calendar/render?"+new URLSearchParams({action:"TEMPLATE",text:m.title+" with "+m.host,dates:q(d.start)+"/"+q(d.end),details:location.origin+d.manage,location:i}),t("#code-view").hidden=!0,t("#done-view").hidden=!1;var f=t("#st-3");f.className="done",f.querySelector(".dot").innerHTML=M;window.parent!==window&&window.parent.postMessage({bookvyo:"booked"},"*")}function q(e){return new Date(e).toISOString().replace(/[-:]/g,"").replace(/\.\d{3}/,"")}y(1),T();if(window.parent!==window&&window.ResizeObserver){var bvw=document.querySelector(".pub");new ResizeObserver(function(){window.parent.postMessage({bookvyo:"height",h:bvw.offsetHeight},"*")}).observe(bvw)};(function(){var bvV="";try{bvV=JSON.parse(document.getElementById("bv-data").textContent).view||""}catch(x){}if(!bvV||navigator.webdriver)return;var bvS=0,bvE=["pointermove","pointerdown","touchstart","keydown","wheel"];function bvGo(){if(bvS)return;bvS=1;bvE.forEach(function(n){window.removeEventListener(n,bvGo,!0)});try{fetch("/api/seen",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({v:bvV}),keepalive:!0,credentials:"same-origin"})}catch(x){}}bvE.forEach(function(n){window.addEventListener(n,bvGo,{capture:!0,passive:!0})})})()})();`;

// src/ui/app.client.gen.js
var app_client_gen_default = String.raw`(function(){var h=null,p=document.getElementById("main"),T=["Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday"],z=7;function e(t,n,a){var i=document.createElement(t);for(var s in n||{}){var o=n[s];o==null||o===!1||(s==="class"?i.className=o:s==="text"?i.textContent=o:s==="html"?i.innerHTML=o:s.slice(0,2)==="on"?i.addEventListener(s.slice(2),o):s==="value"?i.value=o:s==="checked"?i.checked=!!o:i.setAttribute(s,o===!0?"":o))}return(a||[]).forEach(function(d){d!=null&&d!==!1&&i.appendChild(typeof d=="string"?document.createTextNode(d):d)}),i}function f(t,n){return n=n||{},fetch("/api/owner/"+t,{method:n.method||"GET",headers:n.body?{"content-type":"application/json"}:{},body:n.body?JSON.stringify(n.body):void 0}).then(function(a){if(a.status===401)throw location.href="/login",new Error("login");return a.json().then(function(i){if(!a.ok)throw new Error(i.error||"Something went wrong");return i})})}function b(t,n){var a=e("div",{class:"toast"+(n?" bad":""),role:"status",text:t});document.body.appendChild(a),setTimeout(function(){a.remove()},2600)}function $(){return h?h.member.time_zone:void 0}function x(t,n){return new Intl.DateTimeFormat("en-US",Object.assign({timeZone:$()},n)).format(new Date(t))}function M(t){return String(Math.floor(t/60)).padStart(2,"0")+":"+String(t%60).padStart(2,"0")}function L(t){var n=t.split(":");return+n[0]*60+ +n[1]}function X(t){return String(t||"?").trim().split(/\s+/).slice(0,2).map(function(n){return n[0]}).join("").toUpperCase()}function R(t,n){for(var a=["#d4f75a","#a39dff","#e7f9a8"],i=0,s=0;s<(t||"").length;s++)i=(i+t.charCodeAt(s))%a.length;return e("span",{class:"avatar",style:"width:"+n+"px;height:"+n+"px;font-size:"+Math.round(n*.4)+"px;background:"+a[i],text:X(t)})}function k(t,n,a){return e("section",{class:"panel"},[e("div",{class:"panel-head"},[e("h2",{text:t}),a||null])].concat(n))}function U(t){navigator.clipboard.writeText(t).then(function(){b("Link copied")})}function C(t,n,a){return e("div",{class:"page-head"},[e("div",{},[e("p",{class:"crumb"},[e("span",{text:"Workspace"})," / ",e("b",{text:t})]),e("h1",{text:n})]),a||null])}function y(t,n,a){return e("div",{},[e("label",{text:t,for:n.id}),n,a?e("div",{class:"hint",text:a}):null])}var ce=function(){return window.matchMedia("(max-width: 860px)").matches},ee="http://www.w3.org/2000/svg";function _(t,n){var a=document.createElementNS(ee,t);for(var i in n)a.setAttribute(i,n[i]);return a}function A(t,n){var a=190,i=54,s=_("svg",{viewBox:"0 0 "+a+" "+i,class:"spark","aria-hidden":"true"}),o=Math.max.apply(null,t.concat([1])),d=t.map(function(u,c){return(t.length<2?0:c*(a-6)/(t.length-1))+3+","+(i-6-u/o*(i-14)).toFixed(1)});return s.appendChild(_("polyline",{points:d.join(" "),fill:"none",stroke:n,"stroke-width":"2.5","stroke-linejoin":"round","stroke-linecap":"round"})),s}function te(t){var n=680,a=300,i=34,s=30,o=10,d=Math.max(4,Math.max.apply(null,t.map(function(w){return Math.max(w.started,w.booked)}))),u=Math.ceil(d/5);d=u*5;for(var c=_("svg",{viewBox:"0 0 "+n+" "+a,class:"bars",role:"img","aria-label":"Started and booked by day"}),l=0;l<=5;l++){var v=o+(a-o-s)*(1-l/5);c.appendChild(_("line",{x1:i,x2:n,y1:v,y2:v,stroke:"#2a2e36"}));var g=_("text",{x:i-8,y:v+4,"text-anchor":"end",fill:"#9ba1ab","font-size":"12"});g.textContent=String(u*l),c.appendChild(g)}var r=(n-i)/t.length,m=Math.min(22,r/3);return t.forEach(function(w,P){var N=i+r*P+r/2;[[w.started,"#a39dff",-m],[w.booked,"#d4f75a",0]].forEach(function(E){var S=(a-o-s)*E[0]/d;c.appendChild(_("rect",{x:N+E[2],y:a-s-S,width:m,height:Math.max(S,0),rx:2,fill:E[1]}))});var B=_("text",{x:N,y:a-9,"text-anchor":"middle",fill:"#c9cdd4","font-size":"13"});B.textContent=t.length>10?P%5===0?w.label:"":w.label,c.appendChild(B)}),c}function j(){p.innerHTML="";var t=e("select",{class:"period","aria-label":"Period"},[e("option",{value:"7",text:"This week"}),e("option",{value:"30",text:"Last 30 days"})]);t.value=String(z),t.addEventListener("change",function(){z=+t.value,j()});var n=e("div",{class:"agenda m-only"});p.appendChild(n),p.appendChild(e("div",{class:"d-only"},[C("Overview","Meeting overview",t)]));var a=e("div",{class:"stat-row"});p.appendChild(a);var i=e("div",{class:"chart-box"}),s=e("div");p.appendChild(e("div",{class:"grid-2"},[k("Booking activity",[i,e("div",{class:"legend"},[e("span",{class:"k lav"}),"Started",e("span",{class:"k lime"}),"Booked"])]),e("div",{class:"stack"},[k("Up next",[s]),ne()])]));var o=e("div");p.appendChild(k("Recent bookings",[o])),f("activity?days="+z).then(function(d){var u=d.days.map(function(r){return r.visits}),c=d.days.map(function(r){return r.booked}),l=u.reduce(function(r,m){return r+m},0),v=c.reduce(function(r,m){return r+m},0),g=d.days.map(function(r){return r.visits?r.booked/r.visits:0}),bvB=d.days.reduce(function(r,m){return r+(m.bots||0)},0);[["Human visits",String(l),A(u,"#d4f75a"),bvB?bvB+(bvB===1?" bot":" bots")+" filtered out":"No bots"],["Meetings booked",String(v),A(c,"#a39dff")],["Booking rate",(l?Math.round(v/l*100):0)+"%",A(g,"#d4f75a")]].forEach(function(r){a.appendChild(e("div",{class:"stat"},[e("div",{},[e("span",{text:r[0]}),e("b",{text:r[1]}),r[3]?e("small",{style:"display:block;margin-top:8px;color:var(--muted);font-size:12px",text:r[3]}):null]),r[2]]))}),i.appendChild(te(d.days))}),f("bookings?range=upcoming").then(function(d){var u=d.bookings;u.length||s.appendChild(e("div",{class:"empty"},[e("p",{text:"No meetings booked yet. Share your link to get the first one."}),W()])),u.slice(0,3).forEach(function(g){s.appendChild(e("div",{class:"next"},[e("span",{class:"mono t",text:x(g.start,{hour:"numeric",minute:"2-digit"})}),e("div",{},[e("b",{text:g.event_title}),e("div",{class:"who"},[R(g.name,26),e("span",{text:g.name})]),e("div",{class:"hint",text:x(g.start,{weekday:"short",month:"short",day:"numeric"})})])]))});var c=x(Date.now(),{year:"numeric",month:"2-digit",day:"2-digit"}),l=u.filter(function(g){return x(g.start,{year:"numeric",month:"2-digit",day:"2-digit"})===c});n.appendChild(e("h1",{text:"Today\u2019s agenda"})),n.appendChild(e("p",{class:"sub",text:l.length+(l.length===1?" meeting":" meetings")}));var v=u[0];v?(n.appendChild(e("div",{class:"up-card"},[e("span",{class:"pill ok",text:"Up next"}),e("div",{class:"big",text:x(v.start,{hour:"numeric",minute:"2-digit"})}),e("b",{text:v.event_title}),e("div",{class:"hint",text:v.name+" \xB7 "+x(v.start,{weekday:"short",month:"short",day:"numeric"})}),v.meet_url?e("a",{class:"btn small",href:v.meet_url,target:"_blank",rel:"noopener",text:"Join call"}):null])),u.slice(1,5).forEach(function(g){var r=x(g.start,{year:"numeric",month:"2-digit",day:"2-digit"})===c;n.appendChild(e("div",{class:"ag-row"},[e("span",{class:"mono",text:x(g.start,{hour:"numeric",minute:"2-digit"})}),e("span",{},[g.event_title+" \xB7 "+g.name,r?null:e("div",{class:"hint",text:x(g.start,{weekday:"short",month:"short",day:"numeric"})})])]))})):n.appendChild(e("div",{class:"empty"},[e("p",{text:"Nothing booked yet."}),W()]))}),f("bookings?range=recent").then(function(d){if(!d.bookings.length){o.appendChild(e("p",{class:"hint",text:"Bookings show here as they come in."}));return}var u=e("table",{class:"tbl"},[e("thead",{},[e("tr",{},["Guest","Meeting","When","Status"].map(function(l){return e("th",{text:l})}))])]),c=e("tbody");d.bookings.forEach(function(l){c.appendChild(e("tr",{},[e("td",{text:l.name}),e("td",{text:l.event_title}),e("td",{text:x(l.start,{month:"short",day:"numeric",hour:"numeric",minute:"2-digit"})}),e("td",{},[G(l)])]))}),u.appendChild(c),o.appendChild(e("div",{class:"tbl-wrap"},[u]))})}function G(t){var n={confirmed:["Confirmed","ok"],cancelled:["Cancelled","off"],no_show:["No-show","bad"],held:["Held","lav"]}[t.status]||[t.status,"off"];return e("span",{class:"pill "+n[1],text:n[0]})}function ne(){var t=e("div",{class:"gate-mini"});return f("stats").then(function(n){t.appendChild(e("div",{},[e("b",{text:String(n.blocked)}),e("span",{text:"Stopped at the gate"})])),t.appendChild(e("div",{},[e("b",{text:String(n.abandoned)}),e("span",{text:"Never confirmed"})])),t.appendChild(e("div",{},[e("b",{text:String(n.no_show)}),e("span",{text:"No-shows"})]))}),k("The gate, last 30 days",[t],e("a",{class:"link small",href:"#gate",text:"Open"}))}function W(){var t=h.base+"/"+h.account.handle;return e("div",{class:"share"},[e("code",{text:t.replace(/^https?:\/\//,"")}),e("button",{class:"btn small",text:"Copy link",onclick:function(){U(t)}})])}function H(){p.innerHTML="",p.appendChild(C("Meetings","Meetings"));var t=e("div"),n=e("div");p.appendChild(k("Upcoming",[t])),p.appendChild(k("Past",[n])),f("bookings?range=upcoming").then(function(a){if(!a.bookings.length){t.appendChild(e("p",{class:"hint",text:"No upcoming meetings."}));return}var i="";a.bookings.forEach(function(s){var o=x(s.start,{weekday:"long",month:"long",day:"numeric"});o!==i&&(t.appendChild(e("h3",{class:"dayhead",text:o})),i=o),t.appendChild(F(s,!1))})}),f("bookings?range=past").then(function(a){if(!a.bookings.length){n.appendChild(e("p",{class:"hint",text:"Past meetings show here, so you can mark no-shows."}));return}a.bookings.slice(0,40).forEach(function(i){n.appendChild(F(i,!0))})})}function F(t,n){var a=e("div",{class:"row-actions"});return t.status==="confirmed"&&!n&&(t.meet_url&&a.appendChild(e("a",{class:"btn small",href:t.meet_url,target:"_blank",rel:"noopener",text:"Join"})),a.appendChild(e("button",{class:"btn ghost small",text:"Cancel",onclick:function(){confirm("Cancel this meeting with "+t.name+"? They get an email.")&&f("bookings/"+t.id+"/cancel",{method:"POST",body:{}}).then(function(){b("Cancelled"),H()}).catch(function(i){b(i.message,!0)})}}))),t.status==="confirmed"&&n&&(a.appendChild(e("button",{class:"btn ghost small",text:"Showed up",onclick:function(){V(t,"held")}})),a.appendChild(e("button",{class:"btn danger small",text:"No-show",onclick:function(){V(t,"noshow")}}))),e("article",{class:"mrow"+(t.status==="cancelled"?" muted":"")},[e("div",{class:"when"},[e("b",{class:"mono",text:x(t.start,{hour:"numeric",minute:"2-digit"})}),n?e("span",{text:x(t.start,{month:"short",day:"numeric"})}):null]),e("div",{class:"who2"},[e("div",{class:"who"},[R(t.name,30),e("b",{text:t.name}),t.status!=="confirmed"?G(t):null]),e("div",{class:"hint",text:t.event_title+" \xB7 "+t.email+(t.phone?" \xB7 "+t.phone:"")}),t.notes?e("div",{class:"notes",text:t.notes}):null]),a])}function V(t,n){f("bookings/"+t.id+"/"+n,{method:"POST",body:{}}).then(function(){b("Saved"),H()}).catch(function(a){b(a.message,!0)})}function I(){p.innerHTML="",p.appendChild(C("Event types","Event types",e("button",{class:"btn small",text:"+ New event",onclick:function(){Y(null)}})));var t=e("div",{class:"ev-grid"});p.appendChild(t),f("events").then(function(n){n.events.forEach(function(a){var i=h.base+"/"+h.account.handle+"/"+a.slug;t.appendChild(e("article",{class:"ev"+(a.active?"":" muted")},[e("div",{class:"ev-top"},[e("b",{text:a.title}),e("span",{class:"pill "+(a.active?"ok":"off"),text:a.active?"On":"Off"})]),e("div",{class:"hint",text:a.duration_min+" min \xB7 "+ae(a)}),e("div",{class:"gate-tag"},[e("span",{class:"pill lav",text:"Gate: Open"}),e("span",{class:"hint",text:"Bot check + email code"})]),e("a",{href:i,target:"_blank",rel:"noopener",class:"url",text:i.replace(/^https?:\/\//,"")}),e("div",{class:"row-actions"},[e("button",{class:"btn small",text:"Copy link",onclick:function(){U(i)}}),e("button",{class:"btn ghost small",text:"Edit",onclick:function(){Y(a)}})])]))})})}function ae(t){return{video:t.location_detail?"Video link":"Video call (Meet or Teams)",phone:"Phone call",in_person:"In person",custom:"Custom"}[t.location_type]||t.location_type}function Y(t){t=t||{title:"",slug:"",duration_min:30,location_type:"video",location_detail:"",buffer_before:0,buffer_after:0,min_notice_min:240,max_per_day:"",horizon_days:30,description:"",active:1},p.innerHTML="",p.appendChild(C("Event types",t.id?"Edit event":"New event"));var n=e("form",{class:"panel form"}),a=function(c,l,v,g){return e("input",Object.assign({id:c,name:c,type:l,value:v==null?"":String(v)},g||{}))},i=e("select",{id:"location_type"},[["video","Video call"],["phone","Phone call"],["in_person","In person"],["custom","Custom"]].map(function(c){return e("option",{value:c[0],text:c[1]})}));i.value=t.location_type;var s=a("title","text",t.title,{required:!0,maxlength:80}),o=a("slug","text",t.slug,{required:!0,pattern:"[a-z0-9][a-z0-9-]{1,39}"});s.addEventListener("input",function(){t.id||(o.value=s.value.toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"").slice(0,40))});var d=e("input",{type:"checkbox",id:"active",checked:!!t.active});[e("div",{class:"grid2"},[y("Name",s),y("Link",o,h.base.replace(/^https?:\/\//,"")+"/"+h.account.handle+"/\u2026")]),e("div",{class:"grid2"},[y("Length (minutes)",a("duration_min","number",t.duration_min,{min:5,max:480})),y("Where",i)]),y("Location detail",a("location_detail","text",t.location_detail),"Video: leave empty to create a Google Meet or Teams link automatically, or paste your Zoom link. In person: the address."),y("Description",e("textarea",{id:"description",value:t.description||""})),e("div",{class:"grid3"},[y("Buffer before (min)",a("buffer_before","number",t.buffer_before,{min:0})),y("Buffer after (min)",a("buffer_after","number",t.buffer_after,{min:0})),y("Minimum notice (min)",a("min_notice_min","number",t.min_notice_min,{min:0})),y("Max per day",a("max_per_day","number",t.max_per_day,{min:1,placeholder:"No limit"})),y("Days ahead to book",a("horizon_days","number",t.horizon_days,{min:1,max:365}))]),e("div",{class:"gate-box"},[e("div",{class:"gate-levels"},[e("div",{class:"lvl on"},[e("b",{text:"Open"}),e("span",{text:"Bot check + email code"})]),e("div",{class:"lvl"},[e("b",{text:"Screened"}),e("span",{text:"Questions first. Coming next"})]),e("div",{class:"lvl"},[e("b",{text:"Committed"}),e("span",{text:"Card on file. Coming next"})])])]),e("label",{class:"check"},[d," Taking bookings"])].forEach(function(c){n.appendChild(c)});var u=e("div",{class:"err",hidden:!0});n.appendChild(u),n.appendChild(e("div",{class:"row-actions"},[e("button",{class:"btn",text:"Save"}),e("button",{type:"button",class:"btn ghost",text:"Back",onclick:I})])),n.addEventListener("submit",function(c){c.preventDefault();var l={};["title","slug","duration_min","location_detail","buffer_before","buffer_after","min_notice_min","max_per_day","horizon_days"].forEach(function(v){l[v]=n.querySelector("#"+v).value}),l.location_type=i.value,l.description=n.querySelector("#description").value,l.active=d.checked,f(t.id?"events/"+t.id:"events",{method:t.id?"PUT":"POST",body:l}).then(function(){b("Saved"),I()}).catch(function(v){u.textContent=v.message,u.hidden=!1})}),p.appendChild(n)}function ie(){p.innerHTML="",p.appendChild(C("Routing","Routing")),p.appendChild(e("section",{class:"panel route-soon"},[e("div",{class:"flow"},[e("div",{class:"node"},["Form answers"]),e("div",{class:"wire"}),e("div",{class:"node hi"},["Rule"]),e("div",{class:"split"},[e("div",{class:"node lavn"},["Team A \xB7 round robin"]),e("div",{class:"node limen"},["Team B \xB7 round robin"])])]),e("h2",{text:"Routing comes next"}),e("p",{class:"hint",text:"Ask screening questions before anyone sees your calendar, then send each lead to the right person or team by their answers. Right now every booking goes to you."})]))}function D(){p.innerHTML="",p.appendChild(C("Availability","Availability"));var t=new URLSearchParams(location.hash.split("?")[1]||""),n={ok:"Calendar connected.",denied:"Calendar access was not granted.",expired:"That link expired. Try again.",norefresh:"The calendar did not give lasting access. Remove Bookvyo from your account\u2019s app access and connect again.",error:"Could not connect the calendar. Try again."}[t.get("cal")];n&&p.appendChild(e("div",{class:t.get("cal")==="ok"?"note":"err",text:n}));var a=e("div",{class:"hours"}),i=e("div");p.appendChild(k("Weekly hours",[a,e("h3",{class:"sub3",text:"Date overrides"}),i])),f("availability").then(function(d){oe(a,i,d.rules)});var s=e("div"),o=e("div",{class:"row-actions"},[e("a",{class:"btn small"+(h.providers.microsoft?"":" off"),href:h.providers.microsoft?"/oauth/microsoft/start":null,text:"Connect Microsoft 365"}),e("a",{class:"btn ghost small"+(h.providers.google?"":" off"),href:h.providers.google?"/oauth/google/start":null,text:"Connect Google"})]);p.appendChild(k("Calendars",[e("p",{class:"hint",text:"Bookvyo checks connected calendars for busy times and adds each booking to one of them."}),s,o])),f("calendars").then(function(d){d.calendars.length||s.appendChild(e("p",{class:"hint",text:"No calendar connected yet. Only Bookvyo bookings block your time until you connect one."})),d.calendars.forEach(function(u){var c=e("input",{type:"checkbox",checked:!!u.check_busy}),l=e("input",{type:"radio",name:"writecal",checked:!!u.write_to}),v=function(){f("calendars/"+u.id,{method:"PUT",body:{check_busy:c.checked,write_to:l.checked}}).then(function(){b("Saved")})};c.addEventListener("change",v),l.addEventListener("change",function(){v(),setTimeout(D,300)}),s.appendChild(e("div",{class:"cal"},[e("div",{},[e("b",{text:(u.provider==="google"?"Google":"Microsoft 365")+" \xB7 "+(u.account_email||"")}),u.status!=="ok"?e("div",{class:"err small",text:"Problem: "+u.status.replace(/^error: /,"")+". Reconnect it."}):null]),e("label",{class:"check"},[c," Check for busy times"]),e("label",{class:"check"},[l," Add bookings here"]),e("button",{class:"link",text:"Remove",onclick:function(){confirm("Disconnect this calendar?")&&f("calendars/"+u.id,{method:"DELETE"}).then(D)}})]))})})}function oe(t,n,a){t.innerHTML="";var i=a.filter(function(r){return r.override_date==null}),s=[];[1,2,3,4,5,6,0].forEach(function(r){var m=i.filter(function(re){return re.weekday===r}),w=e("input",{type:"checkbox",checked:m.length>0,"aria-label":T[r]+" on"}),P=e("input",{type:"time",value:M(m[0]?m[0].start_min:540),"aria-label":T[r]+" start"}),N=e("input",{type:"time",value:M(m[0]?m[0].end_min:1020),"aria-label":T[r]+" end"}),B=e("input",{type:"time",value:m[1]?M(m[1].start_min):"","aria-label":T[r]+" second start"}),E=e("input",{type:"time",value:m[1]?M(m[1].end_min):"","aria-label":T[r]+" second end"}),S=e("div",{class:"second",hidden:!m[1]},[B,e("span",{text:"\u2013"}),E]),le=e("button",{type:"button",class:"link",text:"+ split",onclick:function(){S.hidden=!S.hidden,S.hidden&&(B.value=E.value="")}}),K=e("div",{class:"hrow"},[e("label",{class:"check day"},[w," "+T[r].slice(0,3)]),e("div",{class:"times"},[P,e("span",{text:"\u2013"}),N,le,S])]),Q=function(){K.classList.toggle("off",!w.checked)};w.addEventListener("change",Q),Q(),s.push({wd:r,on:w,s:P,e:N,s2:B,e2:E}),t.appendChild(K)});var o=a.filter(function(r){return r.override_date}),d=e("div");function u(){d.innerHTML="",o.forEach(function(r,m){d.appendChild(e("div",{class:"line"},[e("span",{text:r.override_date+": "+(r.start_min==null?"Day off":M(r.start_min)+"\u2013"+M(r.end_min))}),e("button",{type:"button",class:"link",text:"Remove",onclick:function(){o.splice(m,1),u()}})]))})}u();var c=e("input",{type:"date","aria-label":"Override date"}),l=e("input",{type:"time","aria-label":"Override start"}),v=e("input",{type:"time","aria-label":"Override end"});n.innerHTML="",n.appendChild(e("p",{class:"hint",text:"Take a day off or set different hours for one date. Leave the times empty for a day off."})),n.appendChild(d),n.appendChild(e("div",{class:"inline-form"},[c,l,v,e("button",{type:"button",class:"btn ghost small",text:"Add",onclick:function(){c.value&&(l.value&&v.value?o.push({override_date:c.value,start_min:L(l.value),end_min:L(v.value)}):o.push({override_date:c.value,start_min:null,end_min:null}),c.value=l.value=v.value="",u())}})]));var g=e("button",{class:"btn small",text:"Save hours",onclick:function(){var r=[];s.forEach(function(m){m.on.checked&&(r.push({weekday:m.wd,start_min:L(m.s.value),end_min:L(m.e.value)}),m.s2.value&&m.e2.value&&r.push({weekday:m.wd,start_min:L(m.s2.value),end_min:L(m.e2.value)}))}),o.forEach(function(m){r.push(m)}),f("availability",{method:"PUT",body:{rules:r}}).then(function(){b("Hours saved")}).catch(function(m){b(m.message,!0)})}});n.appendChild(e("div",{class:"row-actions save-hours"},[g,e("span",{class:"hint",text:"Times are in "+h.member.time_zone.replace(/_/g," ")})]))}function O(){p.innerHTML="",p.appendChild(C("Gate","The gate")),p.appendChild(e("p",{class:"lede",text:h.account.require_code===!1?"Every booking passes a bot check, rate limits and your block list. The email code is off, so people book in one step. Turn it on in Settings.":"Every booking passes a bot check, then the booker confirms a code sent to their email. Nothing lands on your calendar until they do."}));var t=e("div"),n=e("div"),a=e("div");p.appendChild(e("div",{class:"grid-2 even"},[k("Stopped at the gate",[n]),k("Started, never confirmed",[t])]));var i=e("form",{class:"inline-form",onsubmit:function(s){s.preventDefault();var o=i.querySelector("input").value;f("blocks",{method:"POST",body:{value:o}}).then(function(){b("Blocked"),O()}).catch(function(d){b(d.message,!0)})}},[e("input",{type:"text",placeholder:"email, @domain.com or IP","aria-label":"Email, domain or IP to block"}),e("button",{class:"btn small",text:"Block"})]);p.appendChild(k("Block list",[i,a])),f("requests").then(function(s){s.abandoned.length||t.appendChild(e("p",{class:"hint",text:"None in the last 30 days."})),s.abandoned.forEach(function(o){t.appendChild(e("div",{class:"line"},[e("div",{},[e("b",{text:o.booker_name}),e("div",{class:"hint",text:o.booker_email+" \xB7 wanted "+x(o.start_utc,{month:"short",day:"numeric",hour:"numeric",minute:"2-digit"})})]),e("button",{class:"btn ghost small",text:"Block",onclick:function(){f("blocks",{method:"POST",body:{kind:"email",value:o.booker_email}}).then(function(){b("Blocked "+o.booker_email),O()})}})]))}),s.blocked.length||n.appendChild(e("p",{class:"hint",text:"Nothing stopped yet."})),s.blocked.forEach(function(o){n.appendChild(e("div",{class:"line"},[e("span",{text:o.detail||"blocked"}),e("span",{class:"hint",text:x(o.ts,{month:"short",day:"numeric",hour:"numeric",minute:"2-digit"})})]))})}),f("blocks").then(function(s){s.blocks.length||a.appendChild(e("p",{class:"hint",text:"Nobody blocked. Blocked people can never book again."})),s.blocks.forEach(function(o){a.appendChild(e("div",{class:"line"},[e("span",{},[e("span",{class:"pill off",text:o.kind})," "+o.value]),e("button",{class:"link",text:"Remove",onclick:function(){f("blocks/"+o.id,{method:"DELETE"}).then(O)}})]))})})}function se(){p.innerHTML="",p.appendChild(C("Settings","Settings"));var t=e("input",{type:"text",id:"p-name",value:h.member.name}),n=e("input",{type:"text",id:"p-ws",value:h.account.name}),bvH=e("input",{type:"text",id:"p-handle",value:h.account.handle,disabled:h.member.role==="member"}),bvM=e("input",{type:"text",id:"p-myhandle",value:h.member.handle||"",placeholder:"yourname"}),a=e("select",{id:"p-tz"}),i=Intl.supportedValuesOf?Intl.supportedValuesOf("timeZone"):[h.member.time_zone];i.indexOf(h.member.time_zone)<0&&i.unshift(h.member.time_zone),i.forEach(function(l){a.appendChild(e("option",{value:l,text:l.replace(/_/g," ")}))}),a.value=h.member.time_zone,p.appendChild(k("Profile",[e("div",{class:"grid2"},[y("Your name",t),y("Workspace name",n,'Shown as "Booking with \u2026" on your pages.'),y("Workspace link",bvH,"bookvyo.com/"+h.account.handle+(h.member.role==="member"?". The team link. Only the workspace owner can change it.":". The team link. If you change it, the old link forwards to the new one.")),y("Your personal link",bvM,"bookvyo.com/"+(h.member.handle||"yourname")+"/30min books only you, on every meeting type you are on. Leave empty for none.")]),y("Time zone",a),e("div",{class:"row-actions"},[e("button",{class:"btn small",text:"Save profile",onclick:function(){f("settings",{method:"PUT",body:{name:t.value,time_zone:a.value,account_name:n.value,account_handle:bvH.value,my_handle:bvM.value}}).then(function(){b("Saved"),q("settings")}).catch(function(l){b(l.message,!0)})}})])]));var bvC=e("input",{type:"checkbox",checked:h.account.require_code!==!1});bvC.addEventListener("change",function(){f("settings",{method:"PUT",body:{require_code:bvC.checked}}).then(function(){h.account.require_code=bvC.checked,b(bvC.checked?"Email code is on":"Email code is off")}).catch(function(l){bvC.checked=!bvC.checked,b(l.message,!0)})}),p.appendChild(k("Booking protection",[e("label",{class:"check"},[bvC," Ask for a 6-digit email code before booking"]),e("p",{class:"hint",text:"Recommended. Fake emails and spam bookings never reach your calendar. Turn it off to book people in one step; the bot check, rate limits and block list still apply."})]));var bvTD=e("button",{class:"btn small",type:"button",text:"Dark"}),bvTL=e("button",{class:"btn small",type:"button",text:"Light"});function bvTS(){var l=h.account.theme==="light";bvTD.className="btn small"+(l?" ghost":""),bvTL.className="btn small"+(l?"":" ghost")}function bvTset(v){f("settings",{method:"PUT",body:{theme:v}}).then(function(){h.account.theme=v,bvTS(),b(v==="light"?"Booking pages are light":"Booking pages are dark")}).catch(function(l){b(l.message,!0)})}bvTD.addEventListener("click",function(){bvTset("dark")}),bvTL.addEventListener("click",function(){bvTset("light")}),bvTS(),p.appendChild(k("Booking page look",[e("div",{class:"row-actions"},[bvTD,bvTL,e("a",{class:"link",href:h.base+"/"+h.account.handle,target:"_blank",text:"Preview your page"})]),e("p",{class:"hint",text:"How your booking pages look to the people booking, including when embedded on your website. Light fits white websites."})]));var bvUD=e("button",{class:"btn small",type:"button",text:"Dark"}),bvUL=e("button",{class:"btn small",type:"button",text:"Light"});function bvUS(){var l=document.documentElement.getAttribute("data-theme")==="light";bvUD.className="btn small"+(l?" ghost":""),bvUL.className="btn small"+(l?"":" ghost")}function bvUset(v){try{localStorage.setItem("bv-ui-theme",v)}catch(x){}v==="light"?document.documentElement.setAttribute("data-theme","light"):document.documentElement.removeAttribute("data-theme");bvUS()}bvUD.addEventListener("click",function(){bvUset("dark")}),bvUL.addEventListener("click",function(){bvUset("light")}),bvUS(),p.appendChild(k("Workspace look",[e("div",{class:"row-actions"},[bvUD,bvUL]),e("p",{class:"hint",text:"How Bookvyo looks to you when you are logged in. Saved on this device."})]));var bvLI=e("img",{alt:"",style:"max-width:100%;max-height:64px;object-fit:contain;display:block"}),bvLB=e("div",{style:"height:96px;border-radius:12px;background:#fff;border:1px solid var(--line);display:grid;place-items:center;padding:14px;margin-bottom:12px;color:#6b7280;font-size:13px;text-align:center"}),bvLF=e("input",{type:"file",accept:"image/png,image/jpeg,image/webp,image/svg+xml",style:"display:none"}),bvLU=e("button",{class:"btn small",type:"button"}),bvLR=e("button",{class:"btn ghost small",type:"button",text:"Remove"});function bvLS(){var u=h.account.logo;bvLB.textContent="";if(u){bvLI.src=u;bvLB.appendChild(bvLI)}else bvLB.appendChild(document.createTextNode("No logo yet. Your booking page shows the Bookvyo artwork."));bvLU.textContent=u?"Replace logo":"Upload logo";bvLR.style.display=u?"":"none"}bvLU.addEventListener("click",function(){bvLF.click()}),bvLF.addEventListener("change",function(){var x=bvLF.files&&bvLF.files[0];if(!x)return;bvLF.value="";if(x.size>1048576){b("Keep the logo under 1 MB",!0);return}var r=new FileReader;r.onload=function(){bvLU.disabled=!0,f("logo",{method:"POST",body:{data:r.result}}).then(function(j){h.account.logo=j.url,bvLS(),b("Logo saved")}).catch(function(l){b(l.message,!0)}).then(function(){bvLU.disabled=!1})},r.readAsDataURL(x)}),bvLR.addEventListener("click",function(){f("logo",{method:"DELETE"}).then(function(){h.account.logo=null,bvLS(),b("Logo removed")}).catch(function(l){b(l.message,!0)})}),bvLS(),p.appendChild(k("Company logo",[bvLB,e("div",{class:"row-actions"},[bvLU,bvLR,bvLF]),e("p",{class:"hint",text:"Shown at the top of your booking pages instead of the Bookvyo artwork, on a white card. PNG, JPG, WebP or SVG, under 1 MB. Best size: 600 x 200 px (a wide logo) on a transparent background. Square logos work too, at least 400 x 400 px."})]));var s=e("input",{type:"password",id:"e-key",placeholder:h.account.resend?"Saved. Paste a new key to replace it.":"re_...",autocomplete:"off"}),o=e("input",{type:"text",id:"e-from",value:h.account.from_email||"",placeholder:"Your Name <you@yourdomain.com>"}),d=e("input",{type:"text",id:"e-reply",value:h.account.reply_to||"",placeholder:"Optional"});p.appendChild(k("Email",[e("p",{class:"hint",text:"Booking codes, confirmations and reminders go out through your Resend account. The From domain must be verified in Resend."}),y("Resend API key",s),e("div",{class:"grid2"},[y("From",o),y("Reply-to",d)]),e("div",{class:"row-actions"},[e("button",{class:"btn small",text:"Save email",onclick:function(){var l={from_email:o.value,reply_to:d.value};s.value&&(l.resend_key=s.value),f("settings",{method:"PUT",body:l}).then(function(){b("Saved"),q("settings")}).catch(function(v){b(v.message,!0)})}}),e("button",{class:"btn ghost small",text:"Send test email",onclick:function(){f("settings/test-email",{method:"POST",body:{}}).then(function(){b("Test sent to "+h.member.email)}).catch(function(l){b(l.message,!0)})}})])]));var u=e("input",{type:"password",id:"pw-cur",autocomplete:"current-password"}),c=e("input",{type:"password",id:"pw-new",autocomplete:"new-password"});(function(){var B=h.billing||{plan:"free"},K=[];function go(u){f(u,{method:"POST",body:{}}).then(function(d){location.href=d.url}).catch(function(l){b(l.message,!0)})}if(!B.hosted)K.push(e("p",{class:"hint",text:"This Bookvyo is self-hosted. There is nothing to pay."}));else if(B.plan==="free")K.push(e("p",{text:"This workspace is free."}));else{K.push(e("p",{text:B.plan==="active"?"Your plan is active: $9 a month for your whole team.":B.plan==="past_due"?"Your last payment did not go through. Update your card to keep your booking pages on.":B.plan==="trial"&&B.ok?"Free trial: "+B.days_left+(B.days_left===1?" day":" days")+" left. Add a card now and you are not charged until the trial ends.":"Your booking pages are paused. Add a card to turn them back on."}));K.push(e("div",{class:"row-actions"},[B.subscribed?e("button",{class:"btn small",type:"button",text:"Manage billing",onclick:function(){go("billing/portal")}}):e("button",{class:"btn small",type:"button",text:"Add a card",onclick:function(){go("billing/checkout")}})]));K.push(e("p",{class:"hint",text:"$9 a month, any team size. Cancel any time."}))}p.appendChild(k("Billing",K))})();p.appendChild(k("Account",[e("p",{},["Your page: ",e("a",{class:"link",href:h.base+"/"+h.account.handle,target:"_blank",text:h.base.replace(/^https?:\/\//,"")+"/"+h.account.handle})]),e("div",{class:"grid2"},[y("Current password",u),y("New password",c)]),e("div",{class:"row-actions"},[e("button",{class:"btn small",text:"Change password",onclick:function(){f("password",{method:"PUT",body:{current:u.value,next:c.value}}).then(function(){b("Password changed"),u.value=c.value=""}).catch(function(l){b(l.message,!0)})}}),e("a",{class:"btn ghost small",href:"/logout",text:"Log out"})]),h.github?e("p",{class:"hint"},["Bookvyo is open source. ",e("a",{class:"link",href:h.github,target:"_blank",text:"Code on GitHub"})]):null]))}var J={overview:j,meetings:H,events:I,routing:ie,availability:D,gate:O,settings:se};function Z(){var t=location.hash.replace("#","").split("?")[0]||"overview";J[t]||(t="overview"),document.querySelectorAll("[data-tab]").forEach(function(n){n.setAttribute("aria-current",n.dataset.tab===t?"page":"false")}),document.getElementById("menu").hidden=!0,J[t](),window.scrollTo(0,0)}function q(t){f("me").then(function(n){h=n,document.querySelectorAll(".ws-name").forEach(function(a){a.textContent=h.account.name}),document.querySelectorAll(".me-name").forEach(function(a){a.textContent=h.member.name}),document.querySelectorAll(".me-av").forEach(function(a){a.innerHTML="",a.appendChild(R(h.member.name,+a.dataset.size))}),document.getElementById("setup-warn").hidden=!!(h.account.resend&&h.account.from_email),t&&(location.hash=t),Z()})}document.getElementById("me-btn").addEventListener("click",function(){var t=document.getElementById("menu");t.hidden=!t.hidden}),document.getElementById("menu").addEventListener("click",function(t){t.target===this&&(this.hidden=!0)}),window.addEventListener("hashchange",Z),q(),"serviceWorker"in navigator&&navigator.serviceWorker.register("/sw.js").catch(function(){})})();`;

var team_client_gen_default = String.raw`(function(){function e(i,t,a){var l=document.createElement(i);for(var n in t||{}){var r=t[n];r==null||r===!1||(n==="class"?l.className=r:n==="text"?l.textContent=r:n.slice(0,2)==="on"?l.addEventListener(n.slice(2),r):n==="value"?l.value=r:n==="checked"?l.checked=!!r:l.setAttribute(n,r===!0?"":r))}return(a||[]).forEach(function(d){d!=null&&d!==!1&&l.appendChild(typeof d=="string"?document.createTextNode(d):d)}),l}function u(i,t){return t=t||{},fetch("/api/owner/"+i,{method:t.method||"GET",headers:t.body?{"content-type":"application/json"}:{},body:t.body?JSON.stringify(t.body):void 0}).then(function(a){return a.json().then(function(l){if(!a.ok)throw new Error(l.error||"Something went wrong");return l})})}function m(i,t){var a=e("div",{class:"toast"+(t?" bad":""),role:"status",text:i});document.body.appendChild(a),setTimeout(function(){a.remove()},2600)}function b(i,t){navigator.clipboard.writeText(i).then(function(){m(t||"Link copied")})}function w(i){return String(i||"?").trim().split(" ").filter(Boolean).slice(0,2).map(function(t){return t[0]}).join("").toUpperCase()}function v(i){return String(i||"").split(" ")[0]}function E(i){return String(i||"").toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"")}function k(i,t,a){return e("section",{class:"panel"},[e("div",{class:"panel-head"},[e("h2",{text:i}),a||null])].concat(t))}var C=e("style");C.textContent='.tm-row{display:flex;align-items:center;gap:12px;padding:12px 0;border-top:1px solid var(--line)}.tm-row:first-child{border-top:0}.tm-av{width:38px;height:38px;border-radius:50%;display:grid;place-items:center;background:var(--lime-soft);color:var(--lime);font-weight:800;font-size:13px;flex:none}.tm-av.inv{background:transparent;border:1.5px dashed var(--line2);color:var(--muted)}.tm-who{flex:1;min-width:0}.tm-who b{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.tm-who small{display:block;color:var(--muted);font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.tm-tags{display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end}.tm-acts{display:flex;gap:6px;flex:none}.tm-form{display:grid;grid-template-columns:1fr 1.3fr auto;gap:10px;align-items:end;margin-top:14px;padding-top:16px;border-top:1px solid var(--line)}.tm-form label{display:block;font-size:13px;color:var(--muted);margin-bottom:6px}.tm-form input{width:100%}.tm-ev{padding:14px 0;border-top:1px solid var(--line)}.tm-ev:first-of-type{border-top:0}.tm-ev h3{margin:0;font-size:16px}.tm-mode{color:var(--muted);font-size:13px;margin:4px 0 10px}.tm-mode b{color:var(--text)}.tm-chips{display:flex;flex-wrap:wrap;gap:8px}.tm-chip{display:inline-flex;align-items:center;gap:8px;font:600 14px var(--sans);color:var(--text);background:var(--panel2);border:1px solid var(--line);border-radius:999px;padding:6px 12px 6px 6px;cursor:pointer}.tm-chip .tm-av{width:24px;height:24px;font-size:10px}.tm-chip[aria-pressed=true]{border-color:var(--lime);background:var(--lime-soft)}.tm-chip[aria-pressed=true]::after{content:"";width:8px;height:4px;border-left:2px solid var(--lime);border-bottom:2px solid var(--lime);transform:rotate(-45deg);margin:0 2px 3px 2px}.tm-links{display:grid;gap:6px;margin-top:12px}.tm-link{display:flex;align-items:center;gap:10px;font-size:13px}.tm-link span{color:var(--muted);width:120px;flex:none}.tm-link code{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--lime);font-family:var(--mono)}@media(max-width:860px){.tm-form{grid-template-columns:1fr}.tm-row{flex-wrap:wrap}.tm-who{flex:1 1 calc(100% - 52px)}.tm-tags{justify-content:flex-start;width:100%;padding-left:50px}.tm-acts{padding-left:50px}.tm-link span{width:auto}.tm-link{flex-wrap:wrap}}',document.head.appendChild(C);var f=document.getElementById("main");if(!f)return;var x=!1;function g(){x=!0,f.innerHTML="",f.appendChild(e("div",{class:"page-head"},[e("div",{},[e("p",{class:"crumb"},[e("span",{text:"Workspace"})," / ",e("b",{text:"Team"})]),e("h1",{text:"Team"})])]));var i=e("div"),t=e("div");f.appendChild(k("People",[i])),f.appendChild(k("Who takes each meeting",[e("p",{class:"hint",style:"margin-top:0",text:"Pick one person, or several for round robin: the booking page shows a time when anyone picked is free, and the meeting goes to whoever is free with the fewest recent bookings. Visitors can also choose a person."}),t])),x=!1,u("team").then(function(a){x=!0,T(i,a),L(t,a),x=!1}).catch(function(a){i.appendChild(e("p",{class:"err",text:a.message}))})}function T(i,t){var a=t.role!=="member",l=e("div");if(t.members.forEach(function(o){var c=[e("span",{class:"pill "+(o.role==="owner"?"lav":"off"),text:o.role==="owner"?"Owner":"Member"}),e("span",{class:"pill "+(o.calendars?"ok":"off"),text:o.calendars?"Calendar connected":"No calendar yet"})],p=[];a&&o.id!==t.me&&o.role!=="owner"&&p.push(e("button",{class:"btn ghost small",type:"button",text:"Remove",onclick:function(){confirm("Remove "+o.name+" from the team? Their meetings stay booked.")&&u("team/member/"+o.id,{method:"DELETE"}).then(function(){m(o.name+" removed"),g()}).catch(function(s){m(s.message,!0)})}})),l.appendChild(e("div",{class:"tm-row"},[e("span",{class:"tm-av",text:w(o.name)}),e("div",{class:"tm-who"},[e("b",{text:o.name+(o.id===t.me?" (you)":"")}),e("small",{text:o.email+(o.handle?" | "+t.base.replace(/^https?:[/][/]/,"")+"/"+o.handle:"")})]),e("div",{class:"tm-tags"},c),p.length?e("div",{class:"tm-acts"},p):null]))}),t.invites.forEach(function(o){l.appendChild(e("div",{class:"tm-row"},[e("span",{class:"tm-av inv",text:w(o.name||o.email)}),e("div",{class:"tm-who"},[e("b",{text:o.name||o.email}),e("small",{text:o.name?o.email:"Invite sent"})]),e("div",{class:"tm-tags"},[e("span",{class:"pill lav",text:"Invited"})]),e("div",{class:"tm-acts"},[e("button",{class:"btn ghost small",type:"button",text:"Copy invite link",onclick:function(){b(o.link,"Invite link copied")}}),a?e("button",{class:"btn ghost small",type:"button",text:"Cancel",onclick:function(){u("team/invite/"+o.token,{method:"DELETE"}).then(function(){m("Invite cancelled"),g()}).catch(function(c){m(c.message,!0)})}}):null])]))}),i.appendChild(l),!a){i.appendChild(e("p",{class:"hint",text:"Only the workspace owner can invite or remove people."}));return}var n=e("input",{type:"text",id:"tm-name",placeholder:"Full name",autocomplete:"off"}),r=e("input",{type:"email",id:"tm-email",placeholder:"name@company.com",autocomplete:"off"}),d=e("button",{class:"btn small",type:"submit",text:"Send invite"}),h=e("form",{class:"tm-form"},[e("div",{},[e("label",{for:"tm-name",text:"Name"}),n]),e("div",{},[e("label",{for:"tm-email",text:"Email"}),r]),d]);h.addEventListener("submit",function(o){o.preventDefault(),d.disabled=!0,u("team/invite",{method:"POST",body:{name:n.value,email:r.value}}).then(function(c){c.emailed?m("Invite sent to "+r.value):b(c.link,"Email is not set up, so the invite link was copied. Send it yourself."),g()}).catch(function(c){m(c.message,!0),d.disabled=!1})}),i.appendChild(h),i.appendChild(e("p",{class:"hint",text:"They get an email with a link to set a password, then connect their own calendar and set their own hours. Bookings with them go on their calendar."}))}function bvO(l,get,c){var w=e("div",{style:"display:flex;gap:10px 22px;align-items:center;flex-wrap:wrap;margin:14px 0 4px"}),o1=e("option",{text:"Balanced: fewest recent bookings"}),o2=e("option",{text:"Priority: first free person, in the order picked"});o1.value="balanced";o2.value="priority";var s=e("select",{"aria-label":"Who gets the meeting",style:"width:auto;min-width:320px;margin:0"},[o1,o2]);s.value=l.assign_mode==="priority"?"priority":"balanced";var k=e("input",{type:"checkbox",style:"width:auto;margin:0"});k.checked=l.guest_pick!==0;function sv(){var pm=l.assign_mode,pg=l.guest_pick;l.assign_mode=s.value;l.guest_pick=k.checked?1:0;c();u("team/hosts",{method:"PUT",body:{event_type_id:l.id,member_ids:get(),assign_mode:l.assign_mode,guest_pick:l.guest_pick}}).then(function(){m("Saved")}).catch(function(x){l.assign_mode=pm;l.guest_pick=pg;s.value=pm==="priority"?"priority":"balanced";k.checked=pg!==0;c();m(x.message,!0)})}s.addEventListener("change",sv);k.addEventListener("change",sv);w.appendChild(e("label",{style:"display:flex;align-items:center;gap:10px;margin:0"},[e("span",{text:"Who gets it"}),s]));w.appendChild(e("label",{style:"display:flex;align-items:center;gap:8px;margin:0;cursor:pointer"},[k,e("span",{text:"Let guests choose a person"})]));w._sync=function(){w.style.display=get().length<2?"none":"flex"};return w}function L(i,t){var a={};if(t.members.forEach(function(l){a[l.id]=l}),!t.events.length){i.appendChild(e("p",{class:"hint",text:"No meeting types yet. Add one under Links."}));return}t.events.forEach(function(l){var n=l.hosts.filter(function(p){return a[p]}),r=e("p",{class:"tm-mode"}),d=e("div",{class:"tm-links"}),h=e("div",{class:"tm-chips"}),o=t.base.replace(/^https?:[/][/]/,"")+"/"+t.handle+"/"+l.slug,O=bvO(l,function(){return n},function(){c()});function c(){O._sync(),r.innerHTML="",n.length>1?(r.appendChild(e("b",{text:l.assign_mode==="priority"?"Priority order":"Round robin"})),r.appendChild(document.createTextNode(": "+n.map(function(s){return v(a[s].name)}).join(", ")+(l.assign_mode==="priority"?". The first free person in this order gets it.":". Whoever is free with the fewest recent bookings gets it.")))):(r.appendChild(document.createTextNode("Only ")),r.appendChild(e("b",{text:a[n[0]]?a[n[0]].name:"you"}))),h.querySelectorAll(".tm-chip").forEach(function(s){s.setAttribute("aria-pressed",n.indexOf(+s.getAttribute("data-id"))>-1?"true":"false")}),d.innerHTML="";var p=[[n.length>1?"Anyone available":"Booking link",o]];n.length>1&&n.forEach(function(s){p.push(["Only "+v(a[s].name),o+"?with="+E(v(a[s].name))])}),p.forEach(function(s){d.appendChild(e("div",{class:"tm-link"},[e("span",{text:s[0]}),e("code",{text:s[1]}),e("button",{class:"btn ghost small",type:"button",text:"Copy",onclick:function(){b("https://"+s[1])}})]))})}t.members.forEach(function(p){h.appendChild(e("button",{class:"tm-chip",type:"button","data-id":p.id,onclick:function(){var s=n.indexOf(p.id)>-1?n.filter(function(y){return y!==p.id}):n.concat([p.id]);if(!s.length){m("Keep at least one person on it",!0);return}var S=n;n=s,c(),u("team/hosts",{method:"PUT",body:{event_type_id:l.id,member_ids:n}}).then(function(){m(n.length>1?"Round robin is on for "+l.title:l.title+" goes to "+v(a[n[0]].name))}).catch(function(y){n=S,c(),m(y.message,!0)})}},[e("span",{class:"tm-av",text:w(p.name)}),v(p.name)]))}),i.appendChild(e("div",{class:"tm-ev"},[e("h3",{text:l.title+(l.active?"":" (off)")}),r,h,O,d])),c()}),t.members.length<2&&i.appendChild(e("p",{class:"hint",text:"Invite someone above to share meetings with them."}))}new MutationObserver(function(){!x&&f.querySelector(".route-soon")&&g()}).observe(f,{childList:!0}),f.querySelector(".route-soon")&&g()})();`;
var pick_client_gen_default = String.raw`(function(){var s=document.getElementById("bv-hostpick");if(!s)return;var f={};try{f=JSON.parse(document.getElementById("bv-data").textContent)}catch(t){}var l=f.hosts||[],a="",i=document.getElementById("bv-hostname"),d=function(t){return String(t||"").toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"")},c=d(new URLSearchParams(location.search).get("with"));c&&l.forEach(function(t){(String(t.id)===c||d(t.name)===c||d(t.name.split(" ")[0])===c)&&(a=String(t.id))});function h(){for(var t=s.querySelectorAll("button"),e=0;e<t.length;e++)t[e].setAttribute("aria-pressed",t[e].getAttribute("data-host")===a?"true":"false");if(i){var n=l.filter(function(r){return String(r.id)===a})[0];i.textContent=n?n.name:i.getAttribute("data-all")}}var u=window.fetch;window.fetch=function(t,e){if(typeof t=="string"){if(a&&t.indexOf("/slots?")>-1&&(t+="&host="+a),a&&t.slice(-6)==="/start"&&e&&typeof e.body=="string")try{var n=JSON.parse(e.body);n.host=Number(a),e=Object.assign({},e,{body:JSON.stringify(n)})}catch(r){}if(t.slice(-6)==="/start"||t.slice(-7)==="/verify")return u.call(window,t,e).then(function(r){return r.clone().json().then(function(o){o&&o.host&&o.ok&&setTimeout(function(){g(o.host)},60)}).catch(function(){}),r})}return u.call(window,t,e)};function g(t){var e=document.getElementById("done-with");e&&(e.textContent="With "+t,e.hidden=!1),i&&(i.textContent=t);var n=document.getElementById("gcal");if(n&&n.href)try{var r=new URL(n.href);r.searchParams.set("text",(f.title||"Meeting")+" with "+t),n.href=r.toString()}catch(o){}}s.addEventListener("click",function(t){var e=t.target.closest("button[data-host]");if(!(!e||e.getAttribute("data-host")===a)){a=e.getAttribute("data-host"),h();var n=document.getElementById("step-time"),r=document.getElementById("restart");n&&!n.hidden&&r&&r.click()}}),h()})();`;

var og_client_gen_default = String.raw`(function(){var L=1200,u=630,h=430,p='"Plus Jakarta Sans", "Helvetica Neue", Arial, sans-serif';function f(e,t,r){var i=document.createElement(e);for(var a in t||{}){var o=t[a];o==null||o===!1||(a==="class"?i.className=o:a==="text"?i.textContent=o:a.slice(0,2)==="on"?i.addEventListener(a.slice(2),o):i.setAttribute(a,o===!0?"":o))}return(r||[]).forEach(function(l){l!=null&&l!==!1&&i.appendChild(typeof l=="string"?document.createTextNode(l):l)}),i}function g(e,t){return t=t||{},fetch("/api/owner/"+e,{method:t.method||"GET",headers:t.body?{"content-type":"application/json"}:{},body:t.body?JSON.stringify(t.body):void 0}).then(function(r){return r.json().then(function(i){if(!r.ok)throw new Error(i.error||"Something went wrong");return i})})}function T(e,t){var r=f("div",{class:"toast"+(t?" bad":""),role:"status",text:e});document.body.appendChild(r),setTimeout(function(){r.remove()},2600)}function A(e){return String(e||"?").trim().split(" ").filter(Boolean).slice(0,2).map(function(t){return t[0]}).join("").toUpperCase()}function O(e){return String(e||"").split(" ")[0]}function D(e){return new Promise(function(t){if(!e)return t(null);var r=new Image;r.onload=function(){t(r)},r.onerror=function(){t(null)},r.src=e})}var R=null;function q(){return R||(R=document.fonts&&document.fonts.load?Promise.all([document.fonts.load('800 64px "Plus Jakarta Sans"'),document.fonts.load('500 38px "Plus Jakarta Sans"'),document.fonts.load('600 30px "Plus Jakarta Sans"')]).catch(function(){}):Promise.resolve()),R}function z(e,t,r,i,a,o){var l=Math.max(a/t.width,o/t.height),n=a/l,s=o/l;e.drawImage(t,(t.width-n)/2,(t.height-s)/2,n,s,r,i,a,o)}function W(e,t,r,i,a,o){var l=Math.min(a/t.width,o/t.height),n=t.width*l,s=t.height*l;e.drawImage(t,r+(a-n)/2,i+(o-s)/2,n,s)}function S(e,t,r,i,a,o,l){e.save(),l&&(e.beginPath(),e.arc(i,a,o+l,0,Math.PI*2),e.fillStyle="#1b1a4d",e.fill()),e.beginPath(),e.arc(i,a,o,0,Math.PI*2),e.closePath(),e.clip(),t?z(e,t,i-o,a-o,o*2,o*2):(e.fillStyle="#d4f75a",e.fillRect(i-o,a-o,o*2,o*2),e.fillStyle="#1a2300",e.font="800 "+Math.round(o*.72)+"px "+p,e.textAlign="center",e.textBaseline="middle",e.fillText(A(r),i,a+o*.04)),e.restore()}function _(e,t,r){e.save(),e.beginPath(),e.arc(t,r,58,0,Math.PI*2),e.fillStyle="#fdf5e4",e.fill(),e.lineWidth=6,e.strokeStyle="#16171c",e.lineJoin="round",e.lineCap="round";var i=t-30,a=r-26,o=60,l=54,n=9;e.beginPath(),e.moveTo(i+n,a),e.arcTo(i+o,a,i+o,a+l,n),e.arcTo(i+o,a+l,i,a+l,n),e.arcTo(i,a+l,i,a,n),e.arcTo(i,a,i+o,a,n),e.closePath(),e.stroke(),e.beginPath(),e.moveTo(i,a+15),e.lineTo(i+o,a+15),e.moveTo(i+16,a-9),e.lineTo(i+16,a+5),e.moveTo(i+o-16,a-9),e.lineTo(i+o-16,a+5),e.stroke(),e.fillStyle="#16171c",[[0,0],[1,0],[2,0],[0,1],[1,1]].forEach(function(s){e.beginPath(),e.arc(i+15+s[0]*15,a+28+s[1]*13,3.6,0,Math.PI*2),e.fill()}),e.restore()}function Y(e,t,r,i){for(var a=String(t).split(" "),o=[],l="",n=0;n<a.length;n++){var s=l?l+" "+a[n]:a[n];e.measureText(s).width<=r||!l?l=s:(o.push(l),l=a[n])}return l&&o.push(l),o.length>i?null:o.every(function(d){return e.measureText(d).width<=r})?o:null}function B(e,t,r){if(e.measureText(t).width<=r)return t;for(;t.length>1&&e.measureText(t+"...").width>r;)t=t.slice(0,-1);return t.replace(/ +$/,"")+"..."}function $(e){if(e.length===1)return e[0].name;var t=e.map(function(r){return O(r.name)});return t.slice(0,-1).join(", ")+" or "+t[t.length-1]}function K(e,t){var r=t.hosts.length>1;return q().then(function(){return Promise.all([D(e.logo)].concat(t.hosts.slice(0,3).map(function(i){return D(i.photo)})))}).then(function(i){var a=i[0],o=i.slice(1),l=document.createElement("canvas");l.width=L,l.height=u;var n=l.getContext("2d");n.fillStyle="#ffffff",n.fillRect(0,0,L,u),n.fillStyle="#1b1a4d",n.fillRect(0,0,h,u);var s=n.createRadialGradient(h/2,u/2+10,40,h/2,u/2+10,210);s.addColorStop(0,"#8a9bff"),s.addColorStop(1,"#5d5fe8"),n.save(),n.beginPath(),n.rect(0,0,h,u),n.clip(),n.beginPath(),n.arc(h/2,u/2+10,205,0,Math.PI*2),n.fillStyle=s,n.fill();var d=o.some(Boolean);if(!r&&o[0])S(n,o[0],t.hosts[0].name,h/2,u/2+10,190,0);else if(r&&d)for(var m=Math.min(t.hosts.length,3),N=m===2?118:96,X=m===2?150:120,y=0;y<m;y++)S(n,o[y],t.hosts[y].name,h/2+(y-(m-1)/2)*X,u/2+10,N,8);else if(a)n.fillStyle="#ffffff",n.beginPath(),n.arc(h/2,u/2+10,170,0,Math.PI*2),n.fill(),W(n,a,h/2-115,u/2+10-115,230,230);else if(r)for(var G=Math.min(t.hosts.length,3),M=0;M<G;M++)S(n,null,t.hosts[M].name,h/2+(M-(G-1)/2)*120,u/2+10,96,8);else S(n,null,t.hosts[0].name,h/2,u/2+10,150,0);n.restore(),_(n,h-78,u-84);var I=h+64,b=L-I-60;n.textAlign="left",n.textBaseline="alphabetic";for(var v=68,c=null;v>=44&&(n.font="800 "+v+"px "+p,c=Y(n,t.title,b,2),!c);)v-=4;c||(n.font="800 44px "+p,c=[B(n,t.title,b)],v=44);var U=Math.round(v*1.14),H=t.duration+" min with "+$(t.hosts),Z=e.base.replace(/^https?:[/][/]/,"")+"/"+e.handle+"/"+t.slug,x=c.length*U+34+46+30+40,P=Math.round((u-x)/2)+v;n.fillStyle="#121318",c.forEach(function(ee,te){n.fillText(ee,I,P+te*U)}),P+=(c.length-1)*U+34+40;var C=40;for(n.font="500 "+C+"px "+p;C>28&&n.measureText(H).width>b;)C-=2,n.font="500 "+C+"px "+p;return n.fillStyle="#23252c",n.fillText(B(n,H,b),I,P),P+=70,n.font="600 30px "+p,n.fillStyle="#8a8f9b",n.fillText(B(n,Z,b),I,P),l.toDataURL("image/jpeg",.9)})}var J=!1,j=0,k=null,F=[];function w(e){J||!e&&Date.now()-j<15e3||(J=!0,j=Date.now(),g("og").then(function(t){k=t;var r=t.events.filter(function(i){return i.key!==i.og_key});return r.reduce(function(i,a){return i.then(function(){return K(t,a).then(function(o){return g("og/"+a.id,{method:"PUT",body:{data:o,key:a.key}})}).then(function(o){a.og=o.url,a.og_key=a.key})})},Promise.resolve())}).catch(function(){}).then(function(){J=!1,F.forEach(function(t){t(k)})}))}function Q(e){return new Promise(function(t,r){var i=new FileReader;i.onload=function(){var a=new Image;a.onload=function(){var o=Math.min(a.width,a.height),l=Math.min(o,640),n=document.createElement("canvas");n.width=l,n.height=l,n.getContext("2d").drawImage(a,(a.width-o)/2,(a.height-o)/2,o,o,0,0,l,l),t(n.toDataURL("image/jpeg",.9))},a.onerror=function(){r(new Error("That image could not be opened. Try a JPG or PNG."))},a.src=i.result},i.onerror=function(){r(new Error("That file could not be read."))},i.readAsDataURL(e)})}function V(){var e=null,t=f("div",{style:"width:88px;height:88px;border-radius:50%;flex:none;overflow:hidden;display:grid;place-items:center;background:var(--lime);color:var(--lime-ink);font-weight:800;font-size:30px"}),r=f("input",{type:"file",accept:"image/png,image/jpeg,image/webp",style:"display:none"}),i=f("button",{class:"btn small",type:"button",text:"Upload photo"}),a=f("button",{class:"btn ghost small",type:"button",text:"Remove"}),o=f("div",{style:"margin-top:18px"});function l(){t.innerHTML="",e&&e.photo?t.appendChild(f("img",{src:e.photo,alt:"",style:"width:100%;height:100%;object-fit:cover"})):t.textContent=A(e&&e.name),i.textContent=e&&e.photo?"Replace photo":"Upload photo",a.style.display=e&&e.photo?"":"none"}function n(s){if(o.innerHTML="",!(!s||!s.events||!s.events.length)){var d=s.events.filter(function(N){return N.active})[0]||s.events[0];if(d.og){var m=s.base.replace(/^https?:[/][/]/,"")+"/"+s.handle+"/"+d.slug;o.appendChild(f("p",{class:"hint",style:"margin:0 0 8px",text:"When you share "+m+" in a text, email, Slack or LinkedIn, it shows this:"})),o.appendChild(f("img",{src:d.og,alt:"Link preview",style:"display:block;width:100%;max-width:560px;border-radius:12px;border:1px solid var(--line)"}))}}}return F.push(n),i.addEventListener("click",function(){r.click()}),r.addEventListener("change",function(){var s=r.files&&r.files[0];s&&(r.value="",i.disabled=!0,Q(s).then(function(d){return g("photo",{method:"POST",body:{data:d}})}).then(function(d){e.photo=d.url,l(),T("Photo saved. Updating your link previews..."),w(!0)}).catch(function(d){T(d.message,!0)}).then(function(){i.disabled=!1}))}),a.addEventListener("click",function(){g("photo",{method:"DELETE"}).then(function(){e.photo=null,l(),T("Photo removed"),w(!0)}).catch(function(s){T(s.message,!0)})}),g("me").then(function(s){e=s.member,l()}),k&&n(k),w(!0),f("section",{class:"panel",id:"og-photo-panel"},[f("div",{class:"panel-head"},[f("h2",{text:"Your photo"})]),f("div",{style:"display:flex;gap:18px;align-items:center;flex-wrap:wrap"},[t,f("div",{style:"flex:1;min-width:220px"},[f("div",{class:"row-actions",style:"margin:0"},[i,a,r]),f("p",{class:"hint",style:"margin:8px 0 0",text:"Shown on your booking pages and on the preview card when you share your link. A square photo with your face in the middle works best."})])]),o])}var E=document.getElementById("main");E&&(new MutationObserver(function(){var e=document.getElementById("p-handle");if(e&&!document.getElementById("og-photo-panel")){var t=e.closest("section")||e.closest(".panel"),r=V();t&&t.parentNode===E?t.insertAdjacentElement("afterend",r):E.appendChild(r)}}).observe(E,{childList:!0}),window.addEventListener("hashchange",function(){w(!1)}),setTimeout(function(){w(!0)},1200))})();`;

var og2_client_gen_default = String.raw`(function(){var M=1200,d=630,f=430,v='"Plus Jakarta Sans", "Helvetica Neue", Arial, sans-serif';function s(e,n,r){var a=document.createElement(e);for(var t in n||{}){var i=n[t];i==null||i===!1||(t==="class"?a.className=i:t==="text"?a.textContent=i:t.slice(0,2)==="on"?a.addEventListener(t.slice(2),i):a.setAttribute(t,i===!0?"":i))}return(r||[]).forEach(function(l){l!=null&&l!==!1&&a.appendChild(typeof l=="string"?document.createTextNode(l):l)}),a}function g(e,n){return n=n||{},fetch("/api/owner/"+e,{method:n.method||"GET",headers:n.body?{"content-type":"application/json"}:{},body:n.body?JSON.stringify(n.body):void 0}).then(function(r){return r.json().then(function(a){if(!r.ok)throw new Error(a.error||"Something went wrong");return a})})}function m(e,n){var r=s("div",{class:"toast"+(n?" bad":""),role:"status",text:e});document.body.appendChild(r),setTimeout(function(){r.remove()},2600)}function j(e){return String(e||"?").trim().split(" ").filter(Boolean).slice(0,2).map(function(n){return n[0]}).join("").toUpperCase()}function J(e){return String(e||"").split(" ")[0]}function D(e){return new Promise(function(n){if(!e)return n(null);var r=new Image;r.onload=function(){n(r)},r.onerror=function(){n(null)},r.src=e})}var A=null;function z(){return A||(A=document.fonts&&document.fonts.load?Promise.all([document.fonts.load('800 64px "Plus Jakarta Sans"'),document.fonts.load('500 38px "Plus Jakarta Sans"'),document.fonts.load('600 30px "Plus Jakarta Sans"')]).catch(function(){}):Promise.resolve()),A}function W(e,n,r,a,t,i){var l=Math.max(t/n.width,i/n.height),o=t/l,u=i/l;e.drawImage(n,(n.width-o)/2,(n.height-u)/2,o,u,r,a,t,i)}function Y(e,n,r,a,t,i){var l=Math.min(t/n.width,i/n.height),o=n.width*l,u=n.height*l;e.drawImage(n,r+(t-o)/2,a+(i-u)/2,o,u)}function T(e,n,r,a,t,i,l){e.save(),l&&(e.beginPath(),e.arc(a,t,i+l,0,Math.PI*2),e.fillStyle="#1b1a4d",e.fill()),e.beginPath(),e.arc(a,t,i,0,Math.PI*2),e.closePath(),e.clip(),n?W(e,n,a-i,t-i,i*2,i*2):(e.fillStyle="#d4f75a",e.fillRect(a-i,t-i,i*2,i*2),e.fillStyle="#1a2300",e.font="800 "+Math.round(i*.72)+"px "+v,e.textAlign="center",e.textBaseline="middle",e.fillText(j(r),a,t+i*.04)),e.restore()}function $(e,n,r){e.save(),e.beginPath(),e.arc(n,r,58,0,Math.PI*2),e.fillStyle="#fdf5e4",e.fill(),e.lineWidth=6,e.strokeStyle="#16171c",e.lineJoin="round",e.lineCap="round";var a=n-30,t=r-26,i=60,l=54,o=9;e.beginPath(),e.moveTo(a+o,t),e.arcTo(a+i,t,a+i,t+l,o),e.arcTo(a+i,t+l,a,t+l,o),e.arcTo(a,t+l,a,t,o),e.arcTo(a,t,a+i,t,o),e.closePath(),e.stroke(),e.beginPath(),e.moveTo(a,t+15),e.lineTo(a+i,t+15),e.moveTo(a+16,t-9),e.lineTo(a+16,t+5),e.moveTo(a+i-16,t-9),e.lineTo(a+i-16,t+5),e.stroke(),e.fillStyle="#16171c",[[0,0],[1,0],[2,0],[0,1],[1,1]].forEach(function(u){e.beginPath(),e.arc(a+15+u[0]*15,t+28+u[1]*13,3.6,0,Math.PI*2),e.fill()}),e.restore()}function K(e,n,r,a){for(var t=String(n).split(" "),i=[],l="",o=0;o<t.length;o++){var u=l?l+" "+t[o]:t[o];e.measureText(u).width<=r||!l?l=u:(i.push(l),l=t[o])}return l&&i.push(l),i.length>a?null:i.every(function(w){return e.measureText(w).width<=r})?i:null}function R(e,n,r){if(e.measureText(n).width<=r)return n;for(;n.length>1&&e.measureText(n+"...").width>r;)n=n.slice(0,-1);return n.replace(/ +$/,"")+"..."}function Q(e){if(e.length===1)return e[0].name;var n=e.map(function(r){return J(r.name)});return n.slice(0,-1).join(", ")+" or "+n[n.length-1]}function V(e,n){var r=n.hosts.length>1;return z().then(function(){return Promise.all([D(e.logo)].concat(n.hosts.slice(0,3).map(function(a){return D(a.photo)})))}).then(function(a){var t=a[0],i=a.slice(1),l=document.createElement("canvas");l.width=M,l.height=d;var o=l.getContext("2d");o.fillStyle="#ffffff",o.fillRect(0,0,M,d),o.fillStyle="#1b1a4d",o.fillRect(0,0,f,d);var u=o.createRadialGradient(f/2,d/2+10,40,f/2,d/2+10,210);u.addColorStop(0,"#8a9bff"),u.addColorStop(1,"#5d5fe8"),o.save(),o.beginPath(),o.rect(0,0,f,d),o.clip(),o.beginPath(),o.arc(f/2,d/2+10,205,0,Math.PI*2),o.fillStyle=u,o.fill();var w=i.some(Boolean);if(!r&&i[0])T(o,i[0],n.hosts[0].name,f/2,d/2+10,190,0);else if(r&&w)for(var p=Math.min(n.hosts.length,3),k=p===2?118:96,B=p===2?150:120,h=0;h<p;h++)T(o,i[h],n.hosts[h].name,f/2+(h-(p-1)/2)*B,d/2+10,k,8);else if(t)o.fillStyle="#ffffff",o.beginPath(),o.arc(f/2,d/2+10,170,0,Math.PI*2),o.fill(),Y(o,t,f/2-115,d/2+10-115,230,230);else if(r)for(var _=Math.min(n.hosts.length,3),L=0;L<_;L++)T(o,null,n.hosts[L].name,f/2+(L-(_-1)/2)*120,d/2+10,96,8);else T(o,null,n.hosts[0].name,f/2,d/2+10,150,0);o.restore(),$(o,f-78,d-84);var C=f+64,E=M-C-60;o.textAlign="left",o.textBaseline="alphabetic";for(var y=68,c=null;y>=44&&(o.font="800 "+y+"px "+v,c=K(o,n.headline||n.title,E,2),!c);)y-=4;c||(o.font="800 44px "+v,c=[R(o,n.headline||n.title,E)],y=44);var N=Math.round(y*1.14),q=n.duration+" min with "+Q(n.hosts),ne=e.base.replace(/^https?:[/][/]/,"")+"/"+e.handle+"/"+n.slug,ae=c.length*N+34+46+30+40,P=Math.round((d-ae)/2)+y;o.fillStyle="#121318",c.forEach(function(oe,ie){o.fillText(oe,C,P+ie*N)}),P+=(c.length-1)*N+34+40;var I=40;for(o.font="500 "+I+"px "+v;I>28&&o.measureText(q).width>E;)I-=2,o.font="500 "+I+"px "+v;return o.fillStyle="#23252c",o.fillText(R(o,q,E),C,P),P+=70,o.font="600 30px "+v,o.fillStyle="#8a8f9b",o.fillText(R(o,ne,E),C,P),l.toDataURL("image/jpeg",.9)})}var U=!1,F=0,x=null,G=[];function b(e){U||!e&&Date.now()-F<15e3||(U=!0,F=Date.now(),g("og").then(function(n){x=n;var r=n.events.filter(function(a){return a.key!==a.og_key});return r.reduce(function(a,t){return a.then(function(){return V(n,t).then(function(i){return g("og/"+t.id,{method:"PUT",body:{data:i,key:t.key}})}).then(function(i){t.og=i.url,t.og_key=t.key})})},Promise.resolve())}).catch(function(){}).then(function(){U=!1,G.forEach(function(n){n(x)})}))}function X(e){return new Promise(function(n,r){var a=new FileReader;a.onload=function(){var t=new Image;t.onload=function(){var i=Math.min(t.width,t.height),l=Math.min(i,640),o=document.createElement("canvas");o.width=l,o.height=l,o.getContext("2d").drawImage(t,(t.width-i)/2,(t.height-i)/2,i,i,0,0,l,l),i<400&&m("This photo is small ("+i+" px). 640 x 640 px or bigger looks sharper.",!0),n(o.toDataURL("image/jpeg",.9))},t.onerror=function(){r(new Error("That image could not be opened. Try a JPG or PNG."))},t.src=a.result},a.onerror=function(){r(new Error("That file could not be read."))},a.readAsDataURL(e)})}function Z(){var e=null,n=s("div",{style:"width:88px;height:88px;border-radius:50%;flex:none;overflow:hidden;display:grid;place-items:center;background:var(--lime);color:var(--lime-ink);font-weight:800;font-size:30px"}),r=s("input",{type:"file",accept:"image/png,image/jpeg,image/webp",style:"display:none"}),a=s("button",{class:"btn small",type:"button",text:"Upload photo"}),t=s("button",{class:"btn ghost small",type:"button",text:"Remove"});function i(){n.innerHTML="",e&&e.photo?n.appendChild(s("img",{src:e.photo,alt:"",style:"width:100%;height:100%;object-fit:cover"})):n.textContent=j(e&&e.name),a.textContent=e&&e.photo?"Replace photo":"Upload photo",t.style.display=e&&e.photo?"":"none"}return a.addEventListener("click",function(){r.click()}),r.addEventListener("change",function(){var l=r.files&&r.files[0];l&&(r.value="",a.disabled=!0,X(l).then(function(o){return g("photo",{method:"POST",body:{data:o}})}).then(function(o){e.photo=o.url,i(),m("Photo saved. Updating your link previews..."),b(!0)}).catch(function(o){m(o.message,!0)}).then(function(){a.disabled=!1}))}),t.addEventListener("click",function(){g("photo",{method:"DELETE"}).then(function(){e.photo=null,i(),m("Photo removed"),b(!0)}).catch(function(l){m(l.message,!0)})}),g("me").then(function(l){e=l.member,i()}),b(!0),s("section",{class:"panel",id:"og-photo-panel"},[s("div",{class:"panel-head"},[s("h2",{text:"Your photo"})]),s("div",{style:"display:flex;gap:18px;align-items:center;flex-wrap:wrap"},[n,s("div",{style:"flex:1;min-width:220px"},[s("div",{class:"row-actions",style:"margin:0"},[a,t,r]),s("p",{class:"hint",style:"margin:8px 0 0",text:"Shown on your booking pages and on the preview card when you share your link. Best size: a square photo, at least 640 x 640 px, with your face in the middle."})])])])}var ee=[[15,"15 min"],[30,"30 min"],[60,"1 hour"]];function H(e,n){var r=s("div",{class:"og-len"});function a(t){r.querySelectorAll("button").forEach(function(i){i.setAttribute("aria-pressed",+i.getAttribute("data-v")==+t?"true":"false")})}return ee.forEach(function(t){r.appendChild(s("button",{type:"button","data-v":t[0],text:t[1],onclick:function(){a(t[0]),n(t[0])}}))}),a(e),r.paint=a,r}function te(){var e=s("div"),n={};function r(a){!a||!a.events||a.events.forEach(function(t){var i=n[t.id];if(i){i.img.src=t.og||"",i.img.style.display=t.og?"":"none";return}var l=a.base.replace(/^https?:[/][/]/,"")+"/"+a.handle+"/"+t.slug,o=s("input",{type:"text",maxlength:"90",value:t.headline||"",placeholder:t.title}),u=t.duration,w=s("img",{alt:"Link preview for "+t.title,src:t.og||"",style:"display:"+(t.og?"":"none")+";width:100%;max-width:520px;border-radius:12px;border:1px solid var(--line);margin-top:12px"}),p=s("button",{class:"btn small",type:"button",text:"Save"});function k(){p.disabled=!0,g("og/settings/"+t.id,{method:"PUT",body:{headline:o.value,duration_min:u}}).then(function(){m("Saved. Updating the preview..."),b(!0)}).catch(function(h){m(h.message,!0)}).then(function(){p.disabled=!1})}p.addEventListener("click",k),o.addEventListener("keydown",function(h){h.key==="Enter"&&k()});var B=H(u,function(h){u=h,k()});n[t.id]={img:w},e.appendChild(s("div",{class:"og-row"},[s("div",{class:"og-top"},[s("b",{text:t.title+(t.active?"":" (off)")}),s("span",{class:"hint",text:l+" - "+t.hosts.map(function(h){return J(h.name)}).join(" or ")})]),s("label",{class:"og-lab",text:"Headline on the preview"}),s("div",{class:"og-head"},[o,p]),s("label",{class:"og-lab",text:"Length"}),B,w]))})}return G.push(r),x&&r(x),s("section",{class:"panel",id:"og-preview-panel"},[s("div",{class:"panel-head"},[s("h2",{text:"Link preview"})]),s("p",{class:"hint",style:"margin-top:0",text:"What people see when you share a booking link in a text, email, Slack or LinkedIn. Write your own headline, for example: Talk about your next campaign. Left empty, it uses the meeting name."}),e])}var O=s("style");O.textContent=".og-row{padding:16px 0;border-top:1px solid var(--line)}.og-row:first-child{border-top:0;padding-top:4px}.og-top{display:flex;flex-wrap:wrap;gap:4px 12px;align-items:baseline;margin-bottom:8px}.og-top .hint{margin:0}.og-lab{display:block;font-size:13px;color:var(--muted);margin:12px 0 6px}.og-head{display:flex;gap:8px}.og-head input{flex:1;min-width:0}.og-len{display:flex;gap:8px;flex-wrap:wrap}.og-len button{font:600 14px var(--sans);color:var(--text);background:var(--panel2);border:1px solid var(--line);border-radius:999px;padding:8px 14px;cursor:pointer}.og-len button[aria-pressed=true]{background:var(--lime);border-color:var(--lime);color:var(--lime-ink)}",document.head.appendChild(O);var S=document.getElementById("main");S&&(new MutationObserver(function(){var e=document.getElementById("p-handle");if(e&&!document.getElementById("og-photo-panel")){var n=e.closest("section")||e.closest(".panel"),r=Z();n&&n.parentNode===S?n.insertAdjacentElement("afterend",r):S.appendChild(r),r.insertAdjacentElement("afterend",te())}var a=document.getElementById("duration_min");if(a&&!a.getAttribute("data-og-len")){a.setAttribute("data-og-len","1");var t=H(a.value,function(i){a.value=i,a.dispatchEvent(new Event("input",{bubbles:!0}))});t.style.marginTop="8px",a.addEventListener("input",function(){t.paint(a.value)}),a.insertAdjacentElement("afterend",t)}}).observe(S,{childList:!0,subtree:!0}),window.addEventListener("hashchange",function(){b(!1)}),setTimeout(function(){b(!0)},1200))})();`;

var snav_client_gen_default = String.raw`(function(){var o=[{id:"profile",label:"Profile",title:"Profile",panels:["Profile","Your photo","Workspace look"],icon:'<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0116 0"/>'},{id:"branding",label:"Branding",title:"Branding",panels:["Company logo","Booking page look","Link preview"],icon:'<path d="M12 3a9 9 0 100 18c1.1 0 1.6-.9 1.2-1.8-.4-1 .2-2.2 1.4-2.2H17a4 4 0 004-4c0-5.5-4-10-9-10z"/><circle cx="7.5" cy="11" r="1.2"/><circle cx="10" cy="7" r="1.2"/><circle cx="15" cy="7.5" r="1.2"/>'},{id:"email",label:"Email",title:"Email and codes",panels:["Booking protection","Email"],icon:'<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/>'},{id:"account",label:"Account",title:"Account",panels:["Account"],icon:'<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 018 0v3"/>'},{id:"billing",label:"Billing",title:"Billing",panels:["Billing"],icon:'<rect x="3" y="6" width="18" height="13" rx="2"/><path d="M3 10h18"/>'}],b={};o.forEach(function(e){e.panels.forEach(function(a){b[a]=e.id})});var g=document.createElement("style");g.textContent=".snav-sec{margin:14px 12px 4px;font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--dim,var(--muted));font-weight:700}.stabs{display:none;gap:6px;overflow-x:auto;margin:0 0 16px;padding-bottom:2px;scrollbar-width:none}.stabs::-webkit-scrollbar{display:none}.stabs a{flex:none;font:600 14px var(--sans);color:var(--text);background:var(--panel2);border:1px solid var(--line);border-radius:999px;padding:8px 14px;text-decoration:none}.stabs a[aria-current=page]{background:var(--lime);border-color:var(--lime);color:var(--lime-ink)}@media(max-width:860px){.stabs{display:flex}}",document.head.appendChild(g);function A(){var e=location.hash.replace("#","");if(e.split("?")[0]!=="settings")return null;var a=/[?&]tab=([a-z]+)/.exec(e),l=a?a[1]:"profile";return o.filter(function(i){return i.id===l})[0]||o[0]}var d=document.querySelector(".snav");if(d){var u=document.createElement("div");u.className="snav-sec",u.textContent="Settings",d.appendChild(u),o.forEach(function(e){var a=document.createElement("a");a.href="#settings?tab="+e.id,a.setAttribute("data-stab",e.id),a.innerHTML='<svg viewBox="0 0 24 24">'+e.icon+"</svg>",a.appendChild(document.createTextNode(e.label)),d.appendChild(a)})}var r=document.getElementById("main"),p=!1;function f(){var e=A();if(document.querySelectorAll("[data-stab]").forEach(function(t){t.setAttribute("aria-current",e&&t.getAttribute("data-stab")===e.id?"page":"false")}),!(!e||!r)){p=!0,document.querySelectorAll('.snav [data-tab="settings"]').forEach(function(t){t.setAttribute("aria-current","false")});var a=r.querySelector(".page-head h1");a&&a.textContent!==e.title&&(a.textContent=e.title);var l=r.querySelector(".page-head .crumb b");l&&l.textContent!=="Settings"&&(l.textContent="Settings");for(var i=r.children,v=0;v<i.length;v++){var h=i[v];if(h.classList.contains("panel")){var x=h.querySelector("h2"),S=b[x?x.textContent.trim():""]||"profile";h.style.display=S===e.id?"":"none"}}for(var m=[],c=0;c<i.length;c++)i[c].classList.contains("panel")&&i[c].style.display!=="none"&&m.push(i[c]);var y=function(t){var n=t.querySelector("h2"),w=e.panels.indexOf(n?n.textContent.trim():"");return w<0?99:w},E=m.slice().sort(function(t,n){return y(t)-y(n)});E.some(function(t,n){return t!==m[n]})&&E.forEach(function(t){r.appendChild(t)});var C=r.querySelector(".page-head");if(C&&!r.querySelector(".stabs")){var s=document.createElement("nav");s.className="stabs",s.setAttribute("aria-label","Settings sections"),o.forEach(function(t){var n=document.createElement("a");n.href="#settings?tab="+t.id,n.setAttribute("data-stab",t.id),n.textContent=t.label,n.setAttribute("aria-current",t.id===e.id?"page":"false"),s.appendChild(n)}),C.insertAdjacentElement("afterend",s)}p=!1}}r&&new MutationObserver(function(){p||f()}).observe(r,{childList:!0}),window.addEventListener("hashchange",function(){setTimeout(f,0)}),f()})();`;

// src/pages.js
var FONTS = '<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@500;600&display=swap" rel="stylesheet">';
var BARS = '<path d="M9 2h12l-6 7H3z" fill="#d4f75a"/><path d="M15 11.5h12l-6 7H9z" fill="#d4f75a"/><path d="M26 2h12l-6 7H20z" fill="#d4f75a" opacity=".55"/>';
var LOGO_SVG = `<svg viewBox="0 0 40 20" aria-hidden="true">${BARS}</svg>`;
var LOGO = `<a class="logo" href="/">${LOGO_SVG}<span>bookvyo</span></a>`;
var ICON_SVG = '<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#d4f75a"/><path fill="#13170d" d="M8 9h9l-4.5 6h-9zM12.5 17h9L17 23H8z"/><path fill="#3b461c" d="M20 9h9l-4.5 6h-9z"/></svg>';
var BOOKVYO_ICON_FILES = new Map([
  ["/favicon.ico", "AAABAAMAEBAAAAAAIAAoBAAANgAAACAgAAAAACAAKBAAAF4EAAAwMAAAAAAgACgkAACGFAAAKAAAABAAAAAgAAAAAQAgAAAAAAAABAAAxA4AAMQOAAAAAAAAAAAAAAAAAABZ+NJKXPvb1Vv41v5a9tP+WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvbT/lv41v5c+9vVWfjSSgAAAABa9NFJXPza/F3/2/9a9tP+WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a9tP+Xf/b/1z82vxa9NFJWvbT213+3P9Z9dL8WvfV/1r20/9Z9dL/WfXS/1n10v9Z9dL/WvbU/1r31P9a99T/WvfU/1n10vxd/tz/WvbT21v51v9a9tP+WvjV/1n20v9c/Nj/Xv/e/13/3P9d/93/Xv/e/1r31P9a9tP/WvfU/1r31P9a99T/WvbT/lv51v9a9tP+WvfU/1r20/9b+Nj/Lnhm/x1GO/8iVUj/H0xB/yhkVf9a9tT/WvjV/1r20/9a99T/WvfU/1r31P9a9tP+WvfU/1r31P9Z9dL/Xfzc/0nFqv8KDAn/CQoI/wsTD/8GAwL/MX5s/2H/5v9Z9NH/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvbT/1jxz/9g/+P/PqSN/wYCAf8JCgj/CAkH/wIAAP87nIb/Xfzd/1ny0P9a99T/WvfU/1r31P9a99T/WfXS/13/2/9e/97/Xf/b/2D/4/8+pIz/MYBt/zeQe/81i3f/PJ6H/13+3P9d/9v/WvXT/1r31P9a99T/W/nX/1XoyP8jV0r/IE1C/yJUR/8dRDr/OpmD/2H/5f8yhnL/MoNw/zKEcf8pa1v/O5+I/17/3v9Z9NL/WvfU/1n00v9e/97/OJV//wQAAP8LEQ7/Cg8M/wcGBf9FuJ//RLme/xIpIv8ZPzX/GkA2/xk9M/9Hwqb/X//h/1n00f9a99T/WfXS/2D/4/8scGD/BQAA/wkNCv8GAwL/CQ0K/1HbvP83lH7/FDAo/xk+NP8XNi3/GT40/0/WuP9c/Nn/WvbT/lr20/9b+df/V+3M/zSIdP8zhnP/NYp2/zB8av9Ds5r/WvfU/zudh/87nof/PKGK/ziWgP9HwKX/XPvZ/lv51v9a9tP+WvbT/1v41f9g/+P/YP/i/2D/4v9h/+X/Xf/c/1r31P9f/+D/X//g/1//3/9f/+H/XP/a/lr41f9a9tPbXf7c/1n10/xa9tT/WfPR/1nz0f9Z89H/WfPQ/1n10v9a99T/WfTR/1n00f9Z9NL/WPLQ/Fz92v9a9tPbWvTRSVz82vxd/9v/WvbT/lr31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvbT/l3/2/9c/Nr8WvTRSQAAAABZ+NJKXPvb1Vv41v5a9tP+WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvbT/lv41v5c+9vVWfjSSgAAAAAoAAAAIAAAAEAAAAABACAAAAAAAAAQAADEDgAAxA4AAAAAAAAAAAAAAAAAAH///wIAAAAAWPPSF1372Ylc/NrXWvfV/lr31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31f5c/NrXXfvZiVjz0hcAAAAAf///AgAAAAB///8CAAAAAFf000Zc+9nhX//g/1z92f9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1z92f9f/+D/XPvZ4Vf000YAAAAAf///AgAAAABb99FDX//h/1z92v9a9dP8WvbT/lr31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvbT/lr10/xc/dr/X//h/1v30UMAAAAAVfLOFVr51eVd+9r+WvbT/Fr31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r20/xd+9r+WvnV5VXyzhVZ9dSJX//h/1r20vxa99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r20vxf/+H/WfXUiVr21N5c/Nn+WffU/Vr31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WffU/Vz82f5a9tTeWvjV/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9Z9dL/WfTS/1n00v9Z9NL/WfTS/1n00v9Z9NL/WfTS/1n00v9a9tP/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r41f9a9tT+WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/17/3v9e/9//Xv/e/17/3v9e/97/Xv/e/17/3v9e/97/Xv/f/1v51v9a9tP/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvbU/lr31P9a99T/WvfU/1r31P9a99T/WvfU/1r41P9Z9dL/R76j/0a9ov9GvqP/Rr6j/0a+o/9GvqP/Rr6j/0e+o/9Fup//VuzK/1v52P9a9tP/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WfTS/1793v8wfGr/BAAA/wsRDv8JDQr/Cg0K/woNCv8KDQr/ChAN/wYBAP8nYFL/Xv7f/1n10v9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a9tT/WvfU/17/3v8iVEf/CQwJ/w8dGP8OGRX/DhkV/w4ZFf8OGRX/DxwX/wcGBP84loD/YP/j/1nz0P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a9dL/XPvZ/1Tlx/8TKCH/CxIP/w4ZFf8NFxP/DRcT/w0XE/8NGBT/DRcT/wwTD/9KyKz/Xv/e/1n00f9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r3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1P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WffU/Vz82f5a9tTeWfXUiV//4f9a9tL8WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a9tL8X//h/1n11IlV8s4VWvnV5V372v5a9tP8WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvbT/F372v5a+dXlVfLOFQAAAABb99FDX//h/1z92v9a9dP8WvbT/lr31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvbT/lr10/xc/dr/X//h/1v30UMAAAAAf///AgAAAABX9NNGXPvZ4V//4P9c/dn/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9c/dn/X//g/1z72eFX9NNGAAAAAH///wIAAAAAf///AgAAAABY89IXXfvZiVz82tda99X+WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfV/lz82tdd+9mJWPPSFwAAAAB///8CAAAAACgAAAAwAAAAYAAAAAEAIAAAAAAAACQAAMQOAADEDgAAAAAAAAAAAAAAAAAAAAAAAAAAAAB///8CAAAAAAAAAABc9NMvXPnZlVz72M1a9tP7WvjV/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvjV/1r20/tc+9jNXPnZlVz00y8AAAAAAAAAAH///wIAAAAAAAAAAAAAAAAAAAAAAAAAAFX//wMAAAAAW/TMGVz72Ztc+dj1X//g/13/2v9a+NX/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r41f9d/9r/X//g/1z52PVc+9mbW/TMGQAAAABV//8DAAAAAAAAAAAAAAAAVf//AwAAAABW9c41XPvb52H/5P9b+NX/WvbT/Fn21P1a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9Z9tT9WvbT/Fv41f9h/+T/XPvb51b1zjUAAAAAVf//AwAAAAB///8CAAAAAFn1zzZd+9ruXf7c/1n20/pa9tT+WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r21P5Z9tP6Xf7c/1372u5Z9c82AAAAAH///wJ///8CWPPSF1v51+pe/tz/WvXS/Fr31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvXS/F7+3P9b+dfqWPPSF3///wIAAAAAWfbSnGH/5f9Z9tP6WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1n20/ph/+X/WfbSnAAAAABW89AsWvnX91v51v1a99T+WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P5b+db9WvnX91bz0Cxa+NWYX//g/1r20/xa99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a9tP8X//g/1r41ZhZ9dPSXf/b/ln20/1a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9Z9tP9Xf/b/ln109Ja9tP7WvjV/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvjV/1r20/ta+NX/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r41f9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a9tT/WfXS/1n10v9Z9dL/WfXS/1n10v9Z9dL/WfXS/1n10v9Z9dL/WfXS/1n10v9Z9dL/WfXS/1r21P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1n20v9c/Nj/Xv/e/13/3P9d/93/Xf/d/13/3f9d/93/Xf/d/13/3f9d/93/Xf/d/13/3f9d/93/Xv/e/1r31P9a9tP/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvbT/1v42P8ueGb/HUY7/yJUR/8hUET/IVBE/yFQRP8hUET/IVBE/yFQRP8hUET/IVBE/yFSRf8fTEH/KGRV/1r21P9a+NX/WvbT/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WfXS/1383P9Jxar/Cg0K/wgJB/8JDAr/CQsJ/wkLCf8JCwn/CQsJ/wkLCf8JCwn/CQsJ/wkLCf8KDQr/BQAA/y96aP9f/+L/WfPQ/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1n00f9g/+X/PqWN/wkLCP8PHRj/DhoV/w4aFf8OGhX/DhoV/w4aFf8OGhX/DhoV/w4aFf8OGhb/DhoW/wkLCP9Br5f/X//h/1nz0P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9Z9NH/X//h/yptXP8HBgX/DxwX/w0XE/8NFxP/DRcT/w0XE/8NFxP/DRcT/w0XE/8NFxP/DRkU/wwTEP8QIBr/Udy+/1z82v9Z9NL/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a9tP/W/fV/1ny0/8aOzL/Cg0K/w4aFv8NFxP/DRcT/w0XE/8NFxP/DRcT/w0XE/8NFxP/DRcT/w4bFv8JCwn/HUY7/1v42P9a9tT/WvbT/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WfTR/1393f9O0rX/DhkU/wwVEv8NGBT/DRcT/w0XE/8NFxP/DRcT/w0XE/8NFxP/DRcT/w0XE/8OGxf/BwYE/y95aP9g/+P/WfPQ/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1jz0P9f/+L/PaKL/wgIBv8OGhb/DRcT/w0XE/8NFxP/DRcT/w0XE/8NFxP/DRcT/w0XE/8NFxP/DhkV/wkLCP9Br5f/X//h/1nz0P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9Z9NH/X//h/yptXP8HBgX/EB8a/w4bFv8OGxb/DhsW/w4bFv8OGxb/DhsW/w4bFv8OGxb/Dx0Y/w0XE/8SIx3/UuDC/17/3f9Z9NL/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a9tP/W/fV/1ny0/8aPDL/BAAA/wgIBv8HBgT/BwYE/wcGBP8HBgT/BwYE/wcGBP8HBgT/BwYE/wgKB/8DAAD/FzUs/1fszf9a+Nb/WvbT/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WfTS/1393P9O07b/MX9s/zSJdf8zh3P/NId0/zOHc/8zh3P/M4dz/zOHc/8zh3P/M4dz/zOHc/81inb/MHxq/0zOsP9c+9r/WvXT/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9Z9dL/WfXS/1n10v9Z9dL/WfXS/1n10v9Z9dL/WfXS/1n10v9Z9dL/WfXT/1nz0P9b+tf/YP/j/2D/4v9g/+L/YP/j/2D/4/9f/+H/X//h/1//4f9f/+H/X//h/1//4f9f/+H/YP/j/1v61/9Z9dL/WfbT/1n10/9Z9dL/WvbT/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvbT/1r41f9e/9//Xf/c/13/3f9d/93/Xf/d/13/3f9d/93/Xf/d/13/3f9d/93/Xf/d/13/3f9d/93/WvbT/1jyz/9Z9NH/WPPQ/1n00v9c/dn/W/vX/1v72P9b+9j/W/vY/1v72P9b+9j/W/vX/1z+2v9d/9v/Xf/b/13/2/9d/9z/W/rW/1r20/9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9Z9dL/Xv7d/zyhif8cQTf/IlVI/yFQRP8hUEX/IVBE/yFQRP8hUET/IVBE/yFQRP8hUET/IVFF/yFRRf8gTkL/UNm7/1392/9Y89D/Xf7b/0Kzmf8oZ1j/LXdl/yxzYv8sc2L/LHNi/yxzYv8sc2L/LHNi/yxzYv8sc2L/LHRi/yx0Yv8rcWD/UuDA/1z82v9Z9dL/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a9tP/W/nX/1bnyv8WLyf/BgEA/woOC/8JCwj/CQsJ/wkLCf8JCwn/CQsJ/wkLCf8JCwn/CQsJ/wkNCv8GAQH/Hkc8/1v42P9a9tP/W/jW/1fszP8iWUv/FjUs/xo/Nf8ZPDP/GTwz/xk8M/8ZPDP/GTwz/xk8M/8ZPDP/GTwz/xk+NP8WNSz/KWxc/1v51/9a99T/WvbT/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WfTS/17/3/9O1bj/DxsW/w0YFP8OGxb/DhoV/w4aFf8OGhX/DhoV/w4aFf8OGhX/DhoV/w4aFf8PHRj/BwYE/y96aP9g/+P/WPHO/17/3f9R3b3/HUk+/xxHPP8dST7/HUg9/x1IPf8dSD3/HUg9/x1IPf8dSD3/HUg9/x1IPf8eSz//Fzgv/zeUfv9f/+D/WfTR/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1jz0P9f/+L/PaKL/wgIBv8OGhb/DRcT/w0XE/8NFxP/DRcT/w0XE/8NFxP/DRcT/w0XE/8NFxP/DhkV/wkLCP9Br5f/X//i/1fwzf9f/+D/Q7Sa/xg6Mf8dST3/HEY7/xxGO/8cRjv/HEY7/xxGO/8cRjv/HEY7/xxGO/8cRjv/HUg9/xg8Mv9Gv6P/Xv/f/1n00f9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9Z9NH/X//h/yptXP8HBgX/DxwX/w0XE/8NFxP/DRcT/w0XE/8NFxP/DRcT/w0XE/8NFxP/DRkU/wwTEP8QIBr/Udy+/1382/9Y8tD/Xv/e/zOJdf8XOS//HUo+/xxGO/8cRjv/HEY7/xxGO/8cRjv/HEY7/xxGO/8cRjv/HEc8/xtDOP8eTUH/U+LD/1z82f9Z9dL/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a9tP/W/fV/1ny0/8aOzL/Cg0K/w4aFv8NFxP/DRcT/w0XE/8NFxP/DRcT/w0XE/8NFxP/DRcT/w4bFv8JCwn/HUY7/1v52P9a9dP/WvfV/1r00/8mY1T/GT40/x1JPf8cRjv/HEY7/xxGO/8cRjv/HEY7/xxGO/8cRjv/HEY7/x1JPv8ZPTP/KWtb/1v61/9a99T/WvbT/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WfTR/1393f9O0rX/DhkU/wwVEv8NGBT/DRcT/w0XE/8NFxP/DRcT/w0XE/8NFxP/DRcT/w0XE/8OGxf/BwYE/y95aP9g/+P/WPHO/1392/9Q27z/HEc8/xxEOv8cRzz/HEY7/xxGO/8cRjv/HEY7/xxGO/8cRjv/HEY7/xxGO/8dST7/Fzgv/zeUfv9f/+D/WfTR/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1jz0P9f/+L/PaKL/wgIBv8PHRj/DhsW/w4bFv8OGxb/DhsW/w4bFv8OGxb/DhsW/w4bFv8OGxf/Dx0Y/woOC/9Ds5r/Yf/l/1fwzv9f/+D/Q7Sa/xg6MP8eSj//HUk+/x1JPv8dST7/HUk+/x1JPv8dST7/HUk+/x1JPv8dST7/Hks//xk/Nf9Hwqb/X//h/1n00f9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9Z9NH/X//h/yttXf8EAAD/CAkH/wcGBf8HBgT/BwYE/wcGBP8HBgT/BwYE/wcGBP8HBgT/CAgG/wYCAf8KDwv/S8yw/1z82v9Y8tD/Xv/e/zSKdv8UMCj/GDsx/xc5MP8XOS//Fzkv/xc5L/8XOS//Fzkv/xc5L/8XOS//GDox/xc2Lf8aPzX/TtW4/1z82f9Z9dP/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a9tP/W/nX/1ftzP80iHT/NIdz/zSHdP80h3T/NId0/zSHdP80h3T/NId0/zSHdP80h3T/M4dz/zWKdv8wfWv/QrGX/1382/9Z9NL/W/nX/1fwzf87n4j/O56H/zufiP87n4j/O5+I/zufiP87n4j/O5+I/zufiP87n4j/O56H/zyhiv84loD/Rr+k/1z82f9Z9tP/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvbT/1v41f9g/+P/YP/i/2D/4v9g/+P/YP/j/2D/4/9g/+P/YP/j/2D/4/9g/+P/YP/j/2D/4v9h/+T/Xf/c/1r20/9a99T/WvbT/1r41f9f/+D/X//g/1//3/9f/+D/X//g/1//4P9f/+D/X//g/1//4P9f/+D/X//g/1//3/9f/+H/Xf/b/1r20/9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r20/9Z89H/WfPR/1nz0f9Z89H/WfPR/1nz0f9Z89H/WfPR/1nz0f9Z89H/WfPR/1nz0f9Z89D/WfXS/1r31P9a99T/WvfU/1r20/9Z9NH/WfTR/1n00f9Z9NH/WfTR/1n00f9Z9NH/WfTR/1n00f9Z9NH/WfTR/1n00f9Z9NH/WfXT/1r31P9a99T/WvfU/1r31P9a+NX/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r41f9a9tP7WvjV/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvjV/1r20/tZ9dPSXf/b/ln20/1a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9Z9tP9Xf/b/ln109Ja+NWYX//g/1r20/xa99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a9tP8X//g/1r41ZhW89AsWvnX91v51v1a99T+WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P5b+db9WvnX91bz0CwAAAAAWfbSnGH/5f9Z9tP6WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1n20/ph/+X/WfbSnAAAAAB///8CWPPSF1v51+pe/tz/WvXS/Fr31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvXS/F7+3P9b+dfqWPPSF3///wJ///8CAAAAAFn1zzZd+9ruXf7c/1n20/pa9tT+WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r21P5Z9tP6Xf7c/1372u5Z9c82AAAAAH///wIAAAAAVf//AwAAAABW9c41XPvb52H/5P9b+NX/WvbT/Fn21P1a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9Z9tT9WvbT/Fv41f9h/+T/XPvb51b1zjUAAAAAVf//AwAAAAAAAAAAAAAAAFX//wMAAAAAW/TMGVz72Ztc+dj1X//g/13/2v9a+NX/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r41f9d/9r/X//g/1z52PVc+9mbW/TMGQAAAABV//8DAAAAAAAAAAAAAAAAAAAAAAAAAAB///8CAAAAAAAAAABc9NMvXPnZlVz72M1a9tP7WvjV/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvfU/1r31P9a99T/WvjV/1r20/tc+9jNXPnZlVz00y8AAAAAAAAAAH///wIAAAAAAAAAAAAAAAA="],
  ["/apple-touch-icon.png", "iVBORw0KGgoAAAANSUhEUgAAALQAAAC0CAMAAAAKE/YAAAABIFBMVEXl/2Dj/2Di/1/h/1/g/1/f/1/e/17d/17d/13c/13f/l7d/V3b/V3Z/FzX+VvY+FvV+FrV91vU91rU9lrT9lrT9lnT9VrS9VnT9FrS9FnR9FnR81nQ81nQ81jT8lnM7Fe/3VG821C31k610k6syEqjvkaeuUWatEOWrkGLoj2Inzt/lTh1iTN0hzRzhzRpey9cbSpUYyZRXyZGUiFEUCFDTyE+Sh0+SR09SR08Rx08Rxw7Rh07Rhw6RBw0PhkyPBoyOxoxOhgwORcvORcqMhYdIxEZHg8XHA8XGw4WGw4WGg4VGg4VGQ4UGQ4UGQ0UGA0TFw0SFQwQEwwNDwsLDQoKDQoKDQkJDAkJCwkICwkICgkGCAgGBwgFBgcEBgcBAQVhYoI1AAADWElEQVR42u3ZXVPaQBiGYSABqyZU40pMigJFixQULZWqba0Ig99VVOoHCv//X1R7UOCkeZOs7NuZ5zln5mLnDugSsf7DRYAGGmiggQYaaKCBBhpooIEGGmiggQYaaKCBBhpooIEGGmiggQYaaKCBBhpooIF+fXQq/Y46d+SFwqVPyEXbZiQWJS0W1UbMM7oe10mLa6aQiXaM95XyGmXra+uluSFzMvORumIpb87LQ4vZpR/9bo+wp95DvzRhD95totysHzS8d9CoN6uZpJCHdrWNp9YxZSeth41IavBCvVCvfSGttlPLDr3b0OjFWLF7cknaSWd/afbvcdlGbvf77jfStusF3ZX3ILrT+fP2Bcl80T7PT7uDh3Bhc2+bZq41yglH3kfec9D7HepBd4uxxeGgGzXiOe9tLswIeeiXoA9p5sOnDc0dCZp4zs8R5Qxb3pcLi6B9onkE7Q/NJGh/aCZB+0JzCdoPmk3QPtB8gvaB5hM0Hc0oaDKaU9BUNKugqWhWQRPRvIKmoZkFTUJzC5qE5hY0Bc0uaAKaX9DeaIZBe6MZBu2JdiPFW9rNzHHrZiToiWxth3o14y9oL7RtrHR7pCuw3mO/nTfcoWu7arPeIN2B1Zv+gvZCp4zVSnmddNlYrhTig+OaN/OlIvm28V/XdgHyEAnyrW5k5PJNmBr1UlfXZ3yavR5Em35/7rzK/Tl+cwEaaH+/HznkCS5oezKeIE43BQ+0bSx/WCGukEsKDmg3sXx1e9Oh7LrbzpspBuhUMtO8Pjwj7aizGnU55OFMfXqk/gXbq0TTHB7EdLTUO6KZj+++vp3j8OnxEvQl7V+yn1etrOlY6tF/gj6lHfTZ/aqWthigX4ImxnEkIWgp6HEHLQM99qAloMcftAT0+IMOj1YQdGi0iqDDopUEHRatJOiQaDVBh0MrCjoUWlXQodCqgg6DVhZ0CLS6oIOjFQYdHK0w6MBolUEHRSsNOiBabdDB0HNC23xonZ1S1pIfdDC0PbXWv76/o+xXf0d60IHQwsxWt6qfKatWt3KGY3E4aUtMTryhbTKRnLd4oK2UTZ6wuKBVD2iggQYaaKCBBhpooIEGGmiggQYaaKCBBhpooIEGGmiggQYaaKCBBhpooIEGGmif+w3vORDCcITCNgAAAABJRU5ErkJggg=="],
  ["/icon-192.png", "iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAMAAABlApw1AAABIFBMVEXl/2Dj/2Dh/1/g/1/g/17f/17e/17e/l7d/17d/13c/13c/V3b/13a/FzY/FzY+1zX+1vX+VvW+VvX+FvU91rU9lrT9lrT9lnT9VrT9VnS9VrS9VnS9FnR9FnR81nQ81nM7VfI6FXH6FXG5VTD4lO62FCxzkyuykqtykqmwkijvkaivEaVrUCAlTh0hzRpey9icyxUYydFUiFEUCFBTB4+SR09SB08SB08Rxw7Rh07Rhw4Qxs2QBo0PhkzPRkzPBkyPBgwOhguNxchKBMgJhIfJhIaHxAXGw4WGw4WGg4VGg4VGQ4VGQ0UGQ0UGA4UGA0TFw0RFQwQEwwPEwwOEQsLDgoLDQoKDQoKDAoJCwkICwkHCQgFBwgFBgcEBgcAAAUJo1vVAAAD6ElEQVR42u3ZWVMaQRiFYUABxSAiM+PCLrgCIgjEBTVCBBUXXAgREf//v4jmJuCN38dMT3eSc+6nqp/Ct8aadmh/+RwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA8A8D9DBnSx+eDi9xJgJgaJ5p+qZ8xujTXzjzCQAYml4oFXeJK+4W04EhQmQqV9ihr7A+E7YaEHflX7tPxPU6r9veoSNE3Vunx8cnxFVrOyHd6l8g7sr2Li4uaWs1egWX8ecMYX+6dFiuEFc+LMQDhsWAiH+1cX/dJu7ysZYILg799QULx+UD4vYODtd8UYsbMPTQ/tM59fy37YcNz9ARohO5Gvn8B+XT7ETU6ojjzvygST1/+7yfc8ZHAvhWYZw/7w1b/R54D6BFP/9zcXroCL8D2KOev1ItJoKGxQBeAFeP9VRgWVwAfAAvgPZNJzMpMgA+gBnAYNsZExkAG8AOYGZJFxkAF6BcAEwAM4DWz8xkTGwATAAvgOYg74oKDoAHYAbwtB/UDMEBsAC8AK7vG6v+iOgAOABuAL2sKy48AA6AGUA/L/ZfIDaAG0A1pNsQAB3AC+D27nrNlgDIAGYAF/2s05YAyABmAC87drwBGABeABfdk5hmTwBEAD+Amag9AdAA3ADsegOQAdw3QMG+AEgAXgDvX1FCi3YFQAEwAxj9iiI6AALA0IOcAJqDnNPGAAiAqCPfb7SoewvAGxl62LV5VK58Ja7ED+BzQMSbfe386BLXGYx8RlwIrB6cVo+Iq9YK7AA+BxjBjcxWZou6zKo/PPxwenN9g7r1zbSf/wN83oBvwkOfe/QIxqzHR9/U7IKIK6ZwhLMP90EG6ybK0EQAcEsJAACsr9esqQcw5gNz9M3OqwZYmEusJKlbSaYS82oBlgOpWuP7GXH1Ri0ZNFQC6EszxZf2PXV3vYw7otQvEHNuD5q31DX7246oUg3EJjOdm3FvbxQAvAVQf7wa8/ZGAcB7AM+868uYUi+y9wDOx72+VAAgKQDLALICsAogLQCrANICsAggLwBrABIDsAQgMwBLADIDsAIgNQALAHIDMA+QHIB5gOQATANkB2AWID0AkwD5AZgEyA/AHECBAEwBVAjADECJAMwAlAjABECNAMYHLPtT9YdL6le4S1EBjA/QA6VB+4H8HbSbcYv5AxoXEHHn7upn1A/R9RtRAZhoIJVkbGVe01QDBDhXMXOaegD7L8MEfxuVNgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP4PwC9TG7CFlObB1wAAAABJRU5ErkJggg=="],
  ["/icon-512.png", "iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAMAAADDpiTIAAABIFBMVEXl/2Dj/2Di/1/h/1/g/1/f/17e/17d/17d/13f/l7d/V3c/13b/13a/FzX+lvX+VvV91vU91rT91rU9lrT9lrT9lnT9VrT9VnS9lnS9VrS9VnS9FnR9FnR81nQ81nQ81jR8VnI51W+3FG10k6vzEuuykqtykqoxEijvkaVrkGLoj2Aljh8kjZ0hzRzhzNrfTBicyxcbSpbaylOXCREUCFBTR4+SR09SR09SB49SB08SB08Rxw7Rx07Rh07Rhw3Qhs1Phk0PhkzPRkzPBkyPBgyOxowOhgoMBUXHA8XGw4WGw4WGg4VGg4VGQ4VGQ0UGQ4UGA4UGA0TFw0SFQwPEwwNDwsLDQoKDQoJDAkJCwkICwkGCAgGBwgFBgcEBgcCAwZgVS7qAAAIDklEQVR42u3d61YTVxzG4RAQ1BghJUo7RERplYOAeCzVitoKgWCpoKKGw/3fRZf93rXmQzP/Tfbzu4Ks7GdNXljJTK2lrKt5CwAQAAJAAAgAASAABIAAEAACQAAIAAEgAASAABAAAkAACAABIAAEgAAQAAJAAAgAASAABIAAEAACQAAIAAEgAASAABAAAkAACAABIAAEgAAQAAJAAAgAASAABIAAEAACQAAIAAEgAASAABAAAkAACAABIAAEgAAQAAJAAAgAASAABIAAEAACQAAIAAC8BQAIAAEgAASAABAAAkAACAABIAAEgAAQAAJAAAgAASAABIAAEAACQAAIAAEgAASAABAAAkAACAABIAAEgAAQAAJAAAgAASAABIAAEAACQAAIAAEgAASAABAAAkAACAABIAAEgAAQAAJAAAgAASAABIAA0EUHUMxGVZR9ie0irOEHUDQujcc01miXe4k3mhONmC43hh5Ace3nxajuTZYSUDTv3v/lXlDF1HAD6Izf+/jl83FAnz+dL1+ZLXP9n5x/vP36TURbO6vNmaEGcHNyfudT931E3f56rVPqAjCxvv3st4BePHuz0ZxqDzWA2SuPT7qHEe19fTk5XebN7YwtbT97FdGLrad3msVQb4C5kZWz3ZDzP/jYvdss8wHQaSxsvXoRAmDzz8VLndYwA/g+AA4/hAB4/21pdK7kANjaDDn/Z9sPxv7v808LwL8DYD/k/HfP1kfmSg+AmPN/++h6qz3UAL4PgN2gAfB7jgMgMQAGQNUDIC0ABkDlAyApAAZA9QMgKQAGQPUDICUABkDAAEgIgAEQMQDSAWAAhAyAdADEDYBezgMgGQBxA+DDUc4DIBUAgQNg72Spnu8ASARA4ADonm5c6uQ7ABIBEDgAjt/NT2U8ANIAEDkADhaudjIeAEkACBwAvf5y/XbOAyAFALEDYDTvAZACAAMgcAAkAMAAiBwA8QAMgNABEA7AAIgdAOEADIDYARANwAAIHgDBAAyA6AEQC8AACB8AsQDiBsC+AZAAgMgBsG8AhAMIHAC7Zys1AyAYQOSXAE8el7oPRAYDIBBA4AD4tDM/edMAiAUQOAAOP94bNwCCAcQOgJE5AyAWgAGQyACIAmAAJDIAggAYAKkMgBgABkAyAyAEgAGQzgAIAWAApDMAIgAYAAkNgAAABkBKA6B6AAZAUgOgegAGQFIDoHIABkBaA6BqAKH3ATAAwgEEDoC9/pOrhQEQDCBuAPz1aefO9Z8MgFgAcQPg8O/Pi2MGQDCAyAFwtjpyywCIBRA8AGamDYBYAAZAggOgQgDBA+CWARALwABIcgBUBsAASHMAVAbAAEhzAFQFwABIdABUBMAASHUAVAPAAEh2AFQDwABIdgBUAiBwALw3AOIBBA6A7tma7wBEA4gcAF9fTpX6dM13AFQAIG4AlH8aXL4DYPAAIgdAyafB5TwABg4g9FcA6wZANIDQAVDyaXBZD4BBAzAAEh8AAwZgAKQ+AAYLwABIfgAMFIABkP4AGCgAAyD9ATBIAAbABRgAAwRgAFyEATA4AAbAhRgAgwNgAFyIATAwAJ3aSr/7fj+gXq/kACjGF15tPt8M6PnzZAbAoAAUjcWTr1++RnR8vl4vNwDuPNl+/UdAb9/srKRz/gO6Akxu/PokpqePpks9DKZoLD16GNPGWmuqPeQAblwbb1yOabzkuvrheuNaUI1WQg1oBLaLsKZLf1DNBFVkAEAXJQAAEAACQAAIAAEgAASAABAAAkAACAABIAAEgAAQAAJAAAiA9Jq9FVUHgAQqJmr1kYjqI6MAxNe5tLS+GtHa6tqDaQDCz//qwtH5yVn1nZ59O38wUQAQW3tq/t3n7l5Ave63h7UZV4DoC8Doxmk35LYUveN38wn95DdTALfry/1eyPl/ODpYuOqvgPgBcHAUc1+qXn+5ftv/AeIHwHHMBaB7ujHaaQFgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAABgAOQOwADIG4ABkDkAAyBvAAZA3gAMgLwBGACZAzAA8gZgAOQNwADIG4ABkDkAAyBvAAZA3gAMgLwBGACZAzAA8gZgAOQNwADIG4ABkDkAAyBvAAZA3gAMgLwBGACZAzAA8gZgAOQNwADIG4ABkDkAAyBvAAZA3gAMgLwBGACZAzAA8gZgAOQNwADIG4ABkDkAAyBvAAZA3gAMgLwBGACZAzAA8gbQqS1/6e5F1D3MbAAkCaBo3u+f988COj05z2wAJAlgprm0vrq2GtHaSvPHFgDhG3C8Vh+JqD4y2m4BkMCHwNytoDotAASAABAAAkAACAABIAAEgAAQAAJAAAgAASAABIAAEAACQAAIAAEgAASAABAAAkAACAABIAAEgAAQAAJAAAgAASAABIAAEAACQAAIAAEgAASAABAAAkAACAABIAAEgAAQAAJAAAgAASAABIAAEAACQAAIAAEgAASAABAAAkAACAABIAAAEAACQAAIAAEgAASAABAAAkAACAABIAAEgAAQAAJAAAgAASAABIAAEAACQAAIAAEgAASAABAAAkAACAABIAAEgAAQAAJAAAgAASAABIAAEAACQAAIAAEgAASAABAAAkAACAABIAAEgAAQAAJAAAgAASAABIAAEAACQAAIAP1n/wDBc92oGYTP4AAAAABJRU5ErkJggg=="]
]);
function bookvyoIconResponse(path, method) {
  if (method !== "GET" && method !== "HEAD") return new Response(null, { status: 405, headers: { Allow: "GET, HEAD" } });
  const svg = path.endsWith(".svg");
  const type = svg ? "image/svg+xml" : path.endsWith(".ico") ? "image/x-icon" : "image/png";
  let body = null;
  if (method === "GET") body = svg ? ICON_SVG : Uint8Array.from(atob(BOOKVYO_ICON_FILES.get(path)), char => char.charCodeAt(0));
  return new Response(body, { headers: { "content-type": type, "cache-control": "public, max-age=86400", "x-content-type-options": "nosniff" } });
}
function page({ title, body, head = "", shareHead = "", css = "", desc = "One link. The right host. Booked. Open source scheduling with a spam gate.", app = false, theme = "dark" }) {
  return `<!doctype html><html lang="en"${theme === "light" ? ' data-theme="light"' : ""}><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
${shareHead}<title>${esc(title)}</title><meta name="description" content="${esc(desc)}">
<meta name="theme-color" content="${theme === "light" ? "#f6f5f1" : "#0b0c0f"}"><meta name="color-scheme" content="${theme === "light" ? "light" : "dark"}"><link rel="icon" href="/favicon.ico?v=2" sizes="16x16 32x32 48x48" type="image/x-icon"><link rel="icon" href="/favicon.svg?v=2" sizes="any" type="image/svg+xml"><link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png?v=2">
${app ? '<link rel="manifest" href="/manifest.webmanifest"><meta name="apple-mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">' : ""}
${FONTS}<style>${base_css_gen_default}${css}</style>${head}</head><body>${body}</body></html>`;
}
var BOOKVYO_GRAPHICS = new Map([
  ["/media/bookvyo-share-03e01917.jpg", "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"],
  ["/media/bookvyo-routing-39ed942e.webp", "UklGRuCMAABXRUJQVlA4INSMAADQqQKdASpxA3ICPlUokUcjoiGmoZHZoNAKiWltFb3bD3vGo/S7t7I/2vIkjPKC0lP8Tp89Dv/fzquytj4O6+K8XBnfTP3/iE9oencyBaBPmPZr7if9s9poNNufkXDrcD/f/if5MM+PtzMXygPmN/2fWP5iX6o/qr2G/NJ+x37ae8/5tvqAf2//Vekz7V/oQeWf+5XxM/3L/Wftx7W+cr//TzmfU/8zwd/TPcw9wPlUw1/beCv3gfVewft9/aPvg9Rf8n/of+q/vH7ne+p/b4D+2+Y17kfb/+J9zvzp0Dfwn9R/0vcB/on9b/339597/GY9V9gX+mf3D/w/4z3mf+D/zf6X8vfjn+1f7T/yf6f4E/59/dP+n/hfbr9nX7rf//3X/23//4s1r6ysJnZYovyxRfujRfu4eOx7kfjCqPXZtxwXqAz0Izpcib4QuV3Mi1s3HRfg6twaYnBFLnk4HRyHlVSE2RMLU3jfsu/rusigCUqWz32qurd5GekgZWpSJee8tkm8PDDav1Ei1GUq45oNldpt2V08iRP8Km15jPHY9yJXdfD5iR2thaIzdbJ7hsjDrTAYckd4YNA9OAit134rucDwPHRvgRqiUJEW5oGGHstzQ5tceruS5y0lqVyzhQpUTxtvffRGQO+DsKVmwHeXHx1O2aAMcezkE+x0g0F8xKQMXzTGkUZGBOO3gX3Y9hFIsXxrWNrRCCbSddBP0GL1HQlKK/byeQLYRWR85vAJ45nwH8y2Hqg7KnEkKVh5CTv+Jbs92yEi4yh1nNL+hpEjZs0ymre2HdkwrsfBPT3++Q0H5LRyc92qj2wvuZWU2g1tu2nklO4IxY/Jy5dYUBYbeL1hqfPFaSIsGmWWSwvReZUb3Q/A7yf8gbt55afgrvIlphkcndymXeRCt0jWvjdQEayL5qrvCmXXEYsl6HGEMX+AjzYi08zVjRbstYDw1AaYkjXTPX+Q8cxvvXoE5/oVcILaizXNAiqLtEzgilrQFRASG7q1wMGPQOZDySHumqMFdBCXybbOIgpRh3C/zgQULdy1PTlI7C71lc4LzANy2MqU4fxeVPO9EQu5lnTen2ZaX0mCZMr6DaQRUTUjyBjZIyXk8PDENHRZVfIV8fE7IDhFZF1A29lz0X5nbyZ0eqTa+XTYwhrnCQqR/It+5ssYKlpvb08uW7TYIs+DBk50cI8BUJnEus+8qBznhywVQU5b/jWRFa/bkIczw5ZdV71ooC0cj2rhHzGgxeHFKdUBrA/dtWM7P0j89qtIbyywK8qfCJQpoi6uk7t1RzIzgNPdQHwx0RnUTCgjvWEuiWwMzH4e7EQtmM/cHeMQPNhePe/WbZLPXt5wpR4Mi5sx2xK5ISYtQWXD1NgEdyo2LdRAaRcwooiRBJrdfoAFusJdKATp6CVOkPu6M0HnYYbfVbaG3U4gM9ppsOd0GlElsFBRDnPjjHSnUgAnalIhfbecJXUDJWgBY/RZM3VPVjrcKri8P1shsJ2B+w/b8kZlV8YqGtG7ZgCuqfoc5P+cwb9MEgyaviJpcm4rQRpgeh80RxmyQ1lgT15uTkqno9qx+wCaXX3WeKw7++GAwTG4m8fZFl98fpvjprQs7uQRkPTfWo//dzQx+f8VSuO1tixy+NmhObJF154ZaqWNLzNE9N8KrSwgrG7KTOisXyivQ4gKLVYF3IAtwYwFE7EtRvIT90YMkMEbgTga+r453fWLN4ChQDxugnfBykbWEyWjpaCPkfg0NMHh8pEPTcieXdy10fqF0s+QEx3oe66UW9i+GxdK4z4gUD5E82tf1QiWanp80QhKuYv2e13yrT4OXBsyCFworiWczgMTR3Wn5jgPO3fwRiL+XwKWZD5YwNhYARe4b2LmQbfpo0Z9WBy+eO6Xy6O80/PZ8iSdycxDDIUXx4gacRh46EygGGKPBNTmRZYF6D3tWMhqhsWYrEfW8xVJby7A4nCmNmpUaPZ5b7swouuZzIZ196OTAdKgQX6QNpheLzPFiZefhamntl+QAyyBJDrcERd8JP/0QKlGwL+d+e//p26xEZ3Pcja/SueD61dVaAbrs/uxNNslMM7anCy8Lrj4XWlgepOW/8IKK9rlVgZVNsKcL/HwDASicmmR1HjhJyAomNXTr56gUVoWmcvUnj2IJGMLBjKltyhefHUsls0LWUKK7RBMZ/fRs1oBrbN/o6p7BH5T6VIFA7xT958/GIqFHYGPiL85T+RLosjwrQGyzBmlBeISMblF99R0i+egc/uuzznT3nYHuV1jrsMM19fT4BrSBK0EQO7X0tclH+RCAFfjQrAy1IFQ3Z2lclS2KB5+Rw9eczb2d4Tb8l1hZfOArq3i1Gf5VfeXL/+O59+j9JmxQJ0HXQ1qZHZqvxG7wqt1oAnIzDN/asCwRX9zmOKBIauJmARbR2T3RTDqRAMcDIRuWWAI4BtJ3J3dWFl9AF8tg/F2rRC9+nfE2tCo0YKzZBsKjdyTKtW3kh8LJCDQvlU+DL/8BONutviA6hUx3Dw2ZPeXQHebpXhh/tm+JIpc1Kvo2btoXd/sc/qFotaCPwFzyh7GJ22Va7119DM1I73e+V7nsQWO4Kt57J680pF2uIPaIQzBZys1aJ73wrt3hxjIitoG1CaQQvEdqWWrOPO7LLiLMBKh1wDcaLjZ0JIpExNjdMLwzF3VB4Wg/skcbNcX7dmKfj0X/IhJzZlFWcJ1qvnUku0VrVvy4BBYa+qSGK77MKbU0yxktn99UfM/Q98iXidiWyxSEyvRRMrOdUYc/wpmPnjTNVXDcL/I/imT/cyt9FD46d97TwkyaKDbNTw1UjFqSy5yzmwW+gkQnvtE7+2SDtuiPZPleogrkuxDB1+LvqEreGe8y9zKv2VcKNaZ1Y41nNMk27RzbnSVZqrFuPVEwNsVT+d1irbLiZf3Ga1/IECyes2+Erc/v56iSBQOoEGdmiCTiJ5iM63/FkmaddnTxf63OyMgk850U03zKePWCy/hPkIY/e523S3LB3gV0A8rKAzjdXldn4X9Nbdfs0W22CMJQSfUHPkHpQI/NyAyXuLMtVKC+PNnrgXaQAUyNLsK2ZRPt6KVA+ZToF9WpEcIy54gR9bdxxZzk+awflf+ozKrB7uPBPsuI1A7asvzg/6Iu8mWZDaegesLjkcz/9YwgMwmyrK52z6bvMhhOWLphw5DNok6TgaHk/494Z63OPdpXFYH1cK3T40wfTpqlFeTkXnkmdwO2qEjxecv1XRW+PaAkyDZ78oUVuCqKy63K669oreZLar/fxP5VtX0fj78txi1c2rXv2B+zXrYWPJsZeL8v/TanTa1lkZInpnP5ChawwmGZaiiebbs0GgKm+C5kP8aYyRtlCc3eQd849qVJxwSVleMz7ZVXOJrypAAPMQj138mH7y2ucSRwYz8yxQrx9qA/F+dx0ysXwdUEuCiYU3hNXtVOzwTR9XTAhxZON+D/sNwe1Fkz5hCIWEHnJQ71U8YW8tLP9bg+CZmP3qECVjAMvmd9AFKzecXsCwcEVo3lKg8SphKmi30//dqoN7F5zvdtlPdTHlDcXPuN4UYciEsHhuOmVT04jCm1kBxco6KTNpUH9oYilpd2TakNQv+a6qEOu9+CIoqxVOonpy8aCsGDcPeogQOMMm9+PNA2a8PpaOQ6L6uOrvR70/Jrxz1la5Ys23CgJ/i5kEE3jdEO+QkY/hnHuIjN8MRwOd1aVFaTTroIXH/C3zn2VCi0HyzoMHF8V203foNCVK/y2P064LlFSa60In7spedF7L5H+KAN54Y4h7VgJL+bs2yOLOS9r33MKyNi0182g/i9aHyowFfvvF4qD6LbdAhUigk7tboj2QDJGnWLwVQq6hUOiYv/KdQn/RRD7qaKVkw2RfohVAWoohyA+03GvKYnS6aIgMYyeiSBMsUzO9Zw584pdZWwsut3bA2dGWVrUf+CxUfKwTLEQ/u/15S2krxhiok+7t9Rg5nwCIbZeEWU0bqKs6yGES7l0ffIa5gqMBNY/MnCRMsD4vEQKzbdsEiitgVsMtw4cg4+X1BLS12NtevsMhxrjObdKnOea8JNWzaZ3/xJki8RhAqSu3NQauYNbsBP7/VrEmnsISKwqmfGzU6kZtz43IkFn45de3XoQ12MJ728WWbaGQHf+iv/g4xLm1Mrq5df0eVk3uTSiu/Y0lNV5aNqjJ6GmIqw68+D4LFCTuL+lhkfoF9L+JRlrT2gh3pVGdPvWRqbQaow58JwFlZ395wAHKUI4hb2SV5MSMjyCPr2U/SIelFNpTCQZyJVrVpjCUIMl7YsVBadbrIuEeNoCS99m23d3ftJ+t8bZFmrgSSwdLRqndsCUxPsi72VX5cZ3qD5Ft5xC3KE2Nfn0YYwtje/5OaeKp+F+1uA2RbZe25rtmlwvzmX9qqTD6qHQhuJwI5eWmpqV9CaZpxbUjECcv6Xth3sdjzyh7YM2n8sBt7KN6UWCQ+GskZUBI/beKCxSNKoTYtYhCxogq6ylpfvTj6mOXM4YFktFGOyPNYXM0ulJJV51KBQQJgw2oZMpln9HyF+kulYCmPK96SUsipcRyxJjcmckQfpA6S9adqjm6GnYNrT1uDLEKCHmB8e1K21AH+vucTDLTi5Gjvnyl+NUyEm0hpS0UKLSOLwsMZhFgr3S0OznBf3A2VdJPtTsMznaxTbhpXu3IF3etS0xPs95vWuWx4mppHjSPQMBhd5IZJPFep+n9uMtrKvRSnbj1nPAzgo94Z/u3iy+6PxgIpNdNVeH0TCGyNKeo9VBOdvvadllFeWTLKMxjw4ZUJn5YCxlYOKyyEKJ8u85Xrs4/WMIoyjsWi2GnpjCtaUmhz9QS9uWJ8VCe8khb2unSGtGTTR4SSQN3Qxvg5SJMzmMBhvPzWUQgaX3wZCPBaAo51/WK9sdpKU2KMHuC6/sXAFcnXF/FT9y25GzuaH4UJS9aUrLP9UrSF4ihQIYMkDUxkoK3lk8zauqOKy5b48yZFjXhgGjkZxCpfmQ9vNqjNwhmQV7Ffakw8rqo43EcTcN8Vzfkja139EmBpPCi0xyeBtXVVvsxddMY3X0KLeFSUyunW+wkEnj/5M8mto0HqopXV7Hzs8ST5djnN5emzki3XMGRE/2GnU0HQzVW4uxJF/BI/KRmJm+/rF+Ad91AAHgj4P9mmsmxV5MHD3o58K6QYEOyy6YTZWx/JmAB5grFAMaGGDDXdVvNyWqgmDvo6WdQoz/do0G47BAmEtvpzC0g8e2BOuc6BV7EZJXZgdXyENxjGlZqgV42Ye/hl4eKMfRuvez4viYOzjJcyLPUGJOmkzmre4vbub5FTBGVlNfz+HxWu4gmPikkL7vikwoMdyzViVKI/lALX97/HfgedP1PxkVFuTO4c/YpqQbpe9B04QRvbFkVqniQnyMm7J0+iZBPDf+hN9b/D35QlncJYg27a9FhxLchubQyRJ+1ZQCi/13qj7gIAau0nnui1fWErPJgGup06EDmD6LrN5uiy9qdM6HeKayiXEN2SNevv1KcFlU50oaudcMgkjr21bBpMqPtlFTPOmuGr20V8oBVkrCIGQLEJLnD9NsW4bSkfbCgfRtnR2pbeG0BHbMcf2CWRhC52yCQSb0j/fKmywHbQa0JxxPHjYsVdtRc+XHkQyk9g0iXjWukEGilNtDNaNbyaM8IzRdVfBtJeAqWlsWudqeEzfL3fde4Y5QxdROnnzi7XoV3yfMLnfGgLqIp9oYtwnvbkP9W7IlMUDN/spZO1T+3/YTOEiyWMMFDR32LQijl375yQ6cbI6Mjrvfew1plwe7cKQtfM2Z5sWdhFXt7ePYxt33aZhxuCMnyTPDBlzMjArIgAdTo8CUh0om8gtz1A041PM2o26TLiexm/4zxeZ8GTbpZYdEabWPly51Hv0QmnAITDm69vS70aBi8wIHq6KVMUWl3dGi/GXo9ug7z1h369snx2PLrmNl1AizSK12I8XcFoZUKfEZe3hU/iM7rDqh51nXzZWMMI5wVtbmC7oxzTG7ydacTsL2W7vXaZ1ZVXgcBE+LgeAdgSx7ZtC5U7PwL6eNaEj8e79eOpIlIeKfmmJi4OdYWoDpYnTmOatE2eE4mQIQbdx70uK+XwjdD5+qLgPi2dL5ExDsSuTVNjgeHiOkuZH7126gHm5wN1JaVe3+hOXpdeRiKc0nDwhFOIa048O6Ad/Iz7rqZRcePG1rdkiePngYuyvrNrK1cdZHDI2QnULIF/v01JOXmbKFLbaUt6J/h1OyRS9C+aKU44s0Tm7SZ/jxa1WSUetFFm+xYcDiAACT0hFU+xTGTJzIntkyPD9Lwc+1YHnR7hpgkl9ao3PqALcl3SlugZsXp0fTlWTUFYIZPbOolBYfioKk1vafVVC1u6a6t6Igswb/nunzEn5RK4rpFfHP9mu6aM8sTRhUUx5WnraVSlPF3niRR3MfOrRnxiTxivygWvymK9hp+PS0Na5oSFz36c0rN5Fea8p6w7FZbdmMl1oEJtqhddT3pUpNV1TG2bT7fmAezT+/fRn1pUvW11J+JoZGWYQxBWdRq/gOKNINAUsOVBDP///+eovZprhiyJnvJ24WRZj43Cg7Go343Z2SbreOkkGcYRXYssjI5llq768opzME2Aipmr+zmog7Hj/mc++jXa+oD9bjuIbKCXR/ahLkqUG0J+BCXrA7ySNz002OM3fvISYZbgQjN0INS7kUubJfo4tlWatk+jiGnM3fhuj4KMzlJygJmosRwaFYN9R5FJ0UqD07DsxOk36/r/CsWplMPFiKmgcX2eWJbZZHXzuTEVG/4yiR6oaV7Zj5X8uzFfeTbRYT4Cp+l7G0R6IYdyR7kEwXJHdr8wwtoJK9zgIopubl1pqqLEtR9QQD0s+vAaD1SAtnzN3bSsUPZXnSA3JaQvQrXN14Wu41LFto5TvWoXbwMnPSOM20cMRc7QLvlQFNMEfw/KBaQnNdHRpVnWY2yTCpD8i8tUJR8qWfUm25ynrbxOw+mTVDpGqIMSHGQlzIamDN3smdzmz4ap3S5vzyQ0V/1i03reojVCEA0gonXxJkoBh3Bq30R9Lg/DjP4qIcCCVZ6c3pQPjMm4ryQ9NLI0tvLMmPBllrt3UUme9060wi/7HWSIrmDDOJYkdGApUa2PzLIiawsd7z3FJPk1/TDL6fW2miVjCYlqxzTmmip69uVDqyonCWfE/GHWrt4Rma3FqCOZ9PPVT0Kh8gRYWO9QR7BVPUG/iaVFJN/79pcr2VS/sSa6Ar3hkOA/eztHK98cnacadvZ020mKOAAA/vyip0YGiOpBgPr5rqt7dAASQAWgkgLWBw9aBSlsgLL8/moIWSvgv0AT25NKzrSBgSG9s8oHQg9+leS43riGBm4owP1LynapgJm/cUjklICKGAGBKM2cN02gsgAT87hgkAAgFwYAABAAKiQAbVC+/0j6ae8mnuZK0aubVEbbkbw6VqS0SGFzxM+JWbuyzLJZbil1Qf07P051gjMx+crHv5/33YfLBib9r8XwuGuHS9xMxGUYb6xBgmLOP98eKLFUBT/UU+pGK+ao/rtOSSBY5kD70ICtJiLCo9XPjaVOidwdcJxar6wEUNiYkIc/dLfORJh4AQnLp4Fy6noDmJ8pEtqOAABGqoAHcMB6PBEj/gAqgDLg8kCJgAQql1Hm0MGVItpR+dJ65oizj4DjQO8Fu7fia9Fzr3e6bSIptYwfeR+ZF8fA5RyBlJ7136BcxQpWgRpTDIrPtdPRuPlYCdVrUajU3tORuAOskC0VBmsRfDcm1JuShVCfzfa4ipi2YBQcELsKCPnHWhHgJKjyRRrVbVlJyOSqw2Vjb4CHYgeip+R1cqvWwDYern5sqWL/tUaRimPuQu4TSXBn4gvx0YzHY4W9xGmXv4tAAD/APMQxk5hMPU8H5dtJoF6SR334LomobUBCcna2OTD+zH1+JdOA+UyEm6uWFjCQdvg7hvmzaH7lhSEmvDT4Y9DvfyoAiE9wx6NwuClimH+28o40C0J6TfqngzDbYBP2nQ9DIIAm2w7pPZBxFiRCqH7NbfsDAdAsl6zPFrD+AI6hyn3AQvqbR3Kl+d1FHjnF2bNZFCYhCBUPndMmdQ2pbWqgxtJ2jpiBqPgAAACaAAKGvRZgABSOX7oXrYNdF8lGEjBdEqWUUvVLWad7prAYsovh+kvfxWFIOZhNkcwOh/H/EjFP5MZqA+hy2F/p7rOQJxnrIOWL4PgY/GhD18G/3TXEb7EKpxPvkVt2r8yfHF+asX970faUiSvPKCIeSIetUUdGnOpFYuPiBv16SVJW/tFDpLDUkakCnIKEr1nC+IDzkdFYo4vcKXV4Z4wZqN71SSq3QPHjHKIYUcTXHnGvMkUYPv9PlK6oaRA03B5z5wNEX4fGAF1z9ltNBsFXXlP9EDZMr1id3YstMNMRodQN1nU+EYlOwefcT6a2+wdF+MKnEROBKiREPgilO+V1wmAW2UGf6wUpGZvJQO47yd0qJuTy5tp71DAX/TrkwiKwr/XuNd2+Dfh9Ic/Pin7/PsNikcT2VuDj4mQ9h7/R8r3kLNznmb72pLIlOCXaqRQDU9pJ9lkqxSLuH6+9XA3aH1/oH8R4I6L1+PsftfyRcg2eQ3ilErmzjBgMv4z48Dzp46WUwhMXni77ag6xR1xF4bl2ndUrNOeUi0KBa4bfgqnIwbgAC4gAQ4AEkiUqgGc0gBBHRZmxTtSpDeLNIZSfnT+ObXkRSZWzuId/xgYEg5FK8rOP8eZzuja/Em7haROEoKaCTucxz5By71sYG/nD80EXIemYN3cHqp4RgPs0Oaqu49gZa2zvSB3+If9UI/Tl0LfFu9OyQdfGbtVXMH7JPmKz5n83ZJSp5/76gbDp5PEJJ/g4j2d4qlflLktTqeMEUGw/aVoiEVmiEmL3UwgCT8/yyKXio1hC5iG+eKsy2EVvg4oJypRcAYliGY4Zi93MX3rLcruVPoufQ4DwnwVO1LkDYb4f855MjuWrs5aAzZK2mhICcipZFbbvanZ0JcF8jAKgdLfxRyIqAGO5sorapl5/IR6dtg3K9yUSuQtfIo6GS69efk6QnsLX+iJcWVZ/KmM7x8kT13VGS5J5PFAMW5qe/JSPtwnPC8rvVgME1xiw4gSq1l3OfnUjgzIUU+JKmgDyT97zR5yOgOwsHZ+wsZYDXtLinEi7aBsIk9naunyKrX8LYyvY8MD6juzHU/Mrc0sPf3PyN+et0LwYqfUCcfJzf64addYZRo4r3HG9MOZsbPRSRJ0ClpQYEFOFPwcAO0XqX9fVvRSD8YWD1Na8Eqhw5b8lBSuO9xxek77Gf7cRtSGykuUVVajGVEPj5aUWJT+qt/zGk9IhEo8CLFbwEDtN8j4F6QZFZ6OToJ038qPxWwope5pNNZY44H+FfTZwb2CR+Wj9etK7i8g0lFK13Q4s4mUfysMzc87YrxT1WuzpunT0/iijPbCz/wRSNzdlT2h2rKXAqORiRZaue7CKFEJvZefYt74G9VXKNbXerWspsbUgkfaWU1nHfPNqb7aG8IB8F+yilE2oGoIE06NO+WBUj0Vtx5SHsGT1eDYJdeh7E2P1EYdblnTSaMPxhUT0sole9XfAtUvUy7kdQJMX/+CBQjjtXK6WKgbmejKhnu1spsv0Ir+zqx3VP+Si8Ym/uv5dFKWfOGWk3t5RT9rSrqwlGaJcGBhuUaZWI9SM4DQPkhszFy3qlhiMF/gOUaoXoQIpTkOMZ6CFoPoFqymLvTeoPHm+XSNSASsd7ZrqJGoyu95d/vNQb+nuSvRObWoVcZ5y/P80PcfUB2X4Hqcd2U6Vjq8eiN//+hLWT3odmcFAi//NueGHV0u6P0bRFv/0X1KRa7j0K1txrBWFr6JXILC/bUOfY5ed3t0gqkmroBqqxpqgGF8WVz2/0D7jeShLVw2j0oP+KIFHnd7rNa6cwaq07IXsR4la+YtHbYeTjWIiPDxCgZ1L6b3JuvTts4eUZUocZnia+s8ywqHyQB5bN79hpwikOOhIXEzLGR5Fl7dUH/kQENShLheZFyaJuuxMq3BAmmd7IvC4q5i86+FxIJ3mPnJQPj+fwkrArls6KkzxgoRpOOtDGzlgZva7yqVrt0odFSTJ45+EOj4RPhNirTMbAhXYaYfIWFJK8YinYIvTrNXDL8mZWHGCz4oT7ziSIM7yS6voIT/aChzryxXqs6R5KTEB8t5IHrEGrmvSKvuW9axiXkANIAAjhp6u4GAuVxtoaBJL/y62Tmx5loKJx8q1jnxM8Ska9vszUpSsgrQuqY9dG8rgGh719/4m7UQ4cABa02WzWMKqSs332fwYcVXIHgpQUl/dC6Gbkix82fAIOSIEShahCtN2ITIV+vo/ZM39VNhrut/mklO+x4UpEDSt8rcNyOG2/O3nZTdcG3ouhG8TMgaZGXJRYTmv0DZkjQq49DSsQH45Ek8IGBzklwAFjW+AJG9pQa/p2z+6PLYkKOvKNJnUnz0TzeBwGw9B7L1V6eYLzzbHXwrVKfFxPbyw+MbBENf1xN2LasZTg8qGPt1YRdPcKGNsHrNtiPPlKett79x2jQm7mBht7WVdIb7/M1D6jYJQYJQcpCGtBJ1N/4JwchtrZsOm7ZMMIoqOibREyM7NFUuvzcL+0AcHjbPLe1vHCnrEv5nn/rQizlZQG8goFSB9VmXVKiJrgS65a+ARpdX/wmH8NkkXf6rd2hVTwkZAyTiuKtU6q7joYk3O5arX3RVAL6VskvLRQN1DoPYyzsQ2XUTgJt6uH65UoWkABJ6PMzTrN72C16KkSand3DIYKdOZWZKmmBCztGb3qV6t4XArOL3yiHfzMeyziVx8gF2vNm7/ksGK4VDJWXQrq6XrYQ/zT2eFacEW5o6vM7LqWyaQsOpJ0wegLBgheo0RyGC4FOrXjcdywm81/gnX2Hjj6yOh4TWMixUk0ASzryOSd5n3voDK3pvV7XO6YC3FKYtJ3K0E8gFQzQvA1Qc+VklA2+Iw+61Kqh6Gcf7wQ1tLwA6WdA/YbPm7V4xIRh2vAdESYI6wNftYmX/Id3xr2Q3AXJFJsIe/R8pZXy4P7u6jNoTVLzMlcD6KFoadQGWfN+a8QEh7Q74o8fqFe+8lH1fG6FqyjgyFvczHQlOVTeKh09fxrNbLFZq0oSchYNjYf1gfKwWikSgJkscduQw5EYdD0VO3U/01wFGa6FZahHhplaUasWtls03PUJQsYlz9YBTaHPsd5SMgEPuERUCmlztemk6OjTteENDLj/cITuXKILNuBtEKxVEipKBN0+wI69nJk1zZ2pwK2jo/dBf4+hA8gVHqsKTkyEwPsyEDw8ch9znpYZYjxrbpvANF8kb5dIBfdhopWqDdgJWYJmYddt/xt6bXdycnrDAnQcD183dChTGuAlQ2r0l0/y8p4ROBT2MK+JZJsnUZbvqglLeldHrb5vlNRsMXEViVqRAzqiQ6DsSA2vkRlp28BABGiWiX0eZSEqCfcuXRJolR3s27lcJZqdb62O+DbT9p3ax6sP0k3iJFVS4DTj8qbIBiiaS4zjH7aOZs+jmbBBC9p8loQJUE+FEL33o0LQ6gG4BPrYx0L/usHcczmyWU5RDMFNSXlxgD/gKgotRllW3ZfbpMg3z+2de0BvTr+QxPbpxhDgXBZUl3RxIz7/PAuELYw8Mv0aEWk/zvYqzJThzgxHREFNzmU1xAdoBxOvQjiBCQECxXB5NJflOuvHq1RlfU1UnSQ16LoMBFvxe3ujyWEwefgm250pwaoMZUH9wP35Lp12p0913WZ12DUo0XTgbn47vqT1rf+x8K2yDnNaUqQyuZEBFVvjk6Lruk9XdHNdlxOVlEcUzaWaePkFVcJGg7Q2qiphFjR7/pk0TOTVJUpHIinUbRKKWldL84fvWcbJUorJ5bGtueU/nKoUsfAvX2x2OjrOBGF/Bey2SUTcmwZCpg6+/XlY20hUBfRLnzAfiiZrg9PqLqBHBoHUiPbT5ZpE0reM1pEuPiLP1+sGsV9hgWanCowkPxNMsudMzsef963Aut3Z+Noxb4L1VgqXWK8mp5Jd99y1t4dLfqh4tXKlwKaL2fRMhEYjxQ1GPPsxAY9H5ybrP4XJ9PrShmTuG44XTfh6+Tc3n3IUKpJ2akF4sUEN+SveaK0ZtO9RPUXnZfWkbM9+nv9Vy9BXbvz1H31t0j/nCYu+cBHLqLMeWVa8Ye51F9I76BkFcZudS3GmfkHkLCjUjOhvtaJDzAXJRgrk5KpUZtd5+yAbtQwtv8QG9GPU5PSjdr7OEYMrjwu+h/Oq5I2OVcNRaxMYYS2vaWQrq4AzTuIaiBGkmI4qYo/KG7dUSMX+azbPk2Szmf5hx8WtBW1hJIi3XmuofYeT4eX0TocQoSOrR6uOktpyYaa+qLiy2Kn1xczX584ZnGMJcIjXLsCHkBrcDHOaVDK6Nt7JRqZ7aGTpuevi3/Ok4YIaSl64wsEmXCTYVIvAofQd+fmNA4NPNGs88oeW13jDcethLn8gDUZkPhnsC9+xCKYoA4bWXnMTN1GcHf2AA2sFh9RKTZ3FBC5QmG4BMH29fPeOAVW8G+Qya42f3dnT59ikNFNpRLx1lrWrEJK1pZbq1K35Pz8XMY01709bDkg2j3Abr6UAu5PkmNKMC+OO5SgDbQoaNjqTBcKOp+wBZhklofvShZoitGZO4bSJjXfh3VKRpDFEO7iXAUsQdXgOlf4qDLE38uatFZ8BFM2YuaGa7Zk8mcAYN1FqAh3jGOcd6o0EhjjhD8yxoFgMcKlBlo56dlijP1KKjMP7zA5Ebjc1+tOZ3rsec9i04amg75eboBILXN2g8aB4VgLFc4eFl/oFDXgKIy3EyOqx0g+tY8HxxnhBLRhks1+PN1gJ7nkUCcEy1Q0ddJytazEI6Jo5w8lwxa3qdDSJWfcVx7oXNkGB8hTFAFPdaMpfLbVbBAgqAKK9ovUETXLh9PqFeB/lbJCvM7ghFXM80JF2mrx9lLZ2JOTCsdgOzFuh7UVKDsQ8QuHxvGjqUda9z845JYqdZLkvW+Rmz4WBbdN5EwopRCpJyuZt/CvLb5697/O0yIgdGxOkjqzOqRtj6//CQcgZ05BnbmYAVEEcWORw+qqT+g4wLIUYb7Xeh858gfGFaIMfECT+nuvOduB1TYIPCa8kgJsOpWIA6QiH9vgC3wlPvkHrEzYhvP2b6w2/9//DX9BnURiCyRnoQRZnokc4RY5UMNcmHhWYzsvLBAeG9xCpOjRu+lN1qdZYhJMBGIteGlOcvTfcj/HNpQ1gOKIfI5547vBFHUdJ/eX5qQxe4MpzVliiHXLK5qK8nroOXM84Q9d+JpZwN3+Whs00jkuLCC/h4OwT9tAw6MCv1vksOmqpW1jkvUjKccoI2K4pLw8Snal/GidmpbO1mIn0zof+4iOfhdUNh0oEIW1yaLvmDv+qY32A8OGjXcsPG0+p4PSnn4qnWjt2hV7ejUHNayo5TgLQkzY0wXjIV5Sy9mIpt/V47XW+dPdac2Crrxw/mz8Hl8XEgcmQzrI+2sGLmXAMRKu4Y3JzBtivyTinexCxshrvpvrr7u/7aj/HnqAC0MGO1BjijcIvW1m9aQ8xJ4mZNfPRt9j1TY/0nXOv8Ac4bstvLk/rg8tVPhilVx/p7vN/b7GrHfJdZrcE0sxqR4iKoxTCxSyks73K2jyGcw1m0CZqRldQtzOQKH/OC//y9KjcrZTPru2D1pmjl7pJKIrNigpMBoXoiKhqi8C3PRHfHufPzDDSygbYBaSjCIbO4er5OxEaCqA4t0uSK4//atrHmU/t1vCOyy1VGshjv+B9mGm0mAnSiO451ubx9zKYcIqDysYwWday8+yI1aeEwib+9TY19BwPFz90d0ncIidibuWfe03ALAIXUACSF32BYZkknXgoR2uxXnrluCGrwtgIHyySUldd+cJ8oYEUkXX/HXBPRj3mfmsbhnC8J8r5yGUZdHw72Imoy7pPdClBn5S/EZKwqWPJ07Ry4rdgySVEA8JOP9ciqcYDzPMBJNuus5pruC4um7YGbPRpfD5G4Zs+U2oDqgDdFLinjNcCBq6lhJnpNN4t5pJ6pKVaohtg4ay8ZVd9iHycEfguV26U0bS79OgxIwM/WxPclpzdWoTae9D2viHIT7el8CodTKPsMHdR3RaMSfIYlriCC59TauDN9EIpY106Ye8FAcdoRZHiDNKqnHCegWIxCFQ6dWx3EGAGIEJeiEf3cyvN9xCifMUdJrh5rj6RacNHC4CP6XMXUz1vcdRw1wKZ7+szZ47yslaSYp0YThC2LPcyQCWIjzjY5RrQdOuPEonqm38S7AkLJU/+mqk3nJZ6ztiHbXtE8NY11rwiAHvXYRlGLvqIYAwv7yKtNNRgIWUAjZC6f9pzzjoreMzP/ZHkiKNnRvCrmD6nMV1RSqINGJCEbzYlp0Uw2dLgB8BHHn6Ly6XTa3F5MLJ3w+QOnjua8zJAmx0dVDk8LGIGwLCHH0OKGNcUBZuy2/8U7t6uDKlR3vv/LIIOyXTDqRRXetDOR1jnF0lgpkNkESD9AsUXGTOoQSQor+XLE6ST/3a9qoxHQ8l3uSu4FqTv578yHMzwACK9Wh9fY1s0dga9hcHST/+6ATJeSz1jSATPoFbpj0NIvl5gsDeZQ4kHddW30t3zTMOOak3Edzl6ScHCqgSyGH4hFtff3q+b7NYScb962HsbLF3LC+33bvtif/EGUdgRQKfA0tiBnalXfEyVoAqS9uIJQqOAYRXa+ccgw8cQ3Avfs2ABUDKiFnB0q7aVfwhlqKwTZdUbmVKF5X94r1SA3kWAAQSrySNFsWpFuoy5ozw9zH5f3YmfWXxop8t9OWTC019/gOrYFZhBTe7fnqzroUBJ+g+BaEKrBPInnCYStWic4PLNL/bDH3ctRILycVOq+K7UumB8KbH6bu2YaBuVxCl2l7p90283P/mgOnh9HsVBo/mAZb4e3H9jfEAbvoyy/anO9X4b/JhAlML/4c+B2J+9tMK0gbz+M5xnT5zWQz5auaxWZYD0L/jxQ2DREfAEAIRDZtJd90nen1G/b5+XU0Zrb/eDHXFlmD/9sTxRelPzuIhoPHA/Q5tXj0Nbh2OM2CjRYNpRg/UDeapB2GCjpv+YO6pLFkalWoEiV2e5UMSZbge+Tl90uT420qYaztXyo0rJKB/VkZ/tixPQoERI1oRmNz96PWrlrmdpYnL22caBRcpIVMeVP1KlKtewY0jQfMVbErT6/3Vuap3SpHl0JKZeBMwS6iIbMDGA08zNejaMKKU+aHIFm0RcmPsbeLSxuWb1c5bgia6rb32/d+GaHHasX7iip+oJ5nB5mssgEbIgJuBqcushcn76Fyw67Tm9N9Z57J6jWtOPiY3cUuezkSdpLAn9cboD58hf8lWrpTEqXJWBr889AwqjN168ju5cOietj8p29s6G9JVCDIcm4ChUWnem5uxNPFp24rewuocTviKbQ+gInxmLf536jufSUSgJdVUNhqe/TPOdi7Hwgf4JzOlKvrnmqkh8xIj1NhuRLE7goVLk14Au/XLDAtlcH8hKmcOiCl4BESLgi/Ub8wJAbIMvuJbGnir/I+nh66eGQ2mxvhN58nbjBPgAAB2UzauUMhLiujS8oUm49uDO11bcdUIw+eS1tUHJ2ustkksA8oC/41zfpwbJQkaudRe3mKo4CDGpPe3am1rmcZpjp3cn+BnO9QVcOXqD9MGd9UqNisG0aFijm37CaD48LT1wSJ0DvshHA4gIDLWGFzGvVpfNGBzn9QHy1oHBhd6f+MimoZCqpmapn1VB2n1umEdIb8HqMcvlK688V4oVqGX183HwcFPqOgLayA0QRdYGTcGOW/qBArxmZ6VMO6+TohC3QUAoeF209WBZ1gEWh53jUrs+GlQOy+5ZTunKIKgK3mvWaZ+lH9G1HRZ3fJkJYaGs/4GeT8wVEQAEQCeakNRjcZ2zBOAfRGG8jVnnf1POTF6KFmGDsGr5UnP7+UAOcEOt6q7vALDO9vDXgD5ZBRQYbONxVkhNSZxva0lDZqWpDkZ5ZZQaWsfNQwHeHjs2+OmwG5NnIj4du54ha4643AmJ7TTIeS7vAIr6vmyghMsOyhELbyIBfuEYeTUj26gSqWWNlyQW/Mr0bF7Cl+eAGeZ8BgYS773dmcJWPrVwpU5Ft60uVrX6VJEwzVE3qrTG4lfvFrMqh7VcFehtflQeqbGi6/+zZfbmt60lUrGAa9ca1CAf4Q/1HVNAi6sLHj+Q0AC06Sb83217CL0MvKEdESLcNK5ev4gqMbm6q7itQ9BDp11ZkskzP9tV4l1aFLa1mHJSwfbmtImtch3PkQez+wWNXiJmMnQk3kGqNgVrp7/mRXl8NrJ/ThaSMGLr22itoZuuLfnXcWuidIFfshzdh44lLdQt/rtIgfqBddGrWTRXVrOIH9xPxeZOSH5G3FLCTu7Dsv+E3caSeFNgqWfqxErm6Bek257JX117wMvaCdBQGJVB4n+6Devy4tPEw2g7if05WhlNA/ysDFJlEb0vtUDYhzqwirKCLhutDUtjuVFltYejkes8rVfSAB3LjZhnkgR8ryfA3OB661m+ThEfsijEeBTeRNx6/NBy9X8a0LTCc9G8EGPkOuwUEyO362pBId5i1XFmtTxP1BhN/Rl34yS5jeAMNnNIexz1Z8cusLsIUDchj2RzCbQPRcjjB4SQHo5Af3dPgI8N/RAqT2Yx+PtKXcd+Joj+yDpF76nf5ZsKDibbuzr/i7yc48AZpjoHth16799IbHxxpsZMlhnoOhcG9AzPmEwf61Gn/fjk1PGDR76iYXgLhGXdsS7aOtrOxDcqRvpc+nvyYW0ODtMtOudcT+r9tmlIOeUmBJsGgUQjbwh+5u4P4h5bsljWofq9++RF5UKnC4ckKOmbO006HOf8MC8PN24QH5HmZreEz8+v3SMAiRUP4k+N39WOL6rdcXeQyVs+w8DuVmm9FwnWuYOr8nCa/DwD74wHl0JLKChxiDskD7owcbaQl1V0D6kPMjwMTtZQz4awKwpRIf5Ej+En7Ds3XjxtGuwtyT48Sps8Hz8a5ZAN+ureJX/kEUS9ZxboxajJev5P2Vm6W+Mz0LYv0PrjfXTvsnc2dkHIFPJB4GWb9UYjZ6gaxSAYc6MTJ2pC9ahWLD9rs8+NdvvELX54zs9ZRDhrpmiEqxc5zO9deugcDIsysDn8GjVlswK0iGlcodgWLLYSpn3DWpKWcDdTbt90QutyGv+j/5L+2/ts09Xq8Jx80UHcb0A5PqSJ7Y6ulvpvEgeEaM1YvUHNc88CBh/nDQSzdGt8Ow6gZPyq9DlgU8Xpwmds0m2qJ8KIzTE1SESEd1bt/hWzcJNR88dyazDHnlbEK0meMe2n6yGg6M3Zv6tg8epVet4sRtQMLX7jmp1E/SxpTu9ZmhfbyYcqzcmVtpo3BblGL8PaVDVHUyGUNajde/tOV7RmjBzGLElf6dHgA6G3oSyp396gSm6DPUkTO1ZQLNtAoq6MNwaUCq4BTngq0G/3rVfgfohk30G8S/ktNU6nlfcBiMFs14+MlKXOMLxl7ET+zLyxj2e4l8Oad1bet6j7oi3PNhhKDsUlq7CsW7LNdzyXimi5khgcLihfbbvkqRrhHZG4M0sT1wYsWpKWkMaHv1PQ4OZqUeupOPeTYkEIjMg3tvVrGeRiLr50P5PuMdqD6v+1fawrkE5/K32nyBblHGZmRDpJiEvCQJUACMNqhPVctTg7zXEGfpw2VjnNriqEKbET16owg9j0RBhu16bMHSV1FYQqGHpT+mlGJMu4AA2o5TSg+NGoeh5/4KvCChQjAElg6Tt513zQd8uIj0dy0LlI7s6uUvNQLZW3BLi+t6asAhqTeD2RU2lxs/ASgwdSU3xL/ha/qKPHUOf8iHI5xVKdbG6ShUQykGzeHYczaZU/eYxQxrorEKorDZSEZHE7hEAsAIOc9Lv21LGu5JrhHyEGVqYpvNnBRY9oV5EKpTcFNLgaDsqrcrsxDex2jU4qnVxjkEEDYf5a3Iux8GvYAQp9hwIMaupO/iDogtHxh77tXKR3ygGf3tFlXYjog3/JMEbEwn1jNkwBw8STw/gkx9kHdd9WMjxjDlQeZksQzXbauLdexCrjSw0pjK6EgkAKCHEutoHo3puxpItgwX9/P3UyZx4LomQA0nj6/wADdRxpUMo+BvmFv2BAfSm9BciDerzOPdzOCV0LfZMOUf+8wOoWAujO3mcBBgSkHscZvbD4dLoJbbTl3XQ7h8Yhl+4Wlu62oXYzC8Yn2Ar3R4Nlk7BPFDOJVfKcXp4fFhQf65XLvl82At6pFCuk3eFV8VQDeQNrFV0lEG15cGf7yMbBP/Z5Bn5RKuddCGBbwMuXS5X0nuW9MrtfY0uguVA0lAAqpmdwhuTY7m8NHviZSYc7aJOWXRjQJuyp/e5H7UP6jgkF3VzHHkjdC2CPpyW6B+SNud53AtLfm0doQJLjKj9Ci+vUQ/y836cq+k9sGdi85x/GuSOlZPHtLDYceDujnR9QYLvA7phHP7EbMYcZn/X2Ox3WFd86Ez1FMb9VQG9o6ZD1Bv9UojaDvE/e+o6cv78dnDhXELCkGGi276BOkczOQ5APYF9/Fo9dCGvYgjxAOXVzkr0ss+rAZBiK4CMfM3nzHPZZ7UVqM3vVSgNHo3rKcVbYSzJLTc5ufQJEf3gwonqohik61toDtmj+zjd03IqU2IFV4mHUCYsIoYB+5Wifi4MGA4wvon4/thCba5rvGjv/NpFRr37vJgm3efo+JDLCdH0ImeXgNnlqVc0w0yQzTg4k4ojeeeGEDEjWXjSbmD/v360u8Q8t9wVOEQ4/4zA2e0pZoXtTuB4sn3YhEle3UJ5dehllk4BmynjnkJC2FVDJdNXZlt1J5/KaFhvQrvL0zI6Obz4ifblSJbVNd95OvjSvtf8P3335jR3tx09l+/WeUWbVByuj4bDHUcy8duw0bu1RzM7+o3Ab+Ocr6iIU08mOGyjI6mzPlVGvzx3451MqqbVc01/BNw+8eB852QJRPFvuIyDIWJCTO1LpBlrdKH/zlh/tmXBbQ8nhrnbDWCHRQyUmBec5tB3De9csoc1mPZ1CSfXrlMpsGh1CBN2Zdix5AJha6xb4NX4v3hijSfxgnbHcGaPp8pLwXKEauU/EPiG82Ezg4Ki+SzTma9+Wbi4Evqlitb9veWTLyzKNEbH0tDtgxvVEJRasHLTvv+QvlNIN2Zr3EEKWTqm8ps3O8E+vvoaN7zYwjG79sBdm0zEcNr+FHl1c4hbwp53u9P7EA+XLdwJfExuEE+PasKEwa8LYGPFYUNXIZu0Hk8fKEtXjxgAqd9cLyzILdOl54Dre5g/nxU9tv77C8SADLvKssruxkjnxD8q+d9Dk2futV0zcP/HZ1xiXZLJd4TgCetz5TvXYoWRP4HJfCWSBz6jeiOuCLo14VaRziN81khWzWdPsvqB6WQg8+SKnco97+vrx6u5GovbulEpXmjHiFbOiIJmusAlHFDj6lRwogimj3EzyO9QfCFiHgVdQ18k8EJwT3OGQqlt5SmCboGJCcSSYs5oxTEgpVAhHeXyjKjK2Y8pihK01iuDxdZFB3JbmksVa5gI//mKkDSJSSQSFC3eAOmU+vFTrZQgHmLJ3NbgyWqjvauxv6KrBXNMd5qyeGrSijGcAxeaFEwC+LJ+k45xFy1eMcBZIQ4r+ZKMnJWgv/cXOC2ejqK1EAMvfeD7LUDWvM35TU224J8W/+M2FLBY2J3LdSjpUxRudU9rv2MTdCOlgcSPmb77KGI6pUnVpaCna3ezDtsWloipJ0HqROsXTR1po0Dl+2vJos/oKhGYpYKgmULDLGcyH+rQjTZoZ15ajaL6bjRagw+ZZTIA1+NNE/kPzsCjVNLwEJWF5aQFlXQhp9jryxuda/6FtmitemiQt9VzsbeyOF+4QUG91RU9xqGEgB0qgtnWpLZgeJ6PVNA+XOjDdfy+FhdXfRK44GkN7iyrPxKQ0tg1YKVHAMt/FR20t4nnViSpVX4bJQ9YreOTUBsqxJ8gbgy3dHB7dcC0SREgo1W6VwkXEu9AkKhbfog+2j6YfRc8N/HRkq289Th5SR0Erl/wawSD9UTuF9oysglMD8mUpfnJ3m4LYzDhwUiJ6xvxaJwKAwwE9XxaSyASNd/8qQi395YvhvY2GwGpWbyR64ahPao8cI35aPGox3UKyDumcs0v/CZkKoJzMtc2ogIq3gOyd8EdXzjCt+tXBShuTTCeNjc0IzQ9kiduosQL/hek006nzuAG6wEdJO0xt/9NeZZejc6rW1iOxURlq7q5oZYrvev6XXWJX0WLE2B0MzOML8u0lwfcbpKiHgNZendHCVyOnVeVfRGfu4HtrTvfjuybRwdJMkZ0SrSwFsJ+U5HSxrh9S6p90yKtuo5pjU0nwlC/jkN0gDIdtUNuPBMzm9sMMRMSElL5UKACCRolMwCn9JQ+zne6NTidauqdxVQlRAQJUbpn3fJ9OSlWaQfd+xcs3G9ODroWWycCLPWfKbeDav4BXuqhaMtCSvpX4jWPB/8nXjAJHXR0fGBougWgqn6QvcxuXmPKq+SBbIWWEeBu2v3uTvE5/aB4nv7njMpwB+feZhNRRRQq8SHvN/+CSFZzxfiPiOPfM/UUux8Rl4VMZOuqGu8WZhg280foOXmNZ+wYXV3sC5yhj7R805XTEyFR+69DkZ75DoxuHOCpTuw5gKZXoaf4sNJdA0MaRHSIgKrRG6X/ysbQvkrQnOyzqMHIyWL3JY74hMgNeDrAiXmyLfXAqHNzKhd7Ebx5dWpTbUXipOVjUcqKcesXbE+c6dQN3FVR9O+I08QO89YI2eXMZEB+dHvweVD8FRbhxd4OMKC22I+TDwoglYRIOBow4IHF/f5pZI7wE+oI3DJrbn6QjLX/5EN3oZ8Bb0SuXku8Dhky3E3CmX2AJUVgfd2sMy0H2ER5V2mKqKMdQv28Pa5Czd3aJLLPIBH5esO4R09al/y1xwnbxf1KjGMJicMf8Ob+SJRX8HimVxEeHlSylx7DEQ16H8IyKcoy8P/0DiGdxcCncCvbALCeXIzit/YBixUucwrtKya4aXafu2M88eh7i1SJwMuO6pIAAxyKuLIuHGkFSUBhr9QWrlLcqXly+ZI/+knj6L/dNuSkOz9gc4Vg5UPXk0VHIsBgCi5ujFw+Q0KkJkWsovXkkQqc3Sv51FGqPeMmQDnYfqL45HOFNVaR3cQoFSNJg2qn+k8fEWhquloW1SaSnaNTC2VxCnLuHNnmE0TQ+onBTh51zPfWQdPjv78L1jfjvw/5xWfP/7RLbNtwxYQHyFIpzxZHDLsm8YW7MgeRnD3CxKi1iXH0cI1S3yz0M1gihSJDQEZLmTd2MrpZDWNe88cOT5BdfDnRXHhCCCc7mpyz2WAe+LD4pzZpS1ZyianYe/fLKIQgyGaJaqpETo/98kzYmCMtrwrGP29VserOPAF6mf6hx9wbChcs4zZVMgyErghrTc3wvk8NS18VbbnqdSeWMa5omt8U/oY1GtmkVDmNR+IgMOa1rJ6QhWNBgzQpIxu7ASTYTZ6rp6PGSJ3RN5gmF+LypgWuc4957NFEplSngFDkKYIlskLPaQAiXea8UtJ63Z2WQAHdXq5ZXOAatb0jnz4bp2duJu4XSBkkncS5sklJ3YXrUMgUolDkuAsI//oNO64XQPKBBgTnObCfOfIurAB7M9joPFUJ8oYfCN0hjcRfJ+yDFKrfU65LztN0BL+qXLCk3e/JNAUbb/M2NxFTg4xruyq8STaqs+fa59GwP5y5bmjhn5DnK6msZbJuVqhll/A3O/kchMOHZQ+fgOpJvV4RMAXihzBPy5IW9lvUeMWM9kj+I8S3ThLPjsK+TJG3v6950IYENhZDlD7V2E1lQE2W1th6fu9uGX9EhgtClVcmroyFWKpMAW9iPefIAUTohpot66S7Q6PJ3wANFUzZ0mSuHMeZzXszL3DzNAOGIxl5oDKcwPjqQ2TGzMPur3yUWBGiCncAPpdUQp5PVZ2yWrgzQO4gCWEzfez07C7wNwIHPKOFwWE64o4s7yOgZWT1Uk+/70Q+F3rJPw6jmGzZvin7wRwJvInK9Vb3nR4EJhxK7BExnJrKCOUz1dfVRdEcFh0AIbNprrTNE8q2vCxonIUC8gHsmpkbUN5MlGng0tImAle6kl20HB3dFK/yaWIyzJStjtZjwk1rJTm2n+n23e/4pH1dIJ5gJiCTlqtmEpyhZXF0csCJwDlTh9ll6djiq5znW48Ct3pe2565bp+kN8Lx1w3/QmMG0FFuxtZOTBg+k8ZfWHleSengq+RS1NEf/XyZtAORB/nJGKgTKV4FOQ5cobibfn/4x8zrzwotDABrIcw/VJs/X4Ecp5rBreDiRqd4lcne8NLwU6xAqwv+5dkjJ3iNsAjBXOxLiupnXQ42HGOubPT5XVUb1EkWSTEaOjN3GKdOufif5iiOrqEuD5znatiew4P+mZWZCnhnM6AvoLQINdDNUScsOx5bwpD8BM3UVvK6nW5fWMRekGrwrEaSY8KEGEbt6TyRUd7Sn3qJxqB5XPiP4gKb2CQ5dW7ZTStJgipsXLGo4ak6UZfJx/VSvcE1WiRMvp7U7TNBEZeJRSPlDE1HyBglxCWXBdwqsw9q2Pbq2tA2wcB+I6WwzM807UZjGzvisIsAJoECcnPJkIGaj0E7YaUpKWlVZ1EcSXhdI8obDOtY3OW5awbpbXUdtBdyOaN6Zo6TvXEHNeOJfE9Uw7DC8VSliBcg7Yn2tYZyIWXV5kH0/ZoAGckOHeE4WZ4+gUQjKN1sx9yAfTQEsghIACZPTV8OpfDCE7BUCYQHUIcbmydHr3htcq/o6GqohDxgNY0TYmFEHVs9/SzgioBZhzXMw8MZ+nNSo2y+59NSlkdRiTAVFiWsoShQ+VXfMh4L5QRbOCml6DmP/Tm3EMmQ3CG+k0cqqtk/GGSoDhzwlgw7nNCribCAo4yxvXp/7BkjzGXtGZaKDrjV4g37zNWJ/TNw8lBEvpgxz5xKe2yRD3jtNucoyRjkuSxVPc0fkCYaVDhAfViYyKxoUUyWbH+SonnsD6//uWD6xrX5WxiFHgzpXik58/r/mDVv99HQKM/ZGU4Wd9pcid0FfZXv0uTZ3NhLcP0hc5r9eAWd/m3KdPmY0cK8y1o2MgdA0E7MVZS+WYdTJ7bKVAhGXBz4hDDWKhlHcaFO1KCDwi26WCM2aDUL/nxP8IeuDbOTjB5fNQ3Ji/3XVqCTd6T5DUXUd5iWfMaVJiOTVrPyAhe5KptVudNVzyGdZUylyGgvK2rxWcpETjknm32U/dLeU/Fp7mMajykd+D3uo2ItBnIfXgjCxikkaZZGitQ9jsbsyptGYWIL7TGpFm3Pn6uGW++kWEbqMgmYJKTfxNKvbpfn/oRYzaYwtL9MXMwjExnTzkHTuxr99JEP3l5mpMNVEfu6YBVMps5ucv/XmGdJ78bBY5DiHzic//4gNFPub2nbf4rxiPvLyglMjjD1Q9To98LDzKcc5zuz8FNy0XsANIPkK0IduT1cQUlQjhCqRUMwxt3Bve9dfbbjdN/i18H9it+37t0si7J/3ooXv/sUkxBbvg6m5taSEDxicH+OldLVwS0wzG22xy6hmqejQjG9g+9oam6SH8hvCD6CWC9kxIzcrpRXCKSrHt8I3v/r2Amx4uHQmU1nvpwufhBY/WsPcIWvg8TKmqwVXXK8vOBbmVcmrbi/JckU6vH+I6cTornzjKCCGBxXXhpZVd3vIW9OB0fmoqF6J8HTAqODdS7Rkuqp04eDeFqx6TaPlAvcCqfELKkqQKKQkNypIqPU+zPdGXWgFAKNcE+WUuAmOu2s7yX/tNLbCMWvOUOHSRFjn5bhIyiS5BwurGy2xSy7v9l49N/pFdlI7zXQe4F04+Nuoxb5JosYAD5qNdu895xJZv6iwaXn9K6MmEALt4mOF6dKNDwnpsVU5Yby9HHuHZs4TCpFSQuDcSw7QowKbFGH3ju7lyBVyNZgkk3FV8rA86TfEClaMU5QkRHclXe7YrPcuzu6YaXRtJ0mRry+CIU4Zg/PMSMLh+VCOgc4h02Ewmv9wonvA2Oq3HkABIhWmUoK83tGIX/TQRtW82pG+UI7S6XSTsmccV+2yE8TGINGE+YlRPCklXq58qAKp0FBz5crBx8XzICAu2qi+558Pkh/Y4u2KSds+aFiUaBf9UBgHn5Uhh/so4O8JjjXmQ7eLbb7p5O9fPLEMXl+a1kJq3QLUGxB2hpkRREc4im09m1tPJgqij/ZVEovGoSOgBz3nHwR0xP1ZAipudOiVaSyAna8DK3Fvf9iEOUrFafQM7T0ooHCZR+isL4nb/aEdf/OtJgLoEwg4CPooGfqv9QDNIgPso/MHl5vIt224ovLpli2nvt/W9/8A4AtsQm9xQulz2fgrlfmjGW5LQTEVvAN00zpxxiq0414f4SNw60FIA690M/fEbrJ+N/uhGgOJPHlg3VcGZDu8V3363P66PVRvL7UYiV3hgtaA3iAXjf11xaz+9BynhhgbPTtvTrmxRey1l2Ryq6wJm7UdDbVWYLEVBVmsCPQEI5KqBXk5lRl3ISm+c5MHtOrJdnWx3+0UDu5lipnAAr/aJVUSnGkneLa5/UTxoFLpH1Z8mTbLp0419W91JnSo6XFADvjT0eh8nRMoflyxsIiUUvv75KanHfqH1vMoZV3VAMSJrZQOE3Geo7+9hsrVwurBHJmH1oSNnDEXzDOalAQT5pYYUjrJipAlCujdwV10bBSM5YL0/LD4S3SE3mHzvYrDiT+McWuaF8M7yiK1UGPYGQIU5Jss9kMBggPyOno5BCz3gEeOTmdJGzxjoPE6pAYyO+PzbGV7asPlP1L5mmFr5Y81zQNOOdlmgwFGlOWEGPX46wHu5tQjAu59A8OEbPzBXQ/pKLzqChSDk49Vrhrv1wEeaiB0CMhdEryoAOWYGPjztXJ0Kk//bW1HxTLxKxvmDOo6Oz2zk71fWxjVnpNbcVSl2CA/EL/xhv20bQ5faP5OIWVUcxRbnWDiNLfRJ34tN3z+xJAl/51QGXnH9hg+0tganMSjKr6lCTPiHflp7s4gH8WiSX0APLXpcmS1AOjkF4Z/D1ZW+l+Ak6yDM8DB+X24oGgrT2dVLNhZCm/UrKK+ISyVsBn/ffXtmUoZijxJEqhCO7RFHtbp5r1Ua8Y3tioIrjLfb6fzIPogmGb12Z6GjGh9OSHWHpYp1Wmi0qKQN/IgrPf6g0LICRh4p6Vgst1lFeXWJDoBcmPUCHpScMmSC6ZN6UG+Naht09hkLQjtr/ghjPXv4g129UVijrBR6Jb8rVUp4R7DTGzmQIzfFA7kom2qgD3mN3rvOWCk7LwzERKP9mdy5mFHC72Re/ozwXyUxWMMo06mWeC4ATdcSXbfuHWaQwHLNhq/c3xdLsKukgHl8AMHjxNLgbt2R0lZRKmjGsi4RzA4zNvdP70KjXFMHnS9GLWrXPQ7zwySa+EuJGXYPRz1HYlKf/rJ4axK1By4CuhB32OjKFCa/UiYZ5CUD9WP3zPRZ0Er6GJHLJ3LYB9DnI9YMTBxVxzK4zUeG9mOdYiBjqFavOvJcSFgtQr5lxcA5oevXBw4cfm9L50vGgc+lWNWVVGvgTbjfwU9FjuZoR3YPsDHr+/2JN0LaWxr1LZ1z8lkE5wRmCOvyAaGn6EnyZyNWHiDvksHw1nWIR7xGiGT/2WuSMhaPqytH4pNjw0QDNppI3WV645qOozvOuEwxtP0DP829D3u8AjepLDGXgBlds9d0XhGVcK9VAh0cqX7zBtkkRL1RoI/n6jQ6kAqzHwibOA4DYgNqnpAfD7lY1O0IYxm67J/79eW2YrZrhm4Ei58fxWS3K1v4RPIAI4q98wTFf2JTmTgQeaPNhRMsMGv7kVAJhO8nUQhMqXY42yC0o0YtBStBiGaEzT+hKNqty0o6Ze0OElNx5umtWJykiV9yygoZyzzBCEG8VcwLdPWSB795jWxRbN+17rAOBTxtK0RwvrYtyDgWnPwGpuVCNFf8gFFD5Vb3wVjXGTagsDOmIvS/lzdvDzbOzBYa5Moe9Zpadg9MrOJJoDXw1rwz+uHQ49sdmYfVNZNTdHR6AyfBKh/JVPkV2g9eFEvnIFeIqPvsAbrhpPsc7RVyofFvgpiOnr06zuzYx/W+dKsybnENsvnKexmoPT68aCNml3NRHMyV2SybIa2HuRshkFKx1x6zwlMxEQ6NMiFpNgnm9gVeImsP0JBmF1Q0wRdyCXFPRD/YjNAz+EtJdyL2TvkDpKo0odNQqyvjzlAVt/O8ZnzHHIU7cV8LDx5XbFlZ5b3sJO2DdmbWLeKKr/+6I/br1JQVUPHt6DIlgjb4cw4dSc7Qod9NYrat5Miw8/g/lsnZAWW25/Vdud7xbQ0RHj0u7FTbAeknNe7nNJmVNd0x88xXmnVaGkvxFG3NZn5MhtWY3j+6btLDfI3TBB68UeJGztcWn6TmOl+nk+UOw+uG/NO8h79RT6GZ1cal9aM0Ah9MzDHVaMS3sWawFeLx8ENxi1oaGZ3v9s8ZkKNj6RFBRr2J//V5HoknRrZrWduRgGiSNZntWi+cspCIzuquZIw1Q3VJbCQdr27wmqfrUnIBa0mR7IOQJb1HPQwPlUvrdanlrSLHaJJctLfASsuoSOSf31717K3wkX0hhvD6uipQ4l5qzjEdMg/DkvXXRUe/CalwQ/+ZBmgBV7njKHEKSwOFmfGBaqoTykjfPe+k9if37Ktogd6OKnXI9WyqxvzpI2oBLg7MNoJ/h+fCq49Ben/ljEbaTA1KoZ2PqcSScyYAZGb0Egis9p0dh2XdYkiwF8zuCW/OCFEw7vNdcrmkXXfnw5Bu8wW2uqerzh0+BAOSgfwWc+AzGtdNIn/cInDFd75O5HCjWcqB52rwR0hL8PlwxoVn6GiiCnRzJ7h8RjGdMdO/CxaC3Fd/64YjsEQ5qxJUAtjUIGvVBKPqlCM5unBbCB59MRZrpuueGbybGE1Xbbz6zZBoSjQYim+5SbFeh+Guo0qNt5owDM62nrVQ1CzdZKOLGzBAKng/o+BfEjlT8Vv4UOf50xJtk7hZa3P3jDxI3QjrZh4AF4WyM1BgHSBL3YhyIp6eyomhF4llLYCTB8mjEtgdPWMGVCO4FmQ+7+mk34QO/sQH7G/W/JSl/6XO3w2b6KIhtyHsIoZ07LMu6Us4pMUynD9c1d0ELSY1vUnScCRQ81Afrphxs6WcjiB7Fsj6TOns77ljkhdElyvJsCF3TfD2XwD4ZVfCOr8SxLuZDy8qoENj2rhLEAQY5dsqfUXq6/SyjPWSJ5GYxTaBFMppDIaYbBTn7sC2gGUoB+jzqTr8c9b5QKUu5tjRfcTMDIxf1/n/qYUTEcjejFmwEBW6EzX0PVGE58zehSV0MTlCCz8jKtBVKPcyGDHqAgsZ00wfQyf3WtKS3TZGPp+TeonEfezS84Hei1LBWW6JW22e56kjVcXWDiZ9Ijqr/CV7O3KyuJWSMv3EBbnvd5QgA1Vg79FKK9jumFwb/Ffn1QuXUQVxp6anAnSyhem4f7uLicYXzBJK6PLwaFvo2yijPyclF0FP2IYQqEAM687zpPUUYGYJXZ5QEdiACG9TclDDx1X2Q4+emKMhwgbG/i2L3l9JDwenTWLp8YjUnZ51PQ3AfuFwK4Yf3SuHID7puExJFWWNXMg+1efMHGM7RKl48T5wjD9l+Zz/4gfp9zDAk4mkC7xYvc+bmvwFViq/a1h4dA6Vib+YC5aGGP5tBfgPhVatjtStC6TYJnBK58bYWy3cis5lv1DspVrYVnQupJMCRZGfz2mMyaMJX/J8LigVEyV60H85Q3ZGC9+LsHIslZSmHkrdurNHRsy77RxIsE8oxY4grwOu7kuv28PMNAch/UnkyqP8Yg9gM+xp3BVY/yUDPwqZ1W32Z16hIINMtLYS2qtVvHRkSiOXWQzk6dfvPkLqrc4Y7Xa/yuCsVsR0yIc96VROxVUp4bW2e+1qKOGMlhDo91+JtGbKec8hhQocgKtjDEb7zWFhSEKYFucvAd7RJNR9UPZUEWWnPnHWn8W8cv3T38pjLC6LO4WQ1IPWArVMe4wgDwnBbH2ZOhsSuKqxiBJ4LtEGg4exUrlWzCdB+WdFpv7oia0EYwJx4l/b2hXOYEyct3WhiAcAak/o9NfZfMgJeKAhwoQxSd+1+p93Mul+oFV/wmZSBkEBXmRSsMnEmC87s4TR3KBQ35hHSpPzL62kHklly7cDOBPik8vVTNyJWqPVDy78M0cPhsZIZ5eIfBvPFNVvp+YHLBxadYbrJAMZfQGAlL1chaoheHMK5uKe869Vgj5Ui24bA6PnbQ9XrxrojVWIIVvJ3v5Kx/CjfFsNthNn5jTq9dtFQmP48Z+cvMATuNKZn/m5FLcHcMHznzRvIlKBXiq0Ds7CZniuQ1hNww8dJ/niOB9KHQ/ocd3UhpZuobkLXe7M3kl9VXkaLUvkrXNVaaT/Z7t7C1Io5sLKfVBtwE99xFSFu/viwrDNJbP62HNHN3WYVf+NT/aU1aQHrYWg5FwMiq6zVtDwtGRq0HzWt7SO4jN2mxoGUw9tbUmk6Qnj4OcLPeTV4HxL+jV1TzHKdqLYu+l9vwJ8q47nmfY3JOSj9/1kS7ZY3naBs6eIpfmWoLJ34AHFJd+dYiqXKL2CPagGTtIHxVCYJxesmpNbD5z5oBAGwqZICklk++lvjwMEu5mxHNRZ2ZQ9TMn7Qs5V1/KOFkT+IGCuHEqYNpGuzVr1prekNjbHldNbORYHrEwMkdKU84T77+28BDEsE+B7UbJHsFFbbT6exGDvsbHYl+aY1rEl2S48bqDi7hoaNRmF5ndj+a6VF/A6oXLD3nBMk0OmCEmkXJ0RqKS9FxujEsr9c9Gq5Ex8VsVE2DE4xYrFNYrUGNRdd4fMg5e8TH9WRvClJ8O1n7IyR47Xj3OvhtlwcBnyzBOZd/tSuICjMhnnThU7azoZYfFOeoKB0k58ELvTo189qnob2KnnllcHCUgZDmzIos3u1mufM2QS2TWUuYqB/LvQ0ovVkiqn5Cyq/+2dgeyzBhCZs9R2plqi4sGG+k08lda/oLuUHdgaa1mYEe/awAscT+/czHtN69w3hDlwJux26Wr0/rxijgV1yevax9DsjEEBjNl66PouJ/VTToweZOYS+BEYGrW7x7EqYUrMZtXvQjGMBM7pTLkHWe8YKqPAqar9SN8l105gIiV5E/KULKvCeayKHbB+1GxrR4cLrsKROYPITi1TATOV+dLgGEQjop2Q32KoC24Bz/eXhnTe43tbL1yrWKpf89jpRqwaanQfJQtdQ1d55MjIBWlWFjcgtF2tG+vdxBe3CNXqk/8wHd5X6Mt4w0zr6Ea4HA/xcEBU6e2S5w35OuLm3iAtxWrWvLu4bFDPWM0WkpH+J5JkTEu0Qg2l13+Dt/FXpN68UON6aMz2REx3TDdQ5+u+vOS4h2TA2Umf8D5y4/U2t5v4i1KIVnhs5YWUqygFqRIJK+UJV9WXurVe9OR3VuQH3pV6H5xKghCyK57WaTUjJINZsO3s4LoYYT2pu5yQ7d7cbY2gFqOvXnTAlPKhEmy1plolvVJ18KEIITy4LMnJ8y0A4pQFTn2qj2Rml+58ILYpj/7QInHLM4685Azd1LrNR7sh4t249ApvZOCJftr/JFI58VfX74Yn/+FrSIM7Muxj6HzMyuDCxLZKsEwyGf6c8wa8DICV46m9CpOAFZffy4e/7c5y3Lx94Ob9U07qmR4/d+jkDHImAYqVzu96ckGxww/s8Ug06CeqmfAEGVVhZ3/lz1aXlWgibZQUp8qiSTqR11JHlxAJ5KxbOGyn3sNbmTRdsEWG0V2D/Yh+t4QdaVwNZi+JmV0U8Nf8J/OMb99VvNiRDeR9k659HPt7UD4leUd+VfBTTiCX/6w7X+Bf3mVElxPY9rtOXPl2HPI7n/n2EngS1XJU9r7i7UhsSvI7KGBFrI+tnsXs07rfNwDiV//SPyfoBxwBF/1CFoCus2Gxo2Op/dJ6mB1k6Xf5XXEf9BjAOwacmdt37AFZUBL/EvbDgxhq4Juo/TgiliwIZYzajnQBe0eGWM8rp+7/E2LypNobj9BdvIa14fJK+XgCfCBF/Rn1+UbNCmlEAvBWsTuLf/laMSH1XlCtuwbCvM4/gaMg/08EDTT8CwRjFIEf5u10+OesmLNXxQJ5Z+EEFeODnbcgwFOP7m4AUU4aovsTdgPbm25ely2/2X4IlXe9eQxTAfsp2Yt2rt0h1V7TJyG5mF8FOeK30ccMy3RHJgGKck6ZGkhD1J8w/OEejfqJlEt4Sf6jD65SHlgvLiQuUq1F2h8SVBy4PLQRtCiWe7FFppa0coKTsSFsqZZ5PTFDxoFcIwOrnFMXYMc3NwMAj01KdbL6VHnH68/BE+aTaMctR8FxbNrneI9QvdSFlIgOw+3KgGWTcEFrRs8WAf9YqJo/ZdyeCKRwxa2CsGmfG1fmShWFi+0vgPTiT8wl0wO0Rlp5jkoIyqdFWVM/9+YPMexaO7gB14XndLNU0ZiFgPS0RW8Iy2CQP37SR3syQt66WCLhoRmDvqIVKYyN3XVKHKh7cHvln1lpj5c/VLYYGikJYfpIufDB+ZGJrxBB/bnC03fmshOsOsXMCPVeQMZn6ATUBwZwxCcBBwh9cipO+sQzr+rIilp8f0qsRjQoFzXIdDT4nrKYH+0EXoufuf6gtvhUfYqhCiV0XZERraEL9nelNhm0kthFdUNpGSqI6Ajkp9jY0J04hwtHhYJb/kzqkP82DNldJDdLbvZPDQiOdsbPEDQvHjPTPLxak7vMgQi/4BxzMKmIKMHqpkUSQSYoIHCbD+oKr+PaBRBZ4CKgJjC4nOLOBjnu6A5VWMBirq4Bo+1WdPGW4HeytIpUA7AvbacBsyN2D+ff2lqk0PlPg9gJKMMfCagLp6b7B+NFDnU+9WCoTkDvucAqEYaizNPpqB0kHWC/71dWIGy2kjxnB0wiAVYADgQ7d62luzJetfGXYbBMvTcWk45I8Wtlpf1DzptgyfCDDThIoBCm4meLkjBSGP13Cfyqz4zpU/dguO0oTiPqA36jcNtyztgYqw+qVLFX6L5BURm2dlKm20iGMDZODjmXbp72PWxx9LfHYQdUUuejc3xCTxoz90kg786tQ+aqcIQgtxHfgCK2nVvAjzm+6WzS3eHR5nAAM1t+zPfxbf4ietvaMHvtAQicFyeFsvXjoi96fJVDRILupkz01bUrSkyZuC+RJNbLK/dFZUP/FbxeVLM6szPoYD+N3Z/UPiNi+KqHiqHuxh3l3uzJYa3OeT8SGSuk0NQ4TR7SADrM6wUM2F2oxSq7kqFkkgg8dFdqy1NUPftAFLXtzA/ZnED03qY/If4EPIWZGQsTUBh6K5WB3PDUsiRzzy/RWxmq22SeWo1xuV31Co29sbJkxD4bifXVXbtFBizXAhsu5PszMtEOmCkHpe6/EHaa9nrGXq6gv20qIiFLDsuwiE2iCINsA0U4cA1Qxn5w4dzO28QdeUqBCSANIlriTXqBFI7jl/TkJAbc8onWWVWjx2jcmrxB1fPzbNNzMkca5P2HmSSvBnUh60/k4JVUPz0mGHKs4lBO+ylZ1ulDQEAvur6cj8vr4M6oEFa03qsb9qH/67vkbguR/6ZVkW5OMP7FFj7wKNSzw6FMA74mzd4nADC96NzwlSbYr+6WsLzqSbJ8sIcXWzGHDJkTJtClSEj452gPV0KnQPSJxcJd/hlt/N0GtjOi1lvsZeXGlO66qu/9EuifsRl7raYpnfTXXn9rpHKDwfEpMvM1/41sB7KQ8E9KittEg8OapVH/Mz8hVyp/U/6o0TxClJLQ2TVNFDOO/3vQ4Gb9rop9wHgCvjnPA1QKB1EcfAS6wpMX9FyfXirSFhVkj1cqKB90kYipw/ifQ8iHLfSH9aPVgn8cGEl6zji/fQmdNfp+DYCvY9SeNpuQICJyjawcLpC2ojEyNyZqaFA4oikVK/rR6m2BE+euf6os/16V+d/mALtjQ4KKVTJ6N6h1uxoyPz4I+DTfCFc2Dp0Vo72drjce0x7ZKbBAHrcuJ7wsoBEwsleJNPH96rI7vUQzzQdgNYvJ81h4+A8Nayhsnu4nbMbHEfMtGsbqipJWOcFgKo/dna4no+BGG9vLntPB1KoLfJ0Eu3gz9RcV9XGkfQAuPy5vmywo08/dPHwfFYR0Gfv1rznouWHWResyNuggfztKVa/riS2rmMTl0IfclBLUEzmKmU9C7ksBwwfyanKIOkdI7cSTlJCaJb5g+gkXHhY89lXEVJ3NOp7TR4G6Si1bK0m42fLoKCtDAQFv4Si7T82GkrM2Tsr7bUihkm/lKqdLF8x2R/pRU4e9gDTCpzOtgZbH/XiNGyDHqcOcNU1SwTfyW40N5KA+yKevArg7I1KxHH/Hn8sj7UGWpzxXoO0oPdNa/NXNlfg83JldpKMlAuEW+PiJqeKPvM+bdkq1lCthJZ1xZea6/aG1+y6AiDEUSa5Oz97u0JdB3xAbk5cgYGW5yOVYQI6dWZxVOeKZSJIKGPeqGDspSzrxpYND4rEUyzYxF8Z8MmwnemN1q8w6zZEt086Nq0x0PjqMwfwrHEOEXnh3NC7CxuQ0N2A3FfW4DOc2gTrHvW3nJY+Z3qQxFecp4Xd0k9ybqCm8r5Ok62OgWT2w5FTtTCoD2cUh7ySO6tpfL4e+KBFm2GeWRaD9P2uI6Gy4LjRDicImotma3Wc0PHN1yN3i2kkGTT73Hx2cn/+ENA09p04sYT4DxeBjseIQziK4EL3YRkKZnmIiAhF4iOhRb80B5PWt3v46Z4cGWfWc+6rTKn5FgPgR3/JdUbtcrEr6gaLdPcvjYV2T+dIyBcwwPcw42WH/gfv3Sr6vkuDcHpoW6mprE1cxIS7JpaGXQP42W9frgyKyRzrPeqkdBa1in1XALtS4EZZSNoBUs1aqmjBKeL7LBeVe1Q0yYxpVH98IcTPNzy8By8clvVs5GqS9R7+ob8d9RR4pLCUTJSSf7ApUWENaK/VSiOk4VqtvOei/4yrzuI6eh1Ml1lSG8Dh6bYQ7aguKoQQpm1AhKR1nKLBSXcYSVNIWWZMD3NodZrEdBuN+zhPByYjDqVFviAradAMwNX6m6kCVcGbGALlqXyXuE0ZGU50iVZ+79icLW6ZRgRi8ucbnm6Khvjz6+q3OlOMFpubvbcmDESkT9I5WQz8B4LV5EBDqUWjf26GOh+Xx1A+W7R17pm0oKo6icZvlV3KylSIdWEKvXRhhiUqNcGPn4S36CsGAobeb5S5AwzfSYh9oNGBmQyYxyFi9z8dZJhJMsF17f4VXWKHb/sHjkJMFdmNg8o+WtFtq4DYCY6MhmMOUBuwLYQfdrgCGC5Y135nb43KfEYcH1o/PIhFpW/RXvL4z4HWviNl0y5ge51EvhugkHwNuezXBRx/gTiGpDyh//vEvZl+oK72Y7J6WGZE2htorRjmmUjKgLGxpW+hFfmQXbXZuTv77p6w1FhVrh3bWGk0uN6oQhlytVu3jTSHtQUgt1juOO4+5QRhmorST5qT7Fy6YhYm5ryRpAayifgRmQx8ckoLrgVvdZ1exeK9n8PlTp8nSMfV0uK46AEQ4KyEyYYzmkYX1ypAkV6HpX/zE8AGYrxzHHoZry25Lj0CCU+wI7WtgeKH6COYHkcNHt4kdSaIHWhW9CEPeY9QmihbsgwkfqyDtlZqbmwv9ZquoHgnkoR1W2PpNv9D2UmtpC3efa3HNsNyW7ojCSOvc8xuz0duMkv8+u09kkBvB4iw1DevTtuU9WpS4ycfSxpyqg3AZSBznjqfn2a2i/2+yVjptzRBem+OiJpMKkIunRTYifN8ZKHWygnc9fzgS9zzYd7/7BBB6BIQro+0MJmrh4V5gqNWG9s7HI9c5NhgEvLBeHaC3cVnBi9v+rSAYUpWnev8ov9yQ1ApM8o4W1Qxn5fST1RD7ju8eG3QWjnpRXLXDMgFxMzqBy7iqdi0+3m98rWGWljEbRhvjQKT8zaz64XNGema/cy0D9HjSC2v0xGqTVTK5ZuOa405xF5xIG4vCX1pTvnfzNSopgp4oUSkf357uDf+0ohYLnY/3rHcRVx773vmnAicWAX2KqLDf/CyCk99PLR/tRd0eBZIrfu96gMOyXA0LB1N8e/zGxjpzldm2NK6bDYusCxH/s2+R7hCn6SfGO/33pMSkiz2Ae5VQzg2hiupi6Hsaorio+OiFdjKP4obKE5V4ne9RFD+8ZvhFnHlXa6rrk6A/6vr49Yxsf0+eMC9XbWMEwimlE2KIQFHei6lmiSa04ssAPgj0DihsU7bIoRPAqX7ma7pF5EaN3m7eIuOTRFUbRf7Oh22B6z4JbZ4hyI57NjyvYgorFfv75C4LtLybxztDVNChgVllls8iUAyZvgQPuwaEDsHd2rlwJu9yC/X+mmGxiVppkStfS1Sws5QBz1vnkogjClxgU1nA5gjj6SbJdjpk52HD6QHQUzpRCH4clxVEmq41na20sf4UJpIaaOYZa/ND3WdFW0ywax4XBvtVwWrYY/3RC+LW6yYW4wuRmg+xt6Ddi/dz88WJx/oYXBNU6b32renYeeV0UsAJVSUPnjZfvGkgZZFmES+GcnUfHv0xFB+JEY4jpXLih/4ex/9L1tS/yRfmYUo4vxM8MVp79rOOEnBufiCFsdwifU2WCLRnn751wViQqgybrgZIgCT9i1NdiL9m0BXMAORDpaVS2aEWZTmD8Orjs7TonBBrpT2p0nTNpiwDa9BKULMMh32QVX2i7bFcasaArXVson0bD6VbbM5274zGpCViJfUKu2Jm3ok70koke8rV01wtRs51EITu1pL0lGEBr5pJJp+iRZWCXGckZfZ3SqnbuPmFVXQRh3+y07lJ1Xt/hJkUAE4L/fPb0bptvjRQtZiTvinZZ0ishytx/oxz0YNnijPNsReLoFncmGvUMfsW0irE84Nz4ulBsJsfmPDkd/zGrDclNi5F4XqnGb+oYftrcpOGR0ndkkKXBf+zufyrMyGSL3+4boFvKQy/JSPKyFacmKkHRCW3dYOHYFdN9EYwA3KqZkTVkaQQsI+cODj7DTucX6wEb1Y8wio79f6HDol0IpVz+WXleKP/s0tO546MRgQEBEYHvBG+iXFhSnMQ9Udf8wXl4xP0oAGmeRrAHAMtEYYalDsooKgM9Df75tsmALT8DmOEgcFUp2xStgRP8ukDpadUFxM/FmFdT4lFxcTeXtrn66hwCQxg+bjJYN4mGfM6Y3bAg0SmgzXp2qecT0CqzqxmJxvP2e/2kWhsR02FqlOAOgaPM/iRJxfp+KGqyrzVhiXDBlkFAFUjudXYvzNjVAanXL6E5cclC8s9Dl/Zmzk8xB1YWY6zuvc6ZYRdOj9nst2oMtrc5bEpMKQZP95pC0SVblIHv4hts7wSKZHlau4YB3AOOAWYzeYFylumuxfc1+/9fR61zTd37bF4K1pR8eyeeGfnVyZejr/lPzllC3Z9+0whgSwRWqmRKJnwerW+hBXFKd8bb4L9zEClFeAXCM999zfhqJiqCArvkyHw3mQWZu+UIGmSWaAjpSUBEjvTq9c/0AAJaGglZ6a45W5E3BTdUCZUTkzAGHpn2CHLNHppQctefRDcOTAn3VktkNJKD+9fv93IMSDi9xYR8106Gj90O0SZ1Ol/WxlHeCPFaQfU6Dhg8IsALOR7FUjA+f4bwsKKgqL4jR5YrVvqpVomSng0SplV66tjRAWOIwgB1PHb21QilkUMUU1XvxQXxuszLuN+VgWFy9gU3eZNUsR/QpSPRppuImKzlKhjqqVnFVlEMBJ62fsm5vNLXC7bLBx3mPfaFVBrqXKnHAv6kdyl2n45uG2EYVJhb+JzalVOT6O5a2DKZp9UCGu3w9BSJzEu6fttd9VEw4/VySYHGIvfqNlog63B3Ha4q3IIgLmLnAw9WAFhifC3+gi1WdIomFanxgNryeYQvSedcc8JqVwZ6wZ/TRNcIjgisDV9H4SzuY9LzKyaFrtid4Wgu9HScuELia8tyWR6IZ9IdQTnf9TCITTkMT9gHqVkYLBSJWXApOsAc1S8XbMkvHPgLmrwp8qepwRIbjvClVls5kcw4R9g6xPypqpJT4Wue8cfxg7tsNiKQ2hlHMqi9d0eoRbVwNBL1/UVmuKxoWAIHliHMs6i9unQOIWdjZ4CCpFiJvJ+QMv5ZOulGOEJagjBS+oDHERdVyrWitSKxPoDdgMuzUdzrkQg+3vD8ZKfj2e+Cgj3JMVmthE5kpB4mc0Dw2iZm21kPYbYgT1o3OflNWnR/PN+JtOfs882rg5yGNxj8vuZwdgnvNXtAM8gfH/cbxs4qsN1PQFVg/nGzcvWH+0Y6gEro6lgoMrjzFT28j3+tymyYlGrbcU731b4TuQ7N0m1h/1778qMcWI5tSdv90GtyLskPcgsmg1Aeq64EBne/JjqkWScseE02FS1HU4giJ9LiUuqiAmdt0JWKex884rh5r6xv1QDJoh9PU77XJ+bsB5LTm46Pp7viCz6XI29eT6ShScwG+f4XPwyOU2DnjCip6FI9j6EJCazeX6c/nW0yxF2sDcSMKk1w+2hS/k7hJMD/+3I84PBo0ZxM5Bqm9prlDD7CHgOe0wwwesj+uIJhm9oZcrUW6fDAqHb7F4wkBxF+r5yz9jHQTvRDGYhmkHyZITgONx1hrDChuYp0pCIrz1su0WmtHb9SYRQhiIw0cjknKk4nkR7r8GbVX5JKu05rblGGXFNtA9sS99MVnbPTGIKCwLxohU7//gt1ZpFcL2hfZBhAZDEPc59bhHdM/B44YYiL7HbkUUIBUZzYV6FhhOU5cRpAfXNa/RQQCeiB8KyEaNheGWITrWzsmGT5P/goBzoNGcXBLabYmk11593GcOBo3MwY9OXIBoqiM+94VaYfeYWnp0UzDo/RsGQeBvqFRLP966klSC3joGHi4e4Io/8KJiFIBpg8OvtZ9BthLi9PIZBYw1IVYi1P89calkTv7IYD9phQW5klMHCYvxRQh8cZS/U3tQHhi4PQ1r1m03b361jBZaKdun8HcLdFE2Qik1sHppTKIyOmAHlaT+IChiNfpXOWis+MVQUP3GwbDKgb74+p2JpdBV1pl53IbfovT6GkfR8vP29aRJEpb8C9Vcu3DmHPLQR9IFIyaXFXVPu9OvNGgTD/6VL1AUlHPfc7imySpRgW6TIfN0krJDrs0nViA8+Uk7bnubMd8udU9QvQ9+nDAl0f16QNcocwYee0leoCg1t7Q+FOiq10SMRfOKVqP7osXkX9bCBuaR0SCbEkbpuRaJ0CAgfAbdhmbIobGw+PL5oKzJJbC7DHYJ32tTCPDn08uDuexQRX+9w1zARn/JNl5ui+iSrOj1ax5WgbcQCUHj06FfnjJ4hJQDc5Hpmos6GZpyWHCSLbB9E1KUnl8H/A4NxniQcG4xThsyDjogfqfjwOVc5NPH27Twbqv1dErNAzFww0Uzy2yWio4tXRCUTatFy1NLZ7xLviU60XyEOVsGVkh6BeFSr15aSbx5veyKtRQbhdjXor2li9txL5IEAY7Rh0l1IRGdhISZTPh2cQMl14fHipQNEEeyEgzxlVKTkIxWgzZEDyK+dxG12i75XbIOSprSCSET50zg1ogj15ZxM+kTKIQyczz1l7MO/plw8zhuDEtb+qFzoZhgRhGd5RlfWCzs7UgwnazvenEAmH0rMLHcb9DtjJ0aFaI6iA5URyuB/vOaGZnVVPnTBRLqxsHD/skQdUxzZehZyOs4v5t00dort4aZqGyxm/AjeWRklO1alL08VPjLYJamnvAcJls+a9R01HbRlpxZjqs24gTL9br9w8pBg6aHEy/PWvPvxWTnV7HPbjzcct4v7ldQLn1YpPsWPPA4D5fG3PrYOwCMhnkh3LKbnX3aRp55SqWVI/d03HCAC9uDI0M5SGFB4FXQXuhKxF+RmF2W3zFoVuQ+E3qfa8eSsARMYpWFoOl0rG7osxpJ7JI0hN7AmHNtvZVkzpFfJQ//TYHr9YII0vxy8sNTvScpbxr1mgLhUFLf5sU2rIcQXMCXLEvWsLJDhlzzfThheg45YLfRop1sQ6yzcTquJVZl9Qxm94vhYShSK47Vd3bo+S1lo2ojdB0wjRV1Ph5S4XKHVtbwByES9Fv2vuvlVLvXf3XjF0SZDbiIbKp4cMWAWXBfSR7CMkvLDYL7L+3LAv46EGRTYi8m3nhQfcAzWY8EAIDSXhyWdadCHiZISqEYYtwyMlo3AcheNJJNmtQ6CihvXyMdvjFq2PywPYEmdHFfgElEZQnbDQGJ2o98kZkJTLCGk+l2sSX+0hVjyYld9q4oYEbOFGu725+OfwOSEnFdq4KWdM7+eQPPq4GDp5ZVxOp4x9OFiryCV1R4HXCYn+M9uuMr7uhWJFpJdfyXgZY/NVAQbxTF3F7mN3vceeUtDR/eFT7GWAQBLGqn5vcsz7utW+AGsGAj2g1bJGrhNtH08o6ArVXtjqfvXSUplhZl1lAqWR61U1Lwv84mLBCF5l/GiQ/FxjhYPU/GCszRIrwVA/883HF2RrZmwIgif8oXj+nhFu+HfeLADdigVGrj0JpQMnfdQNI5oOjKEOPIT9vzQu6KvSYlyDapPXPWIBtLeoD1vozwoYtJBp94tbSRAMDKERc5oFrbXTC9pO9kV5JJsjwwvHdPv54rMhylgZbg56Lts90nWl0s1TLYllYadymqS4GBpqGwVHBXs2sCWrJNeq2JqMv7czvyOrv/lB9aosVkT2ldKVlFUTaV4bOtfSEPNROl922/UGTHi8P/Y6mA1aIxYRHVJNoZBt+jyDUjYpAba4uEvNck+gJdk6EyYJVXAHzpbgFjDrR3Po0ifF6Fq2gHUNjQstcsmYaMYgziEHO8Rdq0AcZHL407qg+PLCYQjM/wKt7eG4c9zDKDhr4NJhrsxwYarTmCPHIYpLquwMu9JDBexfeDUBXl58VyfD1ayiItB5bq4+76H0jqepbJ64P4NMeRJvNPpZAf7BlM9U6AzDE5Mpwr5uptbAd3Gbt3NEBoxvNPHoTNStVv87wRa6XSDIx5fVTxckUTn0WfQEhrRPfFoVYgBDW7JnMABKD5zka4V9DyGyoVutyEmTWZQxc+9uQfeLxq1FO88zxtPjzaOsq/fnU+A/fvU9Oa00isa4p6iLexU+CPyqSA2Wxp8pBLUzwPsN2zBALVe8kx4/cmC/vG+Shr7Ji4IiTPGncq80xGEb8Fw/HiOSdKxNXIj1fZCOm5U0mUygqk/3wKPt1obaYO8rhqA+WI9wUG/2AAquBEAdc2a70389akyvCRTTGbQyLTumQJ18PxXZ2lSbCRFVqUJdM/PblM9rLw8l4XCn/SrZnKp0WSY+xmx45MZ80Rh+TjvsvjiYJZL0spslp1GiesJN/UBd7S3XKk+wBVegpkyaXVh/e2DzbQlKBVlwhZTIam6qb+N87hTjr9xUZGnpRwyDaHqS9d2qnlPBd1Y/veYJNaXDFeniPr8mDl+Xi04ZVvkwfu0W55wDJbGP/Krpch/iu+gOB13mBspoC7F1vBdP9adPOYLr1BkxLgjGVPhOngKY5kmrBQIbJzcVE5e9LHQIt7mAK2qmBLqSaFzYESJ1UQSy789fM+wV4Y896eSuwVPtH1eYVwDsuGRleChALhmS416OUXhj7C49pwDvOZ6G+20IjxcXmNJdic9bxS0UICouyKsggL+sONrX05bcuj7Az+zJjqUGwlM6v2yiDmz0oQT1ZY5PdO8GPX2z8+tPLfL1Yq/jtgv/f13o8Ku4KfipYEnxvtIGZVrmwltNQB407rxsjHc5RmrivoLfr3YXsqz1v5O5cm9cUFKjsfFmKMK7EQNDwRarACNP3D51hd/p964VW4hXKAzOJFBOxk+hcRZC2tTrZ6xImCKIx3UgGhKCwxaP2RAKacZS04OLqiJDnZcb5e2HK+LSR7o8LvMZLa89tuELW5Fek7xsU/jfmLHVIPnIainWR9X1RVCKZwDAp4clWA67EPzaA4xcPj7sNibF9E/EttwMvU3vgeXXncIofAlwWNGYvGLPsRWTIpFR8y/nKg6j7C7MojabiuTgAAWwajx41Q3yy5sMFLfeaTFdUVQ8D/byHCwpdfFwm5pX7rtycbJ2ZBbl7M1YKR0999mNYtIMmoO/udnJmWF5wXfjV01fzWPeImAzHYw0+N5j7Yoxzm2KX/QtFI2SCuO0vKJCI7fm+dUHMpLYx1EXuCB/eXrEYgOtShKcUWJMRYjtc6S2gpe/ody0VkRczDK2w3VyhIrI0IfNG3eEkUDS+DXqoW6uI8TQ7W1YVDlQqerVga6kZNYJ0Wjjdkk4kNNrKYeAyCzWM7Ks0QBMMQGOBVCNy6lFHgan8ozjCYyMzzHLMalTRoE5iGpLq24WAS7VXmPLj/wJZuqlgEPx506Q28NC0UYrbpNG6d/bbWiNgYoB9ohK+OwwQIlIya1sflF2TE9xUOmoqUT6dJFzOJzBDM2MLtfc8AYTsIzFl1UL75FskIzBQkPazSsmqUwheS6197REZAYjkTrCYC37DY+urBiha+ODdLZuOAr0MciQQp4Q2bI5yw6hGcTg/n/btmTWDb+R4p1Vt8GArulL/HWLCuJvAJCopA+S4hYhmLFCMCuASiZZKsdJmoKfvaeSgdirBF1CW0J5L0T6sKbzBrv9/AWY+MyYI+gFEtrUGY5POfsTE1qfflAKt+pia+eWOwCcAsBQ9ohSbYj3uFG/X3D2u+AnKAdYaf6MJ8/HvwOPuZIsh1S0+i+pEheczzgTAOViJuDT8EwdlTbg8TiOghDGlQAfKyZKdSv7iPvEpu11nKlTfp7uSuOr2z9SEMQ3HLPguu6VIObci9/eX5wCMTAPaVIh70SjN5Dj+mn5MG7wMYMicBlm7bf9zWMqvvahZM1/ApQ0KhEWGQzBPOt9LEyMLrkevHatuLIwACILVeyjYjCyPNZ9H8eLQszH/hyQWheCPIQ5Xn5Y6TBIs9KLfG29cVQFc4Y8NhH+JCkbiu/46USLuUXu5dSuF/nbHY6XmKtmktPBPJ6ngVTO17srP9J9TkwPdv4e6jSS2L7e2b5Q8z+Ih8ouebXsaA+6KtQejI7moTDPc0MdSX7CSjxSOJwxUCLiIpHQ8tb4wDaLDSxrngZDV0GeliqbhZiM5Hl7Ze3LOc7V339Y6gEr8OY8EqC5hOogIb9rm84c2IyD8YEO8h+MwnUTsbaDpOo7H4IRw66oExM6Kja4DC0uoC0ncTSR1ooMqW1UqiYl4ucqAwOzxN9XifdLFf+xM1HvHcor+3HHdhkyXpLaLZFCCoPQsEu4on+bEeU29XH7RWEtPCkjJs0K6T5sZKxMKjHxQn1yYYv8+fzM+WNtGGntB4+9MXWlBVqWVqvOSbsobgfoAQUwzrrtFesegANfcBVyhxN0lweFJBFhtVikUsN7a/wF0WJv5rHyErR+b20oQJ+kFg6PzZOc7EwU3VvTpuJGpX3tqZT+LcQFLzXE2r2VDa6CABJnu7NQ8C6lD7Wkp3ADONH9IsawbrPM5/OkTWmUR7oWdw633tFdFl7NpfaRqy4sQhJB8QnsDQZxL/M/he+yNyoJc1LcFkaRR6U4q+w/l/pyAp3Y/RiFVZqe1fLE3OSvhvoFepVxmolrSaTr6k73xLxxwz2vj+oNF0wvboEiqEfGI79ErEDzOTTXEGfGQt2TE3CeQv3G9x28N/0RUUv8tYXYD6RaWy8XjgGniEad6UxJMNjw2q5DKHTjng7NVT4eTTfUHIZoe/4/cP7SIjRkNfZ0FWgxAbl3X9vAPQN9NvZRo4OoGEDyRtN6hEP4I6imJp44FHQ60PvQEu2M9yryUEXc2NHtlGTgy/Vt5x/7DKyuvlrMqm/Y6HFYRgfwzmSC5YzT/+/28YHnvChGWU2oarb/BmcB7ViFevq66faLFVGM6QZ51QCTEDYLjPmXHK+11qq7AceoxxvjdTOOKD3yYLSceNX4KapHE26KvQXMawfbryLrej+/8RJt8obu/PAjtMeR8VfquNGP9OYlydngI6jWCjlci5k33cTfowWvuvkXRYHwYaQE6w/g91540mzqwibE5Wr0mYP4mq8QS5kLq2hqNmKZ1IcUm/KaC2JQ1/26o1gDk/rrgN026vtPsaV3X2bppB8CgZV8dot88fyDZfx223urEyzsmssHCHmT6MawLQoqW40DfvlT+7/lHpqdOz5E3orxz3xBg9AZk4jbj0DUQDuR423WOlh6xVBAWtoL4VEjCXcyczjdy/b6a1u1ghIFO0VDuH1vg2aKA8Ps38nUwQZl35RgTyK2OlLgCRt78qDpMlfZ5rPJ6BqTPDzp42uPTHl9KXD3sR6hhGzaLtsfsJgoAqtR2BNQ86AxYssUslatZ6/6RgfWeU4HfVGOpXzW8ZKvcfUD4acRtV32w3V/9OxBAkiX19gBCpT4zTxeIxDHmBJGwPVEKVBiaLXYWIV5saTUJjKkXAqOqJJz97WLDpsmONlvUDuj2lf7j/GWeAv87GIobX2dmlY7M9u4cFcjDgExJ8x1zK4jZ5asSpN+Ev7igS+FNOgnzWzHAxgwd6YfsMCypJ9UFP0AaZpl4N5TZQ3g1fxGDzy5GcUBZqNtIQBGSZ5+BbIt34HToL3rukNDIU71X6TZggydZ4DeBbXfNKK9l8YIgOtKjABtm6LJnhKOkhzC4+5eCaEurP3TyAgl9LwKNGmEnjDDjdNF0Eq1aBpmcK5t7GBUvBO92aTDniYy02NQjy/Jk+9/Wx9dYvH38O/FVTzwfx8vSay3zbsD55iMDo0zesE4jABBuPtWV3UskcM97BgKtHXcjKhwPOA/wqU4sa+Awad6KLIM+PPaGqGnZGCojevfTc3CO3Al6CnQ9PnHG0P2HIfvZJ86Uiya0SKZp7XKzBkoT+gV95+B/r177Vf3uLTz6yx83NFSGuqrAlH+F0Lq3//nJ9SZ7hUL+ApN+WxZd5f9IXufBHkATqu81Q5Bf8LxH4y8xTmoihK1RUBVwyCAUbHEVmFVEuj6IXqOhY+Vzd2BhLyF3nFfLL/HxSzAT2oV3sedO/7AwJnhAbHvH5aRRl+l1Y/FoYBC7chKp8SlJmzY/JCrh+XCfV11yVJ43lfFmFxmJfuYxpF3rN+y7U/QwEXHXQqE52qcnpLitPCczI7EYsQUsv6XdZOxRjXLehh0Tq9St2n6ochdmL6nXL8kmbFjUI4ujGD1bAq74XIGZtb6QPabGZe0QwIn27TXMx7JcESExi9iADMaZ8ikHW8QATAA3evg2bgT5Xk6rctGLOd/LR2CX/VUJSZl33z3G8Zvib6JaHKSk73N4LC97qFxz4+7pN1xmCmgbTjEVBvfC7w58Ty0YjCK8gKTtkbGmLaPq9cZxaGfwgpDNf2C5Ulz0TiIjWKRCJx25smnoYdxjSBbQS6KEeOw/tPPWZZQOwPOON55B5WNea/eGp4YVRrpeFQ+DPa6L2AxW8o+RSNWhDbRaV9M+NZbIe8qUnEJKRPreBfEatsz/UbK16GCe6TA6dMx+Pct00w/AUoKTodQ7UEhrSeGt8yc1u/lENIUlNLw9kMehVjb2zf4ovTv9UQd+4Cr6R2iVVENAQre4QpCEdxhWN7aYBKFRqmFBn6EhFRUCy5Dwm5WTTq5LT41ACbvxP/MawUukDtAm1DFOxc03JNNpBmMIDozGIatH+NXls/wT3PRupps19EtyQQ9SHsKV/QJ/EVhDeWQYoTjy5ndpOYIVnjFNTJalD1AlJTtFE/vMYABjZ9+LRFifPxBgO9/ndu+DvK2pdObvij2D9sVETnPVWNkACOMndk5K19CqnRXMIFXpyS8/+7dIPOUtbKffVCNly4+KFhNr0mF0tVbgsullFhV46yOVzlWqSw3SuRjanqAAlR0M6r3EtI3PvDeUm84vA77pESITF0MqTWpWjPckep/e/CjV8PH57nZwxvdWiXX4QQl1H6e1zzyVV9CLxyicm+ti5URnGd4d1ZcPSn9oXjLzmtpl1Sq482UABVa4gI+QLSKsbLAoylIPmR7NFe9oAr42Tci4CeLIk6LzplfzqeeuVoNWdl5nNxwhjP9mx8U1VhVWXZgyUI+xMgYnBr06IAdnzEf4bhOkN8ZUhEcX06IY7V+o2NW8sdRZkUbrIS662ra4iYywlk0zZjhay5a1CMqwmfBLSjSG5a6oq7zQcs+cVxzXc8CGGNCP2smZosUYrl660Pp52wJR8Y00dP8j/XaG/s38Redw7YsD+7X7Gd8IsPiMSpXbsXqlzP8vRdSFa+gjC4gv9w9qFMoq45M3d4NycFJy0IWygncGp6bbdl0uGqcH+A61KMv98TWTKVoKXU5b3nrcL5L7Hn3e4oCl70pY9tt1KGqswEhmgYLusFAdyMOK8VMjA2U0g6qsCoxTaQM7cLyEU5sjPyrLCpGkC4nzNoSZ3jpz1XlTKlPXozY/cO+iuJJlj5NrMkV/4OkIUmZVi2brac30tyeHEKV0soEzKiIJteW/iPikU83WC21c9CzjitacRxqg5WDfOC9gwI0Y3dWOCR4TPpwXoyH+hI47dO2IcVbG6ZTaC8zxPGujg95kpcpurOeV/+cHT7p6hmzSnyVkn22befRjSX1qWsm0KQCv2Jwqh5i8sVzkQhyTr/3Zr2VVucurIIY18ZL5LL1wyvl2Nl4RRld/HI2lOczIQxC5wRQML9RKfgsU6iZVYfZ+OYLfKntp6FDU0IV/9QTlIic0z+ajgQ58Oom7R8MK9Rid4iIPdCYowQ7G8nFaLVxBnIkVSymN47oFAV5oh8lz3ekDGpZmqxNYF6lKvl2TKCSMs7ee+INpvm3wfLscNWs0vjlUfG+dzbHZFLu/0YO4hb5THtfWBJgABd3HGi0FWZ4/UTgeeQs+DJAGXFKEZvAAAixSi2JUs6FdDtEhwZe7o8hx3PeEwlcw4F19Q5+RHr/k3jBYKIHwj94TebpWIKGexeSGt+Gwevde8rFoA2mKnkKPSVX0Z9dC452FSSaGJyiP7WiOZSoM5dCV+wbUkpG5NvQaOO7c289YITiCBBGhXyVo/dAunbYjAVggclTjehiWsIlexhuGpD9Lr7r6m13msRolGJkU6PRMgxQ/hPxZRW7yhu8dRX9zFRvqDv14yu9lpwxljGg74B9F7RJvXr+a2vzgXE5lLdYTuSsK+lRVdCKQHu3lKh4zwLEa+AQ/CVKtkcg6EC67sipRgshERkx0WkNxYN6zPBCrY+4cVulEdmuCKGMPjzh9uJCDfzDnDZhWESZKUNiVgPY8kv8kNr+pugc+/YbeIlq18inrJoLqLWjgyMzCWI+tW57cLM/VdXam2lE9VulsxU0LzqSug3fqtKNQBLsSml7ata4cx+ZV1UsPM1nWOqlZ+SqBNk7LsELmqjLn2dXm0CNpFQRf/BiNhlgcxXx1Mt/6OjNjTLrCZMLWDUpLMp0yQvmNIcdSgu20dknedLbehhZpZMsgqy+TS1f8RZ+usfYlVk6RI5vOlHJb5FtXQWjiWLd5SZ6KKdRylaBSzhUI5MopP/TLYRNuYdIbKoqFzFbBcB3PH3OujdNYnD88l4dIFU1uEWhvgmV8cFwl6t/VzY7eXazLWQ2hjaS6XrzBeIouVAr/lSRKWhZXIG7vHiG18I2pgtHUTwZN8BCPztqDCwY9Oayhcdy9jgNM1SJfMuCC4+OpCIM8uTXcUNKcm/OrkxWtXQ9MhLFY4N6MVpNuXNreSU4schldpBNK4a+gWllNJDFrIejG8kYZikFPwdocjzUlbDW/4XBNS4Zg+feVSrpl1ZiVXDCSMRGBV5CgXL1nqKGEnJkrZpuoiHdH42siXvYskfJ85ktX1ScZNxCXNQqDJrzJU+q4WJ15HfQNmx7Visqjo4ugG5NY18SvywGdGy2NKI1UCYV5u1kbN1FLU3jBgAELSQKCQTH3yPjAa2jTpPbhT8XmqPfS+0cFOUvFZjs1LnOQo2uMXhwER49aH0doVZEpmKa8oWOSbMtKYasgdg9hxJqVlRZ4+I2/UCZ/OIquXdB4gOZgBglomQw0ACkWAlQFFMHpGdV3t+nOfKsQIYQI/uRijoPEt/XBJsa25qN1KgX6eYdArcZfgyoua98rYaY9eAU4DFhpDuZePK+tTt6Hq7D9lbxfoFgIgSXe3OOUyM9IOvIBxAnyRj/YZ++2vyma3dIBjKr2EI43+uYcqxXnBOjG8lkkN2fc5B08mnVHtvWzQDOJmL6s28yKL2PAjCU/XiY8VGWnVwSAcIaTkL+nSaw5EqicldG3kQpMH3wJYtA9xxz3nf8PTk2kn9VabQPNblkJrfsXvd6AOkBnkoFX/y4ESXnTcWCdALLH2DYhgCEeBUwtxkPL6saR2U2ZnRYLvpNfVKU55daA7oelrOy1WdyK3vlF7XoDnvkeCAK1dFjghj+BzEZleEUG9C8EKafNynP0NnT1sQVqr2ztpvayxpItqR+ly5Pr/Afa22AhSZ5AcwF7knJpNAIVeRe80DfAam3NCcqUCmatINPyPxgsbXO01RgxArmExdxaygkKtwaGadIm0rJG7bxUc4rL8Gkfm0EK2/Yuw19AtarjTPS16889w/3obCLENcEI8ijdn2Ki7gioaYzJ423nE6UdzLqFLQaokGVXv63dTNGxzhn13ungI+63QjZMY0x8cBa8Nod+9CN3q4Sfs0zrXXs1U6heLYo71ZJaAmCxYB8WFSeXkrLCTEDSjVs4cBzXSSsTdaCbN/wO096ZzgiWECIKQ8CEOtQIsgoD6rrbxTaPD29JHQ8c/xu4tG619UVyRNkAA8djYvNvHLUdcWm7Jf7PgR08Y9E8VY/Pb8RbfPuXnwsA9L0KY/c72bXvM7UulMCopgY+iH/EIlLKFPngXdOHINCIzUmPxWAZLR4ASA3cRbiGw7kszD6rtpHLsVReGKMvudBrJZvAmfeAOP0aYTktSFTufiM7hZj327pHZxb18bqqNuwHvNKTXd0SXwPLJ1VqIIZVbeO/3pbVz64Cuq8nhHsx06B/Wt6a7YhIQ0P7PpXt+p/0jpGY1HgYOdKRz2GyRKBP/bdZzlzxNwtobUl0+Rn202eGidQVREk2G3PqDdbe8mYzAjeFFmSQ3PJiSrKi/6AQIaONttVhuSA9YBUdX0jDvSSwCZ14pR7DQQebww0JdQabWqd+AQ4axt0BAxggKHDgzbsAktBzN0pyPH53/r8ImP7rx4I1Ha9TCJI6xhrrn2MsmLs6gnb9lsWHmBlEJonUG/5MGyPfBjpjHPGoPwA9ijQqtabkMN4gXc+b893t0xhulmBl3A+3XVJaE4+PFKvhkqIr7crBtTrS6snIMJOTxZEOY0lHojbvvQU4YdXqnbDXvokUWSGp8CplhnU3bMZmqlwHTQclRNthHVPt0l1PVirVU7geotginAHan6vPHAeubzzFAg1+PvzyXa3T/xNEf6BCmTxtZDQeZ8H0g4D/jT8A82aMcCbUGVz27EF1nqmr7oKIORLAnxtF6uOxpdMoL27pNBgZKqPqIY8aHvGQPYRoeeNmUDJaBfl+nBSZnl7/5oWR+ZHoJjDwGMlHFWGAWJVTwlKo0CwprQL9AXxyNfYGS1XdLkOB8E8U4Jiab5IpuM98+oOHBFMeN6ZRQexcFKjH3C5mAaMYL0FGmeGFE0lbw42IC/jCSe2bXbyrYxUBa/2XriJ4yFXoR/OEu3xuN/HZTDnJ4xb2WiSoMsj8TaAOagFzgLoDYSQ7uQ/GJcSO1KgYD2b8Y/tYLmJJMfD/As5Zysvw09/pbdT8RgxJVb/jedycKpKdI4ln/WWa3Q7Gj7EYxF86HMvxF7BAKSUObe9hz/glzjrHgXW7Tku8B5EKzVRUwcAGV5sg0oZ6ccWJJ2UZ7RunkIS0vscRFxmmmgUTM1ThsGSlfir/15+Snv2WpM25cI0Ed5k/3CFKLl4/CiJiQaV8zg9u09app3ZtJN5D2CJKJOvxKboRIcyzBB6V3M8LFTpwAAA"],
  ["/media/bookvyo-module-5c4d16f1.webp", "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"]
]);
function bookvyoGraphic(path, method) {
  if (method !== "GET" && method !== "HEAD") return new Response(null, { status: 405, headers: { Allow: "GET, HEAD" } });
  const data = BOOKVYO_GRAPHICS.get(path);
  const bytes = method === "HEAD" ? null : Uint8Array.from(atob(data), char => char.charCodeAt(0));
  return new Response(bytes, { headers: { "content-type": path.endsWith(".jpg") ? "image/jpeg" : "image/webp", "cache-control": "public, max-age=31536000, immutable", "x-content-type-options": "nosniff" } });
}
function chipArt({ tag = "10:30 AM", small = false } = {}) {
  if (small) return `<figure class="bv-meeting-art"><img src="/media/bookvyo-module-5c4d16f1.webp" width="360" height="204" alt="" decoding="async"><figcaption><span>Duration</span><b>${esc(tag)}</b></figcaption></figure>`;
  return `<figure class="bv-hero-art" aria-label="Example booking route"><img src="/media/bookvyo-routing-39ed942e.webp" alt="A brushed-metal routing switch lights a single lime path to a 10:30 AM appointment." width="881" height="626" fetchpriority="high" decoding="async"><figcaption><span class="bv-art-label">Example booking</span><span class="bv-route-summary">Verified guest <i aria-hidden="true"></i> Sales team <i aria-hidden="true"></i> <strong>10:30 AM</strong></span></figcaption></figure>`;
}
var LANDING_CSS = `
.top{position:sticky;top:0;z-index:10;background:rgba(11,12,15,.86);backdrop-filter:blur(12px);border-bottom:1px solid var(--line)}
.top .in{max-width:1200px;margin:0 auto;padding:16px 24px;display:flex;align-items:center;justify-content:space-between;gap:20px}
.top nav{display:flex;gap:28px;align-items:center;font-weight:600;font-size:15px}
.top nav a{text-decoration:none;color:var(--muted)}.top nav a:hover{color:var(--text)}
.top .acts{display:flex;gap:18px;align-items:center}
.top .acts a.plain{text-decoration:none;font-weight:600;font-size:15px;white-space:nowrap}.top .btn{white-space:nowrap}
.hero{max-width:1200px;margin:0 auto;padding:72px 24px 40px;display:grid;grid-template-columns:1.05fr .95fr;gap:40px;align-items:center}
h1{margin:0;font:800 clamp(44px,6vw,80px)/1.02 var(--sans);letter-spacing:-.045em}
h1 span{color:var(--lime)}
.lede{font-size:clamp(18px,1.6vw,21px);line-height:1.5;color:var(--muted);margin:22px 0 32px;max-width:520px}
.ctas{display:flex;gap:14px;flex-wrap:wrap}
.bv-hero-art{margin:0;min-width:0;width:100%;align-self:center;overflow:hidden;border-radius:18px;background:#101215;border:1px solid #2b3037;box-shadow:0 18px 42px -27px #000}
.bv-hero-art>img{display:block;width:100%;height:auto;aspect-ratio:881/626}
.bv-hero-art figcaption{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px 14px;padding:13px 16px;border-top:1px solid #2b3037;background:#111318;line-height:1.4}
.bv-art-label{font:600 12px var(--sans);color:#a5a9b2}
.bv-route-summary{display:inline-flex;align-items:center;gap:7px;color:#e5e8eb;font:600 12px var(--sans)}
.bv-route-summary i{width:12px;height:1px;position:relative;background:#666c76}
.bv-route-summary i::after{content:"";position:absolute;right:0;top:-2px;width:4px;height:4px;border:solid #858b95;border-width:1px 1px 0 0;transform:rotate(45deg)}
.bv-route-summary strong{font:600 12px var(--mono);color:var(--lime)}
.bv-rule-map{margin:0;min-width:0;padding:clamp(18px,2.3vw,30px);border:1px solid var(--line);border-radius:16px;background-color:#101216;background-image:radial-gradient(#30343d 1px,transparent 1px);background-size:17px 17px}
.bv-rule-origin{display:inline-flex;align-items:center;gap:9px;padding:7px 14px 7px 7px;border:1px solid #545066;border-radius:10px;background:#1c1c24;color:var(--text);font-size:14px;position:relative;z-index:1}
.bv-rule-origin>span{display:flex}.bv-rule-origin .ico{width:27px;height:27px;border-radius:6px}.bv-rule-origin svg{width:17px;height:17px}
.bv-rule-list{list-style:none;margin:0;padding:16px 0 0 38px;display:grid;gap:10px}
.bv-rule-list li{position:relative;min-height:48px;display:flex;align-items:center;justify-content:space-between;gap:8px 12px;flex-wrap:wrap;padding:10px 12px;border:1px solid #353943;border-radius:9px;background:#191c22;font-size:14px;line-height:1.35}
.bv-rule-list li:before{content:"";position:absolute;left:-21px;width:19px;top:calc(-50% - 12px);height:calc(100% + 12px);border:solid #656473;border-width:0 0 1px 1px;border-radius:0 0 0 5px}
.bv-rule-list li:first-child:before{height:calc(50% + 18px);top:-18px;border-color:#bdde55}
.bv-rule-list li:after{content:"";position:absolute;top:50%;left:-4px;width:6px;height:6px;transform:translateY(-50%);border-radius:50%;background:#88849f}
.bv-rule-list li>span{color:#b8bec7}.bv-rule-list b{color:#f0f1f4}.bv-rule-list .bv-picked{border-color:#637638;background:#1b2017}.bv-rule-list .bv-picked:after{background:var(--lime)}.bv-rule-list .bv-picked b{color:var(--lime)}
@media(min-width:901px){.hero{grid-template-columns:minmax(0,.94fr) minmax(0,1.06fr);gap:32px}}
@media(max-width:480px){.bv-hero-art figcaption{padding:10px 13px;gap:5px 10px}.bv-rule-map{padding:16px}.bv-rule-list{padding-left:29px}.bv-rule-list li:before{left:-13px;width:11px}}
.flow{max-width:1200px;margin:0 auto 40px;padding:0 24px}
.flow .card{padding:26px 28px;display:grid;grid-template-columns:240px repeat(3,1fr);gap:24px;align-items:start}
.flow h2{margin:0;font-size:20px;letter-spacing:-.02em}
.flow .n{font:600 13px var(--mono);color:var(--lime);display:block;margin-bottom:8px}
.flow b{display:block;font-size:18px;margin-bottom:4px}
.flow p{margin:0;color:var(--muted);font-size:15px}
.sec{max-width:1200px;margin:0 auto;padding:60px 24px;border-top:1px solid var(--line)}
.sec h2{font:800 clamp(30px,3.4vw,44px)/1.08 var(--sans);letter-spacing:-.035em;margin:8px 0 14px;max-width:760px}
.sec .lede{margin-top:0}
.cards{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin-top:28px}
.cards .card{padding:22px}
.cards b{display:block;font-size:18px;margin:10px 0 6px}
.cards p{margin:0;color:var(--muted);font-size:15px}
.ico{width:40px;height:40px;border-radius:10px;display:grid;place-items:center;background:var(--lime-soft);color:var(--lime)}
.ico.lav{background:var(--lav-soft);color:var(--lav)}
.ico svg{width:22px;height:22px;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.route{display:grid;grid-template-columns:1fr 1fr;gap:28px;align-items:center}
.rules{padding:22px;display:grid;gap:10px}
.rule{display:flex;align-items:center;gap:12px;padding:14px 16px;background:var(--panel2);border:1px solid var(--line);border-radius:12px;font-size:15px}
.rule .mono{color:var(--muted);font-size:13px}
.rule .arrow{color:var(--dim)}
.price{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-top:28px}
.price .card{padding:26px}
.price .amt{font:800 48px/1 var(--sans);letter-spacing:-.04em;margin:10px 0 4px}
.price .amt small{font-size:17px;color:var(--muted);font-weight:600;letter-spacing:0}
.price ul{list-style:none;padding:0;margin:18px 0 22px;display:grid;gap:8px;color:var(--muted);font-size:15px}
.price li::before{content:"";display:inline-block;width:7px;height:7px;border-radius:2px;background:var(--lime);margin-right:10px;vertical-align:2px}
.price .card.hi{border-color:rgba(212,247,90,.45)}
.preview{margin-top:28px;padding:18px;overflow:hidden}
.preview .bar{display:flex;justify-content:space-between;align-items:center;margin-bottom:14px}
.pv-stats{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}
.pv-stats div{background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:14px}
.pv-stats span{display:block;color:var(--muted);font-size:13px}
.pv-stats b{font-size:28px;letter-spacing:-.03em}
.pv-rows{margin-top:12px;display:grid;gap:8px}
.pv-rows div{display:grid;grid-template-columns:90px 1fr auto;gap:12px;align-items:center;background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:12px 14px;font-size:15px}
footer{max-width:1200px;margin:0 auto;padding:26px 24px 50px;color:var(--muted);font-size:14px;display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;border-top:1px solid var(--line)}
footer a{text-decoration:none}footer a:hover{color:var(--text)}
@media(max-width:900px){.top nav{display:none}.top .in{padding:14px 18px}.top .acts{gap:14px}.hero{grid-template-columns:1fr;padding-top:40px}.flow .card{grid-template-columns:1fr}.cards,.price,.route{grid-template-columns:1fr}.pv-stats{grid-template-columns:1fr 1fr 1fr}.pv-stats b{font-size:22px}}
@media(max-width:360px){.top .in{padding-inline:12px;gap:8px}.top .logo{font-size:21px;gap:5px}.top .logo svg{width:29px}.top .acts{gap:8px}.top .acts .btn{padding-inline:10px}.pv-rows div{grid-template-columns:1fr auto;gap:5px 8px}.pv-rows div>span:nth-child(2){grid-column:1/-1;grid-row:2}.pv-stats{gap:5px}.pv-stats div{min-width:0;padding:7px}.pv-stats span{overflow-wrap:anywhere}}
`;
var I = {
  shield: '<path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"/><path d="M9 12l2 2 4-4"/>',
  cal: '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4"/>',
  bell: '<path d="M6 16V11a6 6 0 0112 0v5l2 2H4z"/><path d="M10 21h4"/>',
  route: '<circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="6" r="2.5"/><circle cx="12" cy="19" r="2.5"/><path d="M6 8.5v2a3 3 0 003 3h6a3 3 0 003-3v-2M12 13.5v3"/>',
  users: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20a6.5 6.5 0 0113 0M16 4.5a3.5 3.5 0 010 7M18 14a6 6 0 013.5 6"/>',
  code: '<path d="M8 8l-4 4 4 4M16 8l4 4-4 4M13.5 5l-3 14"/>'
};
var ico = (k, lav) => `<span class="ico${lav ? " lav" : ""}"><svg viewBox="0 0 24 24">${I[k]}</svg></span>`;
function landingPage(env, demoUrl) {
  const gh = env.GITHUB_URL || "https://github.com/Danishdude45/bookvyo";
  const tryHref = demoUrl || "#product";
  return page({
    title: "Bookvyo: One link. The right host. Booked.",
    css: LANDING_CSS,
    shareHead: `<meta property="og:image" content="https://bookvyo.com/media/bookvyo-share-03e01917.jpg">
<meta property="og:image:type" content="image/jpeg">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:secure_url" content="https://bookvyo.com/media/bookvyo-share-03e01917.jpg">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:image" content="https://bookvyo.com/media/bookvyo-share-03e01917.jpg">
<meta property="og:type" content="website">
<meta property="og:title" content="Bookvyo | One link. The right host. Booked.">
<meta property="og:url" content="https://bookvyo.com/">
<meta property="og:description" content="Share one booking link. Guests verify their email before a meeting reaches your calendar.">
<meta property="og:site_name" content="Bookvyo">
<meta property="og:image:alt" content="Bookvyo. One link. The right host. Booked. A lime signal runs through a metal switchboard to a 10:30 AM appointment.">
<meta name="twitter:title" content="Bookvyo | One link. The right host. Booked.">
<meta name="twitter:description" content="Share one booking link. Guests verify their email before a meeting reaches your calendar.">
<meta name="twitter:image:alt" content="Bookvyo. One link. The right host. Booked. A lime signal runs through a metal switchboard to a 10:30 AM appointment.">
<link rel="canonical" href="https://bookvyo.com/">
<link rel="image_src" href="https://bookvyo.com/media/bookvyo-share-03e01917.jpg">`,
    body: `<header class="top"><div class="in">${LOGO}
<nav aria-label="Main"><a href="#product">Product</a><a href="#routing">Routing</a><a href="#teams">Teams</a></nav>
<div class="acts"><a class="plain" href="/login">Log in</a><a class="btn small" href="${hosted(env) ? "/signup" : "#teams"}">Get started</a></div></div></header>
<main>
<section class="hero"><div>
<h1>One link.<br>The right host.<br><span>Booked.</span></h1>
<p class="lede">Qualify each lead, match them with a host, and book a time in one flow.</p>
<div class="ctas"><a class="btn" href="${esc(tryHref)}">Try a booking</a><a class="btn ghost" href="#workspace">Watch the walkthrough</a></div>
</div>${chipArt()}</section>
<section class="flow" aria-label="How it works"><div class="card">
<h2>From form<br>to calendar</h2>
<div><span class="n">01</span><b>Qualify</b><p>Every booker passes a bot check and confirms a code sent to their email.</p></div>
<div><span class="n">02</span><b>Route</b><p>Send each lead to the right person by their answers.</p></div>
<div><span class="n">03</span><b>Book</b><p>The meeting lands on Google or Microsoft 365 with a video link.</p></div>
</div></section>

<section class="sec" id="product"><p class="eyebrow">Product</p>
<h2>Spammers never see your calendar.</h2>
<p class="lede">Post your link anywhere. Nothing lands on your calendar until a real person confirms it.</p>
<div class="cards">
<div class="card">${ico("shield")}<b>A gate on every link</b><p>Bot check, rate limits, a block list and a 6-digit email code. Fake emails never book.</p></div>
<div class="card">${ico("cal", 1)}<b>Google + Microsoft 365</b><p>Reads your busy times and adds each booking with a Meet or Teams link.</p></div>
<div class="card">${ico("bell")}<b>Reminders that go out</b><p>Confirmation, then reminders 24 hours and 1 hour before. Cancel or reschedule from one link.</p></div>
</div>
<div class="card preview" id="workspace" style="padding:0;overflow:hidden;scroll-margin-top:90px;position:relative"><video controls playsinline preload="none" poster="/media/walkthrough.jpg" aria-label="Bookvyo walkthrough video" style="display:block;width:100%;aspect-ratio:16/9;background:#0a0b0e"><source src="/media/walkthrough.mp4" type="video/mp4"></video><button type="button" id="bv-play" aria-label="Play the walkthrough video" style="position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:16px;background:rgba(10,11,14,.38);border:0;cursor:pointer;padding:0;font:inherit"><span style="display:grid;place-items:center;width:clamp(64px,9vw,104px);height:clamp(64px,9vw,104px);border-radius:50%;background:#d4f75a;box-shadow:0 12px 44px rgba(0,0,0,.55)"><svg viewBox="0 0 24 24" style="width:42%;height:42%;margin-left:6%" aria-hidden="true"><path d="M7 4.5v15l12.5-7.5z" fill="#15171c"/></svg></span><span style="background:rgba(10,11,14,.82);color:#fff;font-weight:700;font-size:15px;padding:8px 16px;border-radius:999px">Watch the walkthrough \xB7 1:12</span></button></div>
<script>(function(){var b=document.getElementById("bv-play"),v=b&&b.parentNode.querySelector("video");if(!v)return;b.addEventListener("click",function(){v.play()});v.addEventListener("play",function(){b.style.display="none"})})();<\/script>
<div class="card preview"><div class="bar"><b>Your workspace</b><span class="pill lav">Sample data</span></div>
<div class="pv-stats"><div><span>Page visits</span><b>212</b></div><div><span>Meetings booked</span><b>38</b></div><div><span>Booking rate</span><b>18%</b></div></div>
<div class="pv-rows"><div><span class="mono">10:30 AM</span><span>Intro call \xB7 Dana Price</span><span class="pill ok">Confirmed</span></div>
<div><span class="mono">1:00 PM</span><span>Product demo \xB7 Leo Grant</span><span class="pill ok">Confirmed</span></div>
<div><span class="mono">3:15 PM</span><span>Stopped at the gate \xB7 bot check failed</span><span class="pill bad">Blocked</span></div></div></div>
</section>

<section class="sec" id="routing"><div class="route"><div><p class="eyebrow">Routing <span class="pill lav" style="margin-left:8px">Coming next</span></p>
<h2>The right host, every time.</h2>
<p class="lede">Ask a few questions before anyone sees a calendar. Rules send each lead to the right person or team, round robin inside the team.</p></div>
<figure class="bv-rule-map" aria-label="Example routing rules">
<div class="bv-rule-origin"><span aria-hidden="true">${ico("route", 1)}</span><b>Incoming lead</b></div>
<ul class="bv-rule-list">
<li class="bv-picked"><span>Company size &gt; 50</span><b>Sales team</b></li>
<li><span>Wants support</span><b>Success team</b></li>
<li><span>Not a fit</span><b>No calendar shown</b></li>
</ul></figure></div></section>

<section class="sec" id="teams"><p class="eyebrow">Teams</p>
<h2>$9 a month. Your whole team.</h2>
<p class="lede">No per-seat pricing. Or run it yourself for free.</p>
<div class="price">
<div class="card">${ico("code", 1)}<b style="display:block;font-size:20px;margin-top:12px">Open source</b><div class="amt">Free</div>
<ul><li>MIT license</li><li>Deploy on your own Cloudflare</li><li>Every feature included</li></ul>
<a class="btn ghost" href="${esc(gh)}">Get it on GitHub</a></div>
<div class="card hi">${ico("users")}<b style="display:block;font-size:20px;margin-top:12px">Hosted</b><div class="amt">$9 <small>/ month, any team size</small></div>
<ul><li>We run it on bookvyo.com</li><li>Google + Microsoft calendars</li><li>Reminders and the spam gate</li></ul>
${hosted(env) ? '<a class="btn" href="/signup">Start 14 days free</a><p class="hint">No card needed to start. Cancel any time.</p>' : `<a class="btn" href="${esc(tryHref)}">Try a booking first</a><p class="hint">Hosted at bookvyo.com.</p>`}</div>
</div></section>
</main>
<footer><span>${LOGO_SVG.replace("<svg", '<svg style="width:28px;height:14px;vertical-align:-2px;margin-right:8px"')}Bookvyo is the scheduling half of <a href="https://mailvyo.com">Mailvyo</a>.</span><span><a href="${esc(gh)}">GitHub</a> \xB7 <a href="/privacy">Privacy</a></span></footer>`
  });
}
function privacyPage() {
  return page({
    title: "Privacy \xB7 Bookvyo",
    css: ".doc{max-width:720px;margin:0 auto;padding:40px 22px}.doc p{color:var(--muted)}h1{letter-spacing:-.035em}",
    body: `<main class="doc">${LOGO}<h1>Privacy</h1>
<p>When you book a meeting, Bookvyo stores your name, email, the time you picked and anything you type in the notes, so the host can meet you. Your IP address is kept for spam protection.</p>
<p>Hosts who connect Google or Microsoft calendars give Bookvyo access to read busy times and create events for bookings. Calendar access tokens are stored encrypted and are used for nothing else. Event details are not stored beyond busy times.</p>
<p>We do not sell data or use it for ads. To have your data removed, email the host you booked with or write to legal@mtaa.ai.</p></main>`
  });
}
var PUB_CSS = `
.pub{max-width:1200px;margin:0 auto;padding:20px 20px 60px}
.pub-top{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:26px}
.by{font-size:13px;color:var(--muted);text-decoration:none}
.by:hover{color:var(--text)}
`;
function initials(n) {
  return String(n || "?").trim().split(/\s+/).slice(0, 2).map((w) => w[0]).join("").toUpperCase();
}
var avatarHtml = (name, size) => `<span class="avatar" style="width:${size}px;height:${size}px;font-size:${Math.round(size * 0.4)}px;background:var(--lime)">${esc(initials(name))}</span>`;
var hostAv = (h, size) => h.photo_v ? `<img class="avatar" src="/photo/${h.id}?v=${h.photo_v}" alt="" width="${size}" height="${size}" style="width:${size}px;height:${size}px;object-fit:cover">` : avatarHtml(h.name, size);
function profilePage(env, account, member, events) {
  return page({
    theme: account.theme,
    title: `Book time with ${member.name}`,
    css: PUB_CSS + `.host{display:flex;align-items:center;gap:16px;margin-bottom:8px}.host h1{font:800 clamp(30px,4vw,44px)/1.05 var(--sans);letter-spacing:-.04em;margin:0}
.list{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:14px;margin-top:26px}
.ev{display:flex;flex-direction:column;gap:6px;padding:22px;text-decoration:none;transition:border-color .15s}
.ev:hover{border-color:var(--lime)}.ev b{font-size:20px;letter-spacing:-.02em}.ev .go{margin-top:10px;color:var(--lime);font-weight:700}`,
    body: `<div class="pub"><div class="pub-top">${LOGO}<a class="by" href="/">Scheduling by Bookvyo</a></div>
<p class="eyebrow">Booking with ${esc(account.name)}</p>
<div class="host">${avatarHtml(member.name, 52)}<h1>${esc(member.name)}</h1></div>
<div class="list">${events.length ? events.map(
      (e) => `<a class="card ev" href="/${esc(account.handle)}/${esc(e.slug)}"><b>${esc(e.title)}</b><span class="hint" style="margin:0">${e.duration_min} minutes \xB7 ${esc(whereLabel(e)[1])}</span>${e.description ? `<span class="hint" style="margin:0">${esc(e.description)}</span>` : ""}<span class="go">Pick a time \u2192</span></a>`
    ).join("") : '<p class="hint">No open event types right now.</p>'}</div></div>`
  });
}
var BOOK_CSS = PUB_CSS + `
.stepper{list-style:none;margin:0;padding:0;display:flex;gap:10px;align-items:center;font-size:14px;font-weight:600;color:var(--dim)}
.stepper li{display:flex;align-items:center;gap:9px}
.stepper li+li::before{content:"";width:36px;height:1.5px;background:var(--line2);margin-right:2px}
.stepper .dot{width:28px;height:28px;border-radius:50%;display:grid;place-items:center;border:1.5px solid var(--line2);font:600 13px var(--mono)}
.stepper .dot svg{width:15px;height:15px;stroke:currentColor;fill:none;stroke-width:3;stroke-linecap:round;stroke-linejoin:round}
.stepper li.on{color:var(--text)}.stepper li.on .dot{border-color:var(--lime);color:var(--lime)}
.stepper li.done{color:var(--muted)}.stepper li.done .dot{background:var(--lime);border-color:var(--lime);color:var(--lime-ink)}
.stepper li.done+li::before,.stepper li.done::before{background:var(--lime)}
.headline{margin:0 0 18px;font:800 clamp(26px,3vw,34px)/1.1 var(--sans);letter-spacing:-.035em}
.headline span{color:var(--muted);font-weight:600}
.shell{display:grid;grid-template-columns:320px 1fr;overflow:hidden}
.info{padding:26px;border-right:1px solid var(--line);background:var(--panel)}
.bv-meeting-art{position:relative;display:block;isolation:isolate;height:109px;overflow:hidden;margin:0 0 18px;border:1px solid #32363c;border-radius:10px;background:#121519}
.bv-meeting-art img{width:100%;height:100%;display:block;object-fit:cover;object-position:center}
.bv-meeting-art figcaption{position:absolute;right:9px;bottom:9px;display:grid;gap:2px;padding:6px 9px;background:#0e1015f2;border:1px solid #4b515a;border-radius:6px;line-height:1.1}
.bv-meeting-art figcaption span{font:500 11px var(--sans);color:#c0c5cf}.bv-meeting-art figcaption b{font:600 16px var(--mono);color:var(--lime)}
@media(max-width:860px){.bv-meeting-art{float:right;width:70px;height:50px;margin:0 0 9px 12px}.bv-meeting-art figcaption{display:none}.info .hostrow{clear:both}}
.bv-logo{margin:0 0 18px;height:120px;border-radius:14px;background:#fff;border:1px solid var(--line);display:grid;place-items:center;padding:18px}.bv-logo img{max-width:100%;max-height:84px;object-fit:contain;display:block}
@media(max-width:860px){.bv-logo{height:76px;padding:10px 16px;margin-bottom:14px}.bv-logo img{max-height:52px}}
.info h2{font:800 26px/1.12 var(--sans);letter-spacing:-.03em;margin:0 0 10px}
.meta{display:flex;gap:10px;align-items:center;color:var(--muted);font-size:15px;margin-bottom:18px}
.meta svg{width:18px;height:18px;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.hostrow{display:flex;gap:12px;align-items:center;padding:14px 0;border-top:1px solid var(--line);border-bottom:1px solid var(--line)}
.hostrow small{display:block;color:var(--muted);font-size:13px}
.hostavs{display:flex;flex:none}.hostavs>*{box-shadow:0 0 0 3px var(--panel);border-radius:50%}.hostavs>*+*{margin-left:-8px}
.hostpick{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:0 0 18px;padding-bottom:16px;border-bottom:1px solid var(--line)}
.hostpick span{color:var(--muted);font-size:14px;margin-right:4px}
.hostpick button{font:600 14px var(--sans);color:var(--text);background:var(--panel2);border:1px solid var(--line);border-radius:999px;padding:8px 14px;cursor:pointer}
.hostpick button:hover{border-color:var(--line2)}
.hostpick button[aria-pressed=true]{background:var(--lime);border-color:var(--lime);color:var(--lime-ink)}
.desc{color:var(--muted);font-size:15px;white-space:pre-line;margin:16px 0 0}
.shield{margin-top:18px;display:flex;gap:10px;font-size:13px;color:var(--muted);background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:12px}
.shield svg{width:18px;height:18px;flex:none;stroke:var(--lav);fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.pane{padding:28px;background:var(--bg)}
.step h3{font:800 22px/1.15 var(--sans);letter-spacing:-.025em;margin:0 0 4px}
.narrow{max-width:480px}
.pick{display:grid;grid-template-columns:1fr 250px;gap:28px}
.cal-head{display:flex;align-items:center;justify-content:space-between;margin-bottom:14px}
.cal-head b{font-size:18px}
.nav{background:var(--panel2);border:1px solid var(--line);border-radius:10px;width:40px;height:40px;cursor:pointer;font-size:18px;color:var(--text)}
.nav:disabled{opacity:.3;cursor:default}
.grid{display:grid;grid-template-columns:repeat(7,1fr);gap:6px}
.dow{text-align:center;font-size:12px;font-weight:700;color:var(--dim);padding:4px 0 8px}
.day{aspect-ratio:1;border:0;border-radius:10px;background:transparent;font:600 15px var(--sans);color:var(--dim);cursor:default}
.day.open{background:var(--panel2);color:var(--text);cursor:pointer;box-shadow:inset 0 0 0 1px var(--line)}
.day.open:hover{box-shadow:inset 0 0 0 1.5px var(--lime)}
.day.on,.day.on:hover{background:var(--lime);color:var(--lime-ink);box-shadow:none;font-weight:800}
.tzrow{margin-top:20px}.tzrow label{margin:0 0 6px;font-size:13px;color:var(--muted)}
.times-head{font-weight:700;margin:6px 0 14px}
.slots{display:grid;gap:8px;max-height:380px;overflow:auto;padding-right:4px}
.slot{min-height:48px;border:1.5px solid var(--line);border-radius:10px;background:var(--panel2);font:600 15px var(--mono);cursor:pointer;color:var(--text);display:flex;align-items:center;justify-content:center;gap:8px;position:relative}
.slot:hover{border-color:var(--line2)}
.slot.on{border-color:var(--lime);color:var(--lime);background:var(--lime-soft)}
.slot svg{width:16px;height:16px;stroke:currentColor;fill:none;stroke-width:3;stroke-linecap:round;stroke-linejoin:round}
.go{margin-top:16px}
.go .hint{text-align:center}
#ts{margin-top:10px}
.codebox{font:600 34px/1 var(--mono)!important;letter-spacing:14px;text-align:center;padding:16px!important}
.when-line{font-weight:700;font-size:17px;margin:12px 0 4px}
.done-mark{width:56px;height:56px;border-radius:50%;background:var(--lime);display:grid;place-items:center;margin-bottom:14px}
.done-mark svg{width:28px;height:28px;stroke:var(--lime-ink);fill:none;stroke-width:3;stroke-linecap:round;stroke-linejoin:round}
.acts{display:flex;gap:12px;flex-wrap:wrap;margin-top:20px}
@media(max-width:980px){.pick{grid-template-columns:1fr}.slots{grid-template-columns:repeat(3,1fr);max-height:none}}
@media(max-width:860px){.pub-top{flex-direction:column;align-items:flex-start}.stepper span.t{display:none}.stepper li.on span.t{display:inline}.shell{grid-template-columns:1fr}.info{border-right:0;border-bottom:1px solid var(--line)}.info .chip-art{display:none}.pane{padding:20px}.slots{grid-template-columns:repeat(2,1fr)}}
`;
var ICONS = {
  clock: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
  video: '<svg viewBox="0 0 24 24"><rect x="3" y="6" width="13" height="12" rx="2"/><path d="M16 10l5-3v10l-5-3"/></svg>',
  phone: '<svg viewBox="0 0 24 24"><path d="M5 4h4l2 5-2.5 1.5a11 11 0 005 5L15 13l5 2v4a2 2 0 01-2 2A16 16 0 013 6a2 2 0 012-2"/></svg>',
  pin: '<svg viewBox="0 0 24 24"><path d="M12 21s7-6 7-12a7 7 0 10-14 0c0 6 7 12 7 12z"/><circle cx="12" cy="9" r="2.5"/></svg>'
};
function whereLabel(event) {
  if (event.location_type === "phone") return ["phone", "Phone call"];
  if (event.location_type === "in_person") return ["pin", event.location_detail || "In person"];
  if (event.location_type === "custom") return ["pin", event.location_detail || "Details after booking"];
  return ["video", "Video call"];
}
function shareTags(env, account, event, withName) {
  const img = event.og_v ? `${env.PUBLIC_BASE}/og/${event.id}.jpg?v=${event.og_v}` : `${env.PUBLIC_BASE}/media/bookvyo-share-03e01917.jpg`;
  const title = event.headline ? `${event.headline} - ${event.duration_min} min with ${withName}` : `${event.title} with ${withName}`;
  const desc = event.description || `Pick a time for a ${event.duration_min}-minute meeting.`;
  return `<meta property="og:type" content="website"><meta property="og:site_name" content="Bookvyo"><meta property="og:title" content="${esc(title)}"><meta property="og:description" content="${esc(desc)}"><meta property="og:url" content="${env.PUBLIC_BASE}/${account.handle}/${event.slug}"><meta property="og:image" content="${img}"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630"><meta property="og:image:alt" content="${esc(title)}"><meta name="twitter:card" content="summary_large_image"><meta name="twitter:title" content="${esc(title)}"><meta name="twitter:image" content="${img}">`;
}
function bookingPage(env, { account, event, member, view, hosts, handle }) {
  const [icon, where] = whereLabel(event);
  const team = hosts && hosts.length > 1 ? hosts : null;
  const first = (n) => String(n || "").split(" ")[0];
  const hostLabel = team ? team.map((h) => first(h.name)).join(team.length > 2 ? ", " : " or ").replace(/, ([^,]*)$/, " or $1") : member.name;
  const data = {
    handle: handle || account.handle,
    slug: event.slug,
    title: event.title,
    host: member.name,
    host_tz: member.time_zone,
    sitekey: env.TURNSTILE_SITEKEY || "",
    view: view || "",
    hosts: team ? team.map((h) => ({ id: h.id, name: h.name })) : void 0
  };
  const phoneField = event.location_type === "phone" ? '<label for="phone">Phone number</label><input id="phone" type="tel" autocomplete="tel" required>' : "";
  const st = (n, label) => `<li id="st-${n}"><span class="dot">${n}</span><span class="t">${label}</span></li>`;
  return page({
    theme: account.theme,
    title: `${event.title} with ${team ? account.name : member.name}`,
    desc: `Book ${event.title} (${event.duration_min} min) with ${team ? account.name : member.name}.`,
    css: BOOK_CSS,
    shareHead: shareTags(env, account, event, team ? hostLabel : member.name),
    head: env.TURNSTILE_SITEKEY ? '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit" async defer><\/script>' : "",
    body: `<div class="pub"><div class="pub-top">${LOGO}
<ol class="stepper" aria-label="Booking steps">${st(1, "Your details")}${st(2, "Choose a time")}${st(3, "Confirmation")}</ol></div>
<p class="headline"><span>Booking with</span> ${esc(account.name)}</p>
<div class="card shell" data-step="1">
<aside class="info">${account.logo_v ? `<figure class="bv-logo"><img src="/logo/${account.id}?v=${account.logo_v}" alt="${esc(account.name)}"></figure>` : chipArt({ id: "b", tag: event.duration_min + " min", small: true })}
<h2>${esc(event.title)}</h2>
<div class="meta">${ICONS.clock}<span>${event.duration_min} minutes</span><span>\xB7</span>${ICONS[icon]}<span>${esc(where)}</span></div>
${team ? `<div class="hostrow"><span class="hostavs">${team.slice(0, 3).map((h) => hostAv(h, 36)).join("")}</span><div><b id="bv-hostname" data-all="${esc(hostLabel)}">${esc(hostLabel)}</b><small>Whoever is free takes the meeting</small></div></div>` : `<div class="hostrow">${hostAv(member, 40)}<div><b>${esc(member.name)}</b><small>Host</small></div></div>`}
${event.description ? `<p class="desc">${esc(event.description)}</p>` : ""}
${account.require_code === 0 ? "" : '<p class="shield"><svg viewBox="0 0 24 24"><path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z"/><path d="M9 12l2 2 4-4"/></svg><span>To keep spam off this calendar, you confirm a code sent to your email before the time is booked.</span></p>'}</aside>
<div class="pane">

<section id="step-details" class="step"><div class="narrow">
<h3>Your details</h3><p class="hint" style="margin-top:0">So ${team ? "we know" : esc(member.name.split(" ")[0]) + " knows"} who's coming.</p>
<form id="details" novalidate>
<label for="name">Your name</label><input id="name" type="text" autocomplete="name" required maxlength="120">
<label for="email">Email</label><input id="email" type="email" autocomplete="email" required>
<div class="hint">${account.require_code === 0 ? "Your confirmation goes here." : "We'll send a 6-digit code here to confirm it's you."}</div>
${phoneField}
<label for="notes">Anything to share before the meeting? <span class="hint">(optional)</span></label><textarea id="notes" maxlength="1000"></textarea>
<div id="details-err" class="err" hidden></div>
<div class="go"><button class="btn wide" type="submit">Continue</button><p class="hint">Next: choose a time</p></div>
</form></div></section>

<section id="step-time" class="step" hidden>${team ? `<div id="bv-hostpick" class="hostpick"${event.guest_pick === 0 ? ' hidden style="display:none"' : ""} role="group" aria-label="Who do you want to meet?"><span>Meet with</span><button type="button" data-host="" aria-pressed="true">Anyone available</button>${team.map((h) => `<button type="button" data-host="${h.id}" aria-pressed="false">${esc(first(h.name))}</button>`).join("")}</div>` : ""}<div class="pick"><div>
<div class="cal-head"><button id="prev" class="nav" type="button" aria-label="Previous month">\u2039</button><b id="month-label"></b><button id="next" class="nav" type="button" aria-label="Next month">\u203A</button></div>
<div id="grid" class="grid" role="group" aria-label="Days"></div>
<p id="loading" class="hint">Loading open times\u2026</p><p id="none" class="note" hidden>No open times right now. Check back soon.</p>
<div class="tzrow"><label for="tz">Times shown in</label><select id="tz"></select></div>
</div><div>
<p class="times-head" id="day-label">Pick a day</p>
<div id="slots" class="slots" aria-live="polite"></div>
<div id="time-err" class="err" hidden></div>
<div class="go"><button id="continue" class="btn wide" type="button" disabled>Continue</button><p class="hint">${account.require_code === 0 ? "Next: you're booked" : "Next: confirm with the code we email you"}</p></div>
<div id="ts"></div>
<p class="hint" style="text-align:center"><button id="back-details" class="link" type="button">\u2190 Edit your details</button></p>
</div></div></section>

<section id="step-confirm" class="step" hidden>
<div id="code-view" class="narrow">
<h3>Check your email</h3><p>We sent a 6-digit code to <b id="code-to"></b>.</p>
<p class="when-line" id="confirm-when"></p>
<form id="codeform"><label for="code" class="sr">Code</label><input id="code" class="codebox" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required>
<p id="hold" class="hint"></p><div id="code-err" class="err" hidden></div>
<button id="confirm" class="btn wide" type="submit">Confirm meeting</button></form>
<p class="hint" style="margin-top:14px">No email? Check spam, or <button id="restart" class="link" type="button">pick another time</button>.</p></div>
<div id="done-view" class="narrow" hidden>
<div class="done-mark"><svg viewBox="0 0 24 24"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg></div>
<h3>You're booked</h3><p class="when-line" id="done-when"></p>${team ? '<p id="done-with" hidden></p>' : ""}
<p id="done-where"><b>Where:</b> <span id="done-where-v"></span></p>
<p class="hint">A confirmation is on its way to your inbox.</p>
<div class="acts"><a id="gcal" class="btn ghost small" target="_blank" rel="noopener">Add to Google Calendar</a><a id="done-manage" class="btn ghost small">Reschedule or cancel</a></div>
</div></section>
</div></div>
<p class="hint" style="text-align:center;margin-top:22px"><a class="by" href="/">Scheduling by Bookvyo</a></p></div>
<script type="application/json" id="bv-data">${JSON.stringify(data).replace(/</g, "\\u003c")}<\/script>
${team ? `<script>${pick_client_gen_default}</script>` : ""}<script>${book_client_gen_default}<\/script>`
  });
}
var DOC_CSS = ".doc{max-width:460px;margin:0 auto;padding:56px 20px}.box{padding:28px;margin-top:26px}.doc h1{font:800 28px/1.1 var(--sans);letter-spacing:-.035em;margin:0 0 6px}";
function notFoundPage(msg = "This page does not exist.") {
  return page({
    title: "Not found \xB7 Bookvyo",
    css: DOC_CSS + ".doc{text-align:center;padding-top:90px}",
    body: `<main class="doc">${LOGO}<div class="card box"><h1>Not found</h1><p class="hint">${esc(msg)}</p><a class="btn small" href="/" style="margin-top:12px">Go home</a></div></main>`
  });
}
function managePage(env, { booking, event, member, account }) {
  const tz = booking.booker_tz || member.time_zone;
  const live = booking.status === "confirmed" && booking.start_utc > Date.now();
  const statusLine = booking.status === "cancelled" ? "This meeting is cancelled." : booking.start_utc < Date.now() ? "This meeting is in the past." : "";
  const bookUrl = `/${account.handle}/${event.slug}?name=${encodeURIComponent(booking.booker_name)}&email=${encodeURIComponent(booking.booker_email)}`;
  return page({
    theme: account.theme,
    title: `${event.title} \xB7 Bookvyo`,
    css: DOC_CSS + ".doc{max-width:560px}.acts{display:flex;gap:12px;flex-wrap:wrap;margin-top:20px}.when-line{font:600 18px var(--mono);margin:12px 0}",
    body: `<main class="doc">${LOGO}
<div class="card box"><p class="eyebrow">With ${esc(member.name)}</p><h1>${esc(event.title)}</h1>
<p class="when-line">${esc(fmtWhen(booking.start_utc, tz))}</p>
${booking.meet_url && live ? `<p><a class="link" href="${esc(booking.meet_url)}">Join video call</a></p>` : ""}
${statusLine ? `<div class="note">${esc(statusLine)}</div>` : ""}
<div id="err" class="err" hidden></div>
${live ? `<div class="acts"><button class="btn" id="resched">Pick a new time</button><button class="btn ghost" id="cancel">Cancel meeting</button></div>` : `<div class="acts"><a class="btn" href="${esc(bookUrl)}">Book a new time</a></div>`}</div></main>
<script>(function(){var t=${JSON.stringify(booking.manage_token)};function go(after){fetch('/api/m/'+t+'/cancel',{method:'POST'}).then(function(r){return r.json()}).then(function(d){if(d.ok){after()}else{var e=document.getElementById('err');e.textContent=d.error||'Could not cancel.';e.hidden=false}})}
var c=document.getElementById('cancel');if(c)c.onclick=function(){if(confirm('Cancel this meeting?'))go(function(){location.reload()})};
var r=document.getElementById('resched');if(r)r.onclick=function(){if(confirm('This cancels your current time so you can pick a new one. Continue?'))go(function(){location.href=${JSON.stringify(bookUrl)}})};})();<\/script>`
  });
}
function signupPage(env) {
  const key = env.TURNSTILE_SITEKEY || "";
  return page({
    title: "Start your free trial \xB7 Bookvyo",
    css: DOC_CSS,
    head: key ? '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer><\/script>' : "",
    body: `<main class="doc">${LOGO}<div class="card box"><h1>Start 14 days free</h1>
<p class="hint" style="margin-top:0">No card needed to start. $9 a month for your whole team after the trial.</p>
<form id="f"><label for="name">Your name</label><input id="name" type="text" autocomplete="name" required maxlength="80">
<label for="company">Company</label><input id="company" type="text" autocomplete="organization" required maxlength="80">
<label for="handle">Your booking link</label><input id="handle" type="text" required pattern="[a-z0-9][a-z0-9-]{1,39}"><div class="hint">bookvyo.com/<b id="hv">yourcompany</b></div>
<label for="email">Work email</label><input id="email" type="email" autocomplete="username" required>
<label for="pw">Password (10+ characters)</label><input id="pw" type="password" autocomplete="new-password" minlength="10" required>
${key ? `<div class="cf-turnstile" data-sitekey="${esc(key)}" data-theme="dark" style="margin-top:16px"></div>` : ""}
<div id="err" class="err" hidden></div><button class="btn wide" style="margin-top:20px">Create my workspace</button></form>
<p class="hint" style="text-align:center;margin-top:16px">Already have an account? <a class="link" href="/login">Log in</a></p></div></main>
<script>(function(){var g=function(i){return document.getElementById(i)},h=g('handle'),c=g('company'),touched=false;
function slug(v){return v.toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-+|-+$/g,'').slice(0,40)}
function show(){g('hv').textContent=h.value||'yourcompany'}
h.oninput=function(){touched=true;h.value=h.value.toLowerCase().replace(/[^a-z0-9-]/g,'');show()};
c.oninput=function(){if(!touched){h.value=slug(c.value);show()}};
g('f').onsubmit=function(e){e.preventDefault();var t=document.querySelector('[name=cf-turnstile-response]');var btn=g('f').querySelector('button');btn.disabled=true;
fetch('/api/signup',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({name:g('name').value,company:c.value,handle:h.value,email:g('email').value,password:g('pw').value,tz:Intl.DateTimeFormat().resolvedOptions().timeZone,turnstile:t?t.value:''})}).then(function(r){return r.json().then(function(d){if(r.ok){location.href='/app#overview'}else{btn.disabled=false;var x=g('err');x.textContent=d.error;x.hidden=false;if(window.turnstile)window.turnstile.reset()}})}).catch(function(){btn.disabled=false})}})();<\/script>`
  });
}
function loginPage() {
  return page({
    title: "Log in \xB7 Bookvyo",
    css: DOC_CSS,
    body: `<main class="doc">${LOGO}<div class="card box"><h1>Log in</h1><p class="hint" style="margin-top:0">Welcome back to your workspace.</p>
<form id="f"><label for="email">Email</label><input id="email" type="email" autocomplete="username" required>
<label for="pw">Password</label><input id="pw" type="password" autocomplete="current-password" required>
<div id="err" class="err" hidden></div><button class="btn wide" style="margin-top:20px">Log in</button></form></div></main>
<script>document.getElementById('f').onsubmit=function(e){e.preventDefault();fetch('/api/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({email:document.getElementById('email').value,password:document.getElementById('pw').value})}).then(function(r){return r.json().then(function(d){if(r.ok){location.href='/app'}else{var x=document.getElementById('err');x.textContent=d.error;x.hidden=false}})})}<\/script>`
  });
}
function setupPage(token) {
  return page({
    title: "Set up Bookvyo",
    css: DOC_CSS,
    body: `<main class="doc">${LOGO}<div class="card box"><h1>Set up your Bookvyo</h1>
<p class="hint" style="margin-top:0">This creates the owner account. The setup link stops working after this.</p>
<form id="f"><label for="name">Your name</label><input id="name" type="text" required>
<label for="handle">Your link</label><input id="handle" type="text" required pattern="[a-z0-9][a-z0-9-]{1,39}"><div class="hint">bookvyo.com/<b id="hv">yourname</b></div>
<label for="email">Email</label><input id="email" type="email" required>
<label for="pw">Password (10+ characters)</label><input id="pw" type="password" autocomplete="new-password" minlength="10" required>
<label for="tz">Time zone</label><select id="tz"></select>
<div id="err" class="err" hidden></div><button class="btn wide" style="margin-top:20px">Create account</button></form></div></main>
<script>(function(){var tz=document.getElementById('tz');var me=Intl.DateTimeFormat().resolvedOptions().timeZone;(Intl.supportedValuesOf?Intl.supportedValuesOf('timeZone'):[me]).forEach(function(z){var o=document.createElement('option');o.value=z;o.textContent=z.replace(/_/g,' ');tz.appendChild(o)});tz.value=me;
var h=document.getElementById('handle');h.oninput=function(){h.value=h.value.toLowerCase().replace(/[^a-z0-9-]/g,'');document.getElementById('hv').textContent=h.value||'yourname'};
document.getElementById('f').onsubmit=function(e){e.preventDefault();fetch('/api/setup',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({token:${JSON.stringify(token || "")},name:document.getElementById('name').value,handle:h.value,email:document.getElementById('email').value,password:document.getElementById('pw').value,tz:tz.value})}).then(function(r){return r.json().then(function(d){if(r.ok){location.href='/app#settings'}else{var x=document.getElementById('err');x.textContent=d.error;x.hidden=false}})})}})();<\/script>`
  });
}
function joinPage(inv) {
  if (!inv) {
    return page({
      title: "Invite expired - Bookvyo",
      css: DOC_CSS,
      body: `<main class="doc">${LOGO}<div class="card box"><h1>This invite is no longer valid</h1><p class="hint" style="margin-top:0">It was used already or it expired. Ask the person who invited you to send a new one.</p><a class="btn wide" style="margin-top:16px" href="/login">Log in</a></div></main>`
    });
  }
  const ex = inv.existing;
  return page({
    title: `Join ${inv.workspace} on Bookvyo`,
    css: DOC_CSS,
    body: `<main class="doc">${LOGO}<div class="card box"><h1>Join ${esc(inv.workspace)}</h1>
<p class="hint" style="margin-top:0">${ex ? `You already have a Bookvyo login as ${esc(inv.email)}. Enter your password to add ${esc(inv.workspace)} to it.` : `Set up your login. People will be able to book meetings with you from ${esc(inv.workspace)}'s booking pages.`}</p>
<form id="f">${ex ? "" : `<label for="name">Your name</label><input id="name" type="text" autocomplete="name" required value="${esc(inv.name || "")}">`}
<label for="email">Email</label><input id="email" type="email" value="${esc(inv.email)}" readonly>
<label for="pw">${ex ? "Your password" : "Choose a password (10+ characters)"}</label><input id="pw" type="password" autocomplete="${ex ? "current-password" : "new-password"}" ${ex ? "" : 'minlength="10"'} required>
<div id="err" class="err" hidden></div><button class="btn wide" style="margin-top:20px">${ex ? "Join" : "Create my login"}</button></form>
<p class="hint" style="margin-top:16px">Next you connect your calendar and set your hours.</p></div></main>
<script>document.getElementById('f').onsubmit=function(e){e.preventDefault();var n=document.getElementById('name');fetch('/api/join',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({token:${JSON.stringify(inv.token)},name:n?n.value:'',password:document.getElementById('pw').value,tz:Intl.DateTimeFormat().resolvedOptions().timeZone})}).then(function(r){return r.json().then(function(d){if(r.ok){location.href='/app#availability'}else{var x=document.getElementById('err');x.textContent=d.error;x.hidden=false}})})}</script>`
  });
}
var APP_CSS = `
body{min-height:100vh}
.side{position:fixed;inset:0 auto 0 0;width:248px;background:var(--panel);border-right:1px solid var(--line);display:flex;flex-direction:column;padding:22px 16px;z-index:10}
.side .logo{font-size:24px;padding:0 8px}
.ws{margin:22px 0 18px;padding:12px;background:var(--panel2);border:1px solid var(--line);border-radius:12px}
.ws small{display:block;color:var(--muted);font-size:12px}.ws b{display:block;font-size:15px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.snav{display:grid;gap:2px}
.snav a{display:flex;gap:12px;align-items:center;padding:10px 12px;border-radius:10px;text-decoration:none;color:var(--muted);font-weight:600;font-size:15px}
.snav a:hover{color:var(--text);background:var(--panel2)}
.snav a[aria-current=page]{background:var(--raise);color:var(--text)}
.snav a[aria-current=page] svg{stroke:var(--lime)}
.snav svg,.tabs svg,.menu svg{width:20px;height:20px;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;flex:none}
.side .user{margin-top:auto;display:flex;gap:10px;align-items:center;padding:12px 8px 0;border-top:1px solid var(--line);text-decoration:none}
.side .user small{display:block;color:var(--muted);font-size:12px}
.main-wrap{margin-left:248px;padding:28px 34px 60px}
main{max-width:1180px}
.page-head{display:flex;justify-content:space-between;align-items:flex-end;gap:16px;margin-bottom:22px}
.crumb{margin:0;color:var(--dim);font-size:13px}.crumb b{color:var(--muted)}
h1{font:800 30px/1.1 var(--sans);letter-spacing:-.035em;margin:4px 0 0}
.period{width:auto;min-width:150px;padding:9px 40px 9px 14px;font-size:14px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:20px;margin:0 0 16px}
.panel-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:14px}
.panel h2{font-size:17px;margin:0;letter-spacing:-.01em}
.stat-row{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin-bottom:16px}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:18px 18px 14px;display:flex;justify-content:space-between;align-items:flex-end;gap:10px}
.stat span{display:block;color:var(--muted);font-size:14px;margin-bottom:6px}
.stat b{font:800 34px/1 var(--sans);letter-spacing:-.04em}
.spark{width:52%;max-width:190px;height:54px}
.grid-2{display:grid;grid-template-columns:1.65fr 1fr;gap:16px;align-items:start}
.grid-2.even{grid-template-columns:1fr 1fr}
.stack{display:flex;flex-direction:column}
.chart-box svg{width:100%;height:auto;display:block}
.legend{display:flex;gap:8px;align-items:center;color:var(--muted);font-size:13px;margin-top:8px}
.legend .k{width:10px;height:10px;border-radius:3px;display:inline-block;margin-left:10px}
.legend .k:first-child{margin-left:0}.k.lav{background:var(--lav)}.k.lime{background:var(--lime)}
.next{display:grid;grid-template-columns:76px 1fr;gap:12px;padding:12px 0;border-top:1px solid var(--line)}
.next:first-child{border-top:0;padding-top:0}
.next .t{color:var(--lime);font-size:15px;padding-top:2px}
.next b{display:block;margin-bottom:6px}
.who{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.gate-mini{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}
.gate-mini div{background:var(--panel2);border:1px solid var(--line);border-radius:12px;padding:12px}
.gate-mini b{display:block;font-size:24px;letter-spacing:-.03em}.gate-mini span{font-size:12px;color:var(--muted)}
.tbl-wrap{overflow-x:auto}
.tbl{width:100%;border-collapse:collapse;font-size:15px}
.tbl th{text-align:left;font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:var(--dim);font-weight:700;padding:0 12px 10px}
.tbl td{padding:12px;border-top:1px solid var(--line);white-space:nowrap}
.tbl th:first-child,.tbl td:first-child{padding-left:0}
.dayhead{font-size:12px;letter-spacing:.1em;text-transform:uppercase;color:var(--dim);margin:18px 0 6px}
.dayhead:first-child{margin-top:0}
.mrow{display:grid;grid-template-columns:90px 1fr auto;gap:14px;align-items:start;padding:14px 0;border-top:1px solid var(--line)}
.dayhead+.mrow{border-top:0}
.mrow .when b{display:block;font-size:15px;color:var(--lime)}.mrow .when span{font-size:13px;color:var(--muted)}
.mrow .who2 .hint{margin-top:4px}
.notes{font-size:14px;background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:8px 10px;margin-top:8px;color:var(--muted)}
.muted{opacity:.5}
.row-actions{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.panel .row-actions,.form .row-actions{margin-top:18px}
.mrow .row-actions,.line .row-actions,.ev .row-actions{margin-top:0}
.ev-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:16px}
.ev{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:20px;display:flex;flex-direction:column;gap:8px}
.ev-top{display:flex;justify-content:space-between;align-items:center;gap:10px}.ev-top b{font-size:18px}
.ev .hint{margin:0}
.gate-tag{display:flex;gap:8px;align-items:center}
.url{font:500 13px var(--mono);color:var(--lime);word-break:break-all;text-decoration:none;margin:4px 0 8px}
.form{max-width:860px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:0 16px}
.grid3{display:grid;grid-template-columns:repeat(3,1fr);gap:0 16px}
.gate-box{margin:20px 0 6px}
.gate-levels{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}
.lvl{border:1px solid var(--line);border-radius:12px;padding:12px;background:var(--panel2);color:var(--dim)}
.lvl b{display:block;color:var(--muted)}.lvl span{font-size:13px}
.lvl.on{border-color:var(--lime);background:var(--lime-soft)}.lvl.on b{color:var(--lime)}.lvl.on span{color:var(--muted)}
.check{display:flex;gap:10px;align-items:center;font-weight:600;margin:12px 0}
.check input{width:20px;height:20px;accent-color:var(--lime)}
.route-soon{text-align:center;padding:40px 24px}
.route-soon h2{font-size:24px;margin:26px 0 8px}
.route-soon .hint{max-width:520px;margin:0 auto}
.flow{display:flex;align-items:center;justify-content:center;gap:0;flex-wrap:wrap}
.node{background:var(--panel2);border:1px solid var(--line2);border-radius:12px;padding:12px 16px;font-weight:700;font-size:14px}
.node.hi{border-color:var(--lime);color:var(--lime)}
.node.lavn{border-color:var(--lav);color:var(--lav)}.node.limen{border-color:var(--lime);color:var(--lime)}
.wire{width:40px;height:2px;background:var(--line2)}
.flow .split{display:grid;gap:10px;margin-left:40px;position:relative}
.flow .split::before{content:"";position:absolute;left:-40px;top:50%;width:40px;height:2px;background:var(--line2)}
.sub3{font-size:15px;margin:24px 0 4px}
.hours .hrow{display:grid;grid-template-columns:100px 1fr;gap:12px;align-items:center;padding:10px 0;border-top:1px solid var(--line)}
.hours .hrow:first-child{border-top:0}
.hrow .check{margin:0}
.hrow .times{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.hrow .times input{width:128px;padding:9px 12px}
.hrow.off .times{opacity:.3;pointer-events:none}
.second{display:flex;gap:8px;align-items:center}
.cal{display:grid;grid-template-columns:1fr auto auto auto;gap:16px;align-items:center;padding:12px 0;border-top:1px solid var(--line)}
.cal:first-child{border-top:0}
.cal .check{margin:0}
.err.small{padding:6px 10px;margin:6px 0 0;font-size:13px}
.btn.off{opacity:.4;pointer-events:none}
.line{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:12px 0;border-top:1px solid var(--line)}
.line:first-child{border-top:0}
.inline-form{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}
.inline-form input{flex:1;min-width:130px;width:auto}
.lede{color:var(--muted);margin:-8px 0 18px;max-width:680px}
.share{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.share code{background:var(--panel2);border:1px solid var(--line);padding:8px 12px;border-radius:10px;font:500 14px var(--mono);color:var(--lime)}
.empty p{margin-top:0;color:var(--muted)}
.toast{position:fixed;left:50%;transform:translateX(-50%);bottom:28px;background:var(--lime);color:var(--lime-ink);padding:11px 18px;border-radius:10px;font-weight:700;z-index:40;box-shadow:0 10px 30px rgba(0,0,0,.4)}
.toast.bad{background:var(--red);color:#fff}
#setup-warn{max-width:1180px;margin:0 0 18px}
.mtop,.tabs,.m-only{display:none}
.menu{position:fixed;inset:0;background:rgba(0,0,0,.55);z-index:50;display:flex;justify-content:flex-end;align-items:flex-start}
.menu .sheet{margin:64px 14px 0;background:var(--panel);border:1px solid var(--line2);border-radius:16px;padding:8px;min-width:230px;box-shadow:0 20px 50px rgba(0,0,0,.5)}
.menu a{display:flex;gap:12px;align-items:center;padding:12px;border-radius:10px;text-decoration:none;font-weight:600}
.menu a:hover{background:var(--raise)}
.menu .who-m{padding:12px;border-bottom:1px solid var(--line);margin-bottom:6px;display:flex;gap:10px;align-items:center}
.menu .who-m small{display:block;color:var(--muted);font-size:12px}
@media(max-width:1100px){.grid-2{grid-template-columns:1fr}.stat b{font-size:28px}}
@media(max-width:860px){
.side{display:none}.d-only{display:none}.m-only{display:block}
.main-wrap{margin:0;padding:14px 16px calc(96px + env(safe-area-inset-bottom))}
.mtop{display:flex;position:sticky;top:0;z-index:20;background:rgba(11,12,15,.92);backdrop-filter:blur(12px);padding:12px 16px;padding-top:calc(12px + env(safe-area-inset-top));align-items:center;justify-content:space-between;border-bottom:1px solid var(--line)}
.mtop .logo{font-size:22px}
#me-btn{background:none;border:0;padding:0;cursor:pointer}
.tabs{display:grid;grid-template-columns:repeat(3,1fr);position:fixed;left:0;right:0;bottom:0;z-index:20;background:rgba(18,20,25,.96);backdrop-filter:blur(12px);border-top:1px solid var(--line);padding-bottom:env(safe-area-inset-bottom)}
.tabs a{display:flex;flex-direction:column;align-items:center;gap:4px;padding:11px 0 10px;color:var(--dim);text-decoration:none;font-size:12px;font-weight:700}
.tabs a svg{width:24px;height:24px}
.tabs a[aria-current=page]{color:var(--lime)}
.page-head{margin-bottom:14px}h1{font-size:26px}
.agenda h1{font-size:30px;margin:6px 0 2px}.agenda .sub{color:var(--muted);margin:0 0 16px}
.up-card{background:linear-gradient(160deg,rgba(212,247,90,.16),rgba(163,157,255,.08));border:1px solid rgba(212,247,90,.4);border-radius:18px;padding:18px;margin-bottom:14px;display:grid;gap:6px;justify-items:start}
.up-card .big{font:600 34px/1.1 var(--mono);letter-spacing:-.02em;margin-top:6px}
.up-card .btn{margin-top:8px}
.ag-row{display:grid;grid-template-columns:84px 1fr;gap:10px;padding:13px 0;border-top:1px solid var(--line);font-size:15px}
.ag-row .mono{color:var(--lime)}
.agenda{margin-bottom:18px}
.stat-row{grid-template-columns:repeat(3,1fr);gap:8px}
.stat{flex-direction:column;align-items:flex-start;padding:12px}
.stat span{font-size:12px}.stat b{font-size:22px}.spark{width:100%;height:30px}
.grid-2 .stack>.panel:first-child{display:none}
.grid2,.grid3,.gate-levels{grid-template-columns:1fr}
.flow{flex-direction:column}.wire{width:2px;height:24px}.flow .split{margin:24px 0 0}.flow .split::before{left:50%;top:-24px;width:2px;height:24px}
.hrow .times input{flex:1;min-width:0;width:auto;padding:9px 8px;font-size:15px}.hrow .times .link{flex-basis:100%}.second{flex-basis:100%}
.mrow{grid-template-columns:70px 1fr}.mrow .row-actions{grid-column:1/-1}
.hours .hrow{grid-template-columns:1fr}
.cal{grid-template-columns:1fr}
.toast{bottom:calc(90px + env(safe-area-inset-bottom))}
.gate-mini b{font-size:20px}
}
`;
var NAV = {
  overview: ["Overview", '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>'],
  meetings: ["Meetings", '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4"/>'],
  events: ["Event types", '<path d="M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 00-5.7 0l-3 3a4 4 0 005.7 5.7l1-1"/>'],
  routing: ["Team", I.route],
  availability: ["Availability", '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>'],
  gate: ["Gate", I.shield],
  settings: ["Settings", '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1M2 12h3M19 12h3M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1"/>']
};
var navLink = (id, label) => `<a href="#${id}" data-tab="${id}"><svg viewBox="0 0 24 24">${NAV[id][1]}</svg>${label || NAV[id][0]}</a>`;
// workspace switcher
var ws_client_gen_default = String.raw`(function(){function t(e,n,i){var o=document.createElement(e);return n&&(o.className=n),i!=null&&(o.textContent=i),o}function h(e,n){return n=n||{},fetch("/api/owner/"+e,{method:n.method||"GET",headers:n.body?{"content-type":"application/json"}:{},body:n.body?JSON.stringify(n.body):void 0}).then(function(i){return i.json().then(function(o){if(!i.ok)throw new Error(o.error||"Something went wrong");return o})})}function L(e){return String(e||"?").trim().split(/\s+/).slice(0,2).map(function(n){return n[0]}).join("").toUpperCase()}var b=t("style");b.textContent=".side .ws{cursor:pointer;position:relative;padding-right:34px}.side .ws:hover{border-color:var(--line2)}.side .ws::after{content:'';position:absolute;right:15px;top:50%;width:7px;height:7px;border-right:2px solid var(--muted);border-bottom:2px solid var(--muted);transform:translateY(-70%) rotate(45deg)}.ws-pop{position:absolute;left:16px;right:16px;background:var(--panel2);border:1px solid var(--line2);border-radius:14px;padding:6px;z-index:30;box-shadow:0 18px 40px rgba(0,0,0,.5)}.ws-item{display:flex;align-items:center;gap:10px;width:100%;padding:9px 10px;border:0;background:none;border-radius:10px;color:var(--text);font:600 14px var(--sans);text-align:left;cursor:pointer;text-decoration:none}.ws-item:hover{background:var(--raise)}.ws-item>span:not(.ws-sq){flex:1;min-width:0}.ws-item small{display:block;color:var(--muted);font-weight:500;font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.ws-sq{width:28px;height:28px;border-radius:8px;display:grid;place-items:center;background:var(--lime-soft);color:var(--lime);font-weight:800;font-size:12px;flex:none}.ws-item.on .ws-sq{background:var(--lime);color:var(--lime-ink)}.ws-item.on::after{content:'';flex:none;margin-left:auto;width:9px;height:5px;border-left:2px solid var(--lime);border-bottom:2px solid var(--lime);transform:rotate(-45deg)}.ws-add{color:var(--lime)}.ws-add .ws-sq{background:transparent;border:1.5px dashed var(--line2);color:var(--lime);font-size:18px}.ws-sec{padding:10px 12px 4px;font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--dim);font-weight:700}.ws-modal{position:fixed;inset:0;background:rgba(0,0,0,.6);z-index:60;display:grid;place-items:center;padding:16px}.ws-modal form{width:100%;max-width:440px;background:var(--panel);border:1px solid var(--line2);border-radius:16px;padding:24px}.ws-modal h2{margin:0 0 4px;font-size:22px;letter-spacing:-.02em}.ws-modal .row{display:flex;gap:10px;margin-top:20px}",document.head.appendChild(b);var m=[],f=null;function g(e){var n=t("button","ws-item"+(e.id===f?" on":""));n.type="button",n.appendChild(t("span","ws-sq",L(e.name)));var i=t("span");return i.appendChild(document.createTextNode(e.name)),i.appendChild(t("small",null,"bookvyo.com/"+e.handle)),n.appendChild(i),n.addEventListener("click",function(){if(e.id===f){p();return}h("workspaces/switch",{method:"POST",body:{account_id:e.id}}).then(function(){location.hash="#overview",location.reload()})}),n}function y(){var e=t("button","ws-item ws-add");return e.type="button",e.appendChild(t("span","ws-sq","+")),e.appendChild(t("span",null,"New workspace")),e.addEventListener("click",function(){p();var n=document.getElementById("menu");n&&(n.hidden=!0),z()}),e}var S=document.querySelector(".side"),d=document.querySelector(".side .ws"),r=null;function p(){r&&(r.remove(),r=null)}if(d){d.setAttribute("role","button"),d.setAttribute("tabindex","0"),d.setAttribute("aria-label","Switch workspace");var k=function(e){if(e.stopPropagation(),r){p();return}r=t("div","ws-pop"),r.style.top=d.offsetTop+d.offsetHeight+6+"px",r.appendChild(t("div","ws-sec","Workspaces")),m.forEach(function(n){r.appendChild(g(n))}),r.appendChild(y()),r.addEventListener("click",function(n){n.stopPropagation()}),S.appendChild(r)};d.addEventListener("click",k),d.addEventListener("keydown",function(e){(e.key==="Enter"||e.key===" ")&&(e.preventDefault(),k(e))}),document.addEventListener("click",p)}function q(){var e=document.querySelector("#menu .sheet");if(e){var n=e.querySelector(".ws-menu");n&&n.remove();var i=t("div","ws-menu");i.appendChild(t("div","ws-sec","Workspaces")),m.forEach(function(c){i.appendChild(g(c))}),i.appendChild(y());var o=e.querySelector(".who-m");o&&o.nextSibling?e.insertBefore(i,o.nextSibling):e.appendChild(i)}}function z(){var e=t("div","ws-modal"),n=t("form");n.noValidate=!0,n.appendChild(t("h2",null,"New workspace")),n.appendChild(t("p","hint","A separate booking page, event types and email sender for another company. Your hours and calendars are shared, so nobody can double-book you across workspaces."));var i=t("label",null,"Company name");i.htmlFor="ws-name-in";var o=t("input");o.id="ws-name-in",o.type="text",o.maxLength=80,o.placeholder="PlatinumProfile";var c=t("label",null,"Booking link");c.htmlFor="ws-handle-in";var a=t("input");a.id="ws-handle-in",a.type="text",a.maxLength=40,a.placeholder="platinumprofile";var C=t("div","hint","bookvyo.com/"),E=!1;function P(s){return s.toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-+|-+$/g,"").slice(0,40)}function v(){C.textContent="bookvyo.com/"+(a.value||"yourcompany")}o.addEventListener("input",function(){E||(a.value=P(o.value)),v()}),a.addEventListener("input",function(){E=!0,a.value=a.value.toLowerCase().replace(/[^a-z0-9-]/g,""),v()}),v();var l=t("div","err");l.hidden=!0;var w=t("div","row"),u=t("button","btn","Create workspace");u.type="submit";var x=t("button","btn ghost","Cancel");x.type="button",x.addEventListener("click",function(){e.remove()}),w.appendChild(u),w.appendChild(x),[i,o,c,a,C,l,w].forEach(function(s){n.appendChild(s)}),n.addEventListener("submit",function(s){s.preventDefault(),u.disabled=!0,l.hidden=!0,h("workspaces",{method:"POST",body:{name:o.value,handle:a.value}}).then(function(){location.hash="#settings",location.reload()}).catch(function(N){l.textContent=N.message,l.hidden=!1,u.disabled=!1})}),e.addEventListener("click",function(s){s.target===e&&e.remove()}),e.appendChild(n),document.body.appendChild(e),o.focus()}h("workspaces").then(function(e){m=e.workspaces,f=e.current,q()}).catch(function(){})})();`;
function appPage() {
  return page({
    title: "Bookvyo",
    app: true,
    head: '<script>try{if(localStorage.getItem("bv-ui-theme")==="light")document.documentElement.setAttribute("data-theme","light")}catch(e){}<\/script><style>[data-theme=light] .side a svg,[data-theme=light] .side a svg *,[data-theme=light] .tabs a svg,[data-theme=light] .tabs a svg *{stroke:currentColor}[data-theme=light] code,[data-theme=light] .url,[data-theme=light] .tm-av,[data-theme=light] .tm-chip{color:#4a6a00!important}[data-theme=light] .tm-chip{color:#15171c!important}[data-theme=light] .tm-chip::after,[data-theme=light] .tm-chip svg{color:#4a6a00;stroke:#4a6a00}[data-theme=light] .spark polyline[stroke="#d4f75a"]{stroke:#7ea310}[data-theme=light] .bars line{stroke:#e2e0d8}[data-theme=light] .bars text{fill:#5a5f69}[data-theme=light] .bars rect[fill="#d4f75a"]{fill:#a8cf24}</style>',
    css: APP_CSS,
    body: `<aside class="side" aria-label="Workspace">${LOGO.replace('href="/"', 'href="#overview"')}
<div class="ws"><small>Workspace</small><b class="ws-name">\u2026</b></div>
<nav class="snav">${["overview", "meetings", "events", "routing", "availability", "gate"].map((k) => navLink(k)).join("")}</nav>
<a class="user" href="#settings" data-tab="settings"><span class="me-av" data-size="36"></span><span><b class="me-name">\u2026</b><small>Settings</small></span></a></aside>
<header class="mtop">${LOGO.replace('href="/"', 'href="#overview"')}<button id="me-btn" aria-label="Menu"><span class="me-av" data-size="36"></span></button></header>
<div id="menu" class="menu" hidden><div class="sheet" role="menu">
<div class="who-m"><span class="me-av" data-size="36"></span><span><b class="me-name"></b><small class="ws-name"></small></span></div>
${["meetings", "availability", "gate", "settings"].map((k) => navLink(k)).join("")}
<a href="/logout"><svg viewBox="0 0 24 24"><path d="M15 4h4v16h-4M10 8l-4 4 4 4M6 12h10"/></svg>Log out</a></div></div>
<div class="main-wrap"><div id="setup-warn" hidden><div class="err">Booking pages can't send codes yet. <a class="link" href="#settings?tab=email">Add your Resend key and From address in Settings</a>.</div></div>
<main id="main" aria-live="polite"></main></div>
<nav class="tabs" aria-label="Main">${navLink("overview", "Agenda")}${navLink("routing")}${navLink("events", "Links")}</nav>
<script>${app_client_gen_default}<\/script>
<script>${team_client_gen_default}</script>
<script>${og2_client_gen_default}</script>
<script>${snav_client_gen_default}</script>
<script>${ws_client_gen_default}<\/script>`
  });
}
var MANIFEST = JSON.stringify({
  name: "Bookvyo",
  short_name: "Bookvyo",
  start_url: "/app#overview",
  scope: "/",
  display: "standalone",
  background_color: "#0b0c0f",
  theme_color: "#0b0c0f",
  icons: [
    { src: "/icon-192.png?v=2", sizes: "192x192", type: "image/png", purpose: "any maskable" },
    { src: "/icon-512.png?v=2", sizes: "512x512", type: "image/png", purpose: "any maskable" }
  ]
});
var SW = `self.addEventListener('install',e=>self.skipWaiting());self.addEventListener('activate',e=>self.clients.claim());self.addEventListener('fetch',e=>{});`;

// src/index.js
var SECURITY = {
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "x-content-type-options": "nosniff"
};
function withHeaders(res) {
  const r = new Response(res.body, res);
  for (const [k, v] of Object.entries(SECURITY)) r.headers.set(k, v);
  return r;
}
async function route(req, env) {
  const url = new URL(req.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = req.method;
  let m;
  if (path === "/") {
    const demo = await env.DB.prepare(
      `SELECT a.handle, e.slug FROM event_types e JOIN accounts a ON a.id = e.account_id WHERE e.active = 1 ORDER BY a.id, e.id LIMIT 1`
    ).first().catch(() => null);
    return html(landingPage(env, demo ? `/${demo.handle}/${demo.slug}` : null));
  }
  if (path === "/privacy") return html(privacyPage());
  if (path.startsWith("/media/") && (method === "GET" || method === "HEAD")) {
    const mName = path.slice(7);
    if (mName !== "walkthrough.mp4" && mName !== "walkthrough.jpg") return new Response("Not found", { status: 404 });
    const mGot = await env.KV.getWithMetadata("media:" + mName, { type: "arrayBuffer" });
    if (!mGot || !mGot.value) return new Response("Not found", { status: 404 });
    const mBuf = mGot.value;
    const mSize = mBuf.byteLength;
    const mH = { "content-type": mGot.metadata && mGot.metadata.type || "application/octet-stream", "cache-control": "public, max-age=86400", "accept-ranges": "bytes", "x-content-type-options": "nosniff" };
    const mR = /^bytes=(\d*)-(\d*)$/.exec(req.headers.get("range") || "");
    if (mR && (mR[1] || mR[2])) {
      let s = mR[1] ? Number(mR[1]) : Math.max(mSize - Number(mR[2]), 0);
      let e = mR[1] && mR[2] ? Math.min(Number(mR[2]), mSize - 1) : mSize - 1;
      if (s > e || s >= mSize) return new Response(null, { status: 416, headers: { "content-range": `bytes */${mSize}` } });
      mH["content-range"] = `bytes ${s}-${e}/${mSize}`;
      mH["content-length"] = String(e - s + 1);
      return new Response(method === "HEAD" ? null : mBuf.slice(s, e + 1), { status: 206, headers: mH });
    }
    mH["content-length"] = String(mSize);
    return new Response(method === "HEAD" ? null : mBuf, { headers: mH });
  }
  if ((path.startsWith("/photo/") || path.startsWith("/og/")) && (method === "GET" || method === "HEAD")) {
    const og = path.startsWith("/og/");
    const kid = parseInt(path.slice(og ? 4 : 7), 10);
    const got = kid > 0 ? await env.KV.getWithMetadata(`${og ? "og" : "photo"}:${kid}`, { type: "arrayBuffer" }) : null;
    if (!got || !got.value) return new Response("Not found", { status: 404 });
    return new Response(method === "HEAD" ? null : got.value, {
      headers: { "content-type": got.metadata && got.metadata.type || "image/jpeg", "cache-control": "public, max-age=31536000, immutable", "x-content-type-options": "nosniff" }
    });
  }
  if (path === "/static/snav.js") return new Response(snav_client_gen_default, { headers: { "content-type": "text/javascript; charset=utf-8", "cache-control": "no-store" } });
  if (path === "/static/og.js") return new Response(og2_client_gen_default, { headers: { "content-type": "text/javascript; charset=utf-8", "cache-control": "no-store" } });
  if (path.startsWith("/join/") && method === "GET") return html(joinPage(await loadInvite(env, path.slice(6))));
  if (path === "/api/join" && method === "POST") return handleJoin(env, req, await readBody(req));
  if (path === "/static/team.js") return new Response(team_client_gen_default, { headers: { "content-type": "text/javascript; charset=utf-8", "cache-control": "no-store" } });
  if (path === "/static/pick.js") return new Response(pick_client_gen_default, { headers: { "content-type": "text/javascript; charset=utf-8", "cache-control": "no-store" } });
  if (path === "/api/seen" && method === "POST") {
    const sb = await req.json().catch(() => ({}));
    const sv = String(sb.v || "");
    const dot = sv.indexOf(".");
    const sid = parseInt(sv.slice(0, dot), 10);
    if (dot > 0 && sid > 0 && sameOrigin(req, env)) {
      const why = bvBotReason(req);
      await env.DB.prepare("UPDATE events_log SET detail = ? WHERE id = ? AND type = 'page_view' AND detail = ?").bind(why ? ("bot:" + why).slice(0, 200) : "human", sid, "pending:" + sv.slice(dot + 1)).run();
    }
    return new Response(null, { status: 204 });
  }
  if (path.startsWith("/logo/") && (method === "GET" || method === "HEAD")) {
    const lid = parseInt(path.slice(6), 10);
    const got = lid > 0 ? await env.KV.getWithMetadata(`logo:${lid}`, { type: "arrayBuffer" }) : null;
    if (!got || !got.value) return new Response("Not found", { status: 404 });
    const lt = got.metadata && got.metadata.type || "image/png";
    const lh = { "content-type": lt, "cache-control": "public, max-age=31536000, immutable", "x-content-type-options": "nosniff" };
    if (lt === "image/svg+xml") lh["content-security-policy"] = "sandbox; default-src 'none'; style-src 'unsafe-inline'";
    return new Response(method === "HEAD" ? null : got.value, { headers: lh });
  }
  if (BOOKVYO_GRAPHICS.has(path)) return bookvyoGraphic(path, method);
  if (path === "/icon.svg" || path === "/favicon.svg" || BOOKVYO_ICON_FILES.has(path)) return bookvyoIconResponse(path, method);
  if (path === "/manifest.webmanifest") return new Response(MANIFEST, { headers: { "content-type": "application/manifest+json" } });
  if (path === "/sw.js") return new Response(SW, { headers: { "content-type": "text/javascript", "cache-control": "no-cache" } });
  if (path === "/robots.txt") return new Response("User-agent: *\nDisallow: /app\nDisallow: /api\nDisallow: /m/\n", { headers: { "content-type": "text/plain" } });
  if (path === "/signup" && method === "GET") return hosted(env) ? html(signupPage(env)) : redirect("/");
  if (path === "/api/signup" && method === "POST") {
    if (!sameOrigin(req, env)) return json({ error: "Bad origin" }, 403);
    return handleSignup(env, req, await readBody(req));
  }
  if (path === "/api/stripe/webhook" && method === "POST") return stripeHook(req, env);
  if (path === "/login" && method === "GET") return html(loginPage());
  if (path === "/logout") return handleLogout(env, req);
  if (path === "/setup" && method === "GET") {
    const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM accounts").first();
    if (n.n > 0) return redirect("/login");
    return html(setupPage(url.searchParams.get("token")));
  }
  if (path === "/api/setup" && method === "POST") return handleSetup(env, req, await readBody(req));
  if (path === "/api/login" && method === "POST") return handleLogin(env, req, await readBody(req));
  if (path === "/app") {
    const me = await currentMember(env, req);
    if (!me) return redirect("/login");
    return html(appPage());
  }
  if (m = path.match(/^\/api\/owner\/(.+)$/)) {
    if (method !== "GET" && !sameOrigin(req, env)) return json({ error: "Bad origin" }, 403);
    const me = await currentMember(env, req);
    if (!me) return json({ error: "Log in" }, 401);
    return ownerApi(env, req, me, m[1], url);
  }
  if (m = path.match(/^\/oauth\/(google|microsoft)\/start$/)) {
    const me = await currentMember(env, req);
    if (!me) return redirect("/login");
    return oauthStart(env, me, m[1]);
  }
  if (m = path.match(/^\/oauth\/(google|microsoft)\/callback$/)) return oauthCallback(env, m[1], url);
  if (m = path.match(/^\/m\/([A-Za-z0-9_-]{20,})$/)) {
    const b = await env.DB.prepare("SELECT * FROM bookings WHERE manage_token = ?").bind(m[1]).first();
    if (!b || !["confirmed", "cancelled", "no_show", "held"].includes(b.status)) return html(notFoundPage("This link is not valid."), 404);
    const [event, member, account] = await Promise.all([
      env.DB.prepare("SELECT * FROM event_types WHERE id = ?").bind(b.event_type_id).first(),
      env.DB.prepare("SELECT * FROM members WHERE id = ?").bind(b.member_id).first(),
      env.DB.prepare("SELECT * FROM accounts WHERE id = ?").bind(b.account_id).first()
    ]);
    return html(managePage(env, { booking: b, event, member, account }));
  }
  if ((m = path.match(/^\/api\/m\/([A-Za-z0-9_-]{20,})\/cancel$/)) && method === "POST") {
    if (!sameOrigin(req, env)) return json({ error: "Bad origin" }, 403);
    const b = await env.DB.prepare("SELECT * FROM bookings WHERE manage_token = ?").bind(m[1]).first();
    if (!b) return json({ error: "Not found" }, 404);
    if (b.status !== "confirmed" || b.start_utc < now()) return json({ error: "This meeting can no longer be cancelled here." }, 400);
    await cancelBooking(env, b, { byHost: false });
    return json({ ok: true });
  }
  if (m = path.match(/^\/api\/p\/([a-z0-9-]+)\/([a-z0-9-]+)\/(slots|start|verify)$/)) {
    const ctx = await loadEvent(env, m[1], m[2]);
    if (!ctx || !ctx.event) return json({ error: "Not found" }, 404);
    if (!billingState(env, ctx.account).ok) return json({ error: "This booking page is paused." }, 403);
    if (m[3] === "slots" && method === "GET") return handleSlots(env, ctx, url);
    if (method !== "POST" || !sameOrigin(req, env)) return json({ error: "Bad request" }, 400);
    const body = await readBody(req);
    if (m[3] === "start") return handleStart(env, ctx, req, body);
    return handleVerify(env, ctx, body);
  }
  if (m = path.match(/^\/([a-z0-9-]+)$/)) {
    const bvP = await bvResolve(env, m[1]);
    if (bvP && bvP.moved) return redirect("/" + bvP.moved + url.search);
    const account = bvP ? bvP.account : null;
    if (!account) return html(notFoundPage(), 404);
    if (!billingState(env, account).ok) return html(notFoundPage("This booking page is paused. Please contact the person you want to meet."), 403);
    const member = await env.DB.prepare(`SELECT m.* FROM members m JOIN workspace_members w ON w.member_id = m.id WHERE w.account_id = ? ORDER BY (w.role = 'owner') DESC, m.id LIMIT 1`).bind(account.id).first();
    const events = await env.DB.prepare("SELECT * FROM event_types WHERE account_id = ? AND active = 1 ORDER BY id").bind(account.id).all();
    if (bvP.pin) {
      const mine = [];
      for (const ev of events.results) {
        const hs = await eventHosts(env, ev, null);
        if (hs.length ? hs.some((x) => x.id === bvP.pin.id) : ev.member_id === bvP.pin.id) mine.push(ev);
      }
      return html(profilePage(env, { ...account, handle: bvP.handle }, bvP.pin, mine));
    }
    return html(profilePage(env, account, member, events.results));
  }
  if (m = path.match(/^\/([a-z0-9-]+)\/([a-z0-9-]+)$/)) {
    const ctx = await loadEvent(env, m[1], m[2]);
    if (ctx && ctx.moved) return redirect("/" + ctx.moved + "/" + m[2] + url.search);
    if (!ctx || !ctx.event) return html(notFoundPage("This booking link is not active."), 404);
    if (!billingState(env, ctx.account).ok) return html(notFoundPage("This booking page is paused. Please contact the person you want to meet."), 403);
    const why = bvBotReason(req);
    const vtok = why ? "" : crypto.randomUUID().replace(/-/g, "");
    const pv = await env.DB.prepare(
      "INSERT INTO events_log (account_id, booking_id, event_type_id, type, detail, ts) VALUES (?,?,?,?,?,?)"
    ).bind(ctx.account.id, null, ctx.event.id, "page_view", why ? ("bot:" + why).slice(0, 200) : "pending:" + vtok, now()).run();
    const framed = html(bookingPage(env, { ...ctx, view: why ? "" : pv.meta.last_row_id + "." + vtok }));
    framed.headers.delete("x-frame-options");
    framed.headers.set("content-security-policy", "frame-ancestors 'self' https://masstortadagency.com https://www.masstortadagency.com");
    return framed;
  }
  return html(notFoundPage(), 404);
}
var BV_BOT_UA = ["bot", "crawl", "spider", "slurp", "preview", "scan", "headless", "python", "curl", "wget", "go-http", "java/", "okhttp", "axios", "node-fetch", "undici", "facebookexternalhit", "safelinks", "proofpoint", "mimecast", "barracuda", "lighthouse", "phantom", "httpclient", "libwww", "urlscan", "bitdefender", "trendmicro", "symantec", "forcepoint", "zscaler", "cisco", "fortinet", "sophos"];
var BV_DC_ASN = /* @__PURE__ */ new Set([8075, 15169, 396982, 16509, 14618, 8987, 14061, 16276, 24940, 63949, 20473, 22843, 26211, 30031, 15324, 13238, 45102, 31898, 36352, 53667, 22612, 54113, 62567, 32934, 54115]);
function bvBotReason(req) {
  if (req.method === "HEAD") return "head";
  const ua = (req.headers.get("user-agent") || "").toLowerCase();
  if (!ua) return "no user agent";
  for (const w of BV_BOT_UA) if (ua.includes(w)) return "ua " + w;
  const asn = req.cf && req.cf.asn;
  if (asn && BV_DC_ASN.has(asn)) return "asn" + asn + " " + (req.cf.asOrganization || "");
  return null;
}
function sameOrigin(req, env) {
  const o = req.headers.get("origin");
  if (!o) return true;
  try {
    return new URL(o).host === new URL(req.url).host || o === env.PUBLIC_BASE;
  } catch {
    return false;
  }
}
async function cron(env) {
  const t = now();
  const expired = await env.DB.prepare(`SELECT id, account_id, event_type_id FROM bookings WHERE status = 'pending' AND hold_until < ? LIMIT 200`).bind(t).all();
  for (const b of expired.results) {
    await env.DB.prepare(`UPDATE bookings SET status = 'abandoned' WHERE id = ? AND status = 'pending'`).bind(b.id).run();
    await logEvent(env, b.account_id, "abandoned", { booking_id: b.id, event_type_id: b.event_type_id });
  }
  const due = await env.DB.prepare(
    `SELECT * FROM bookings WHERE status = 'confirmed' AND start_utc > ? AND (
       (reminded_24 = 0 AND start_utc <= ? AND start_utc - created_at > 86400000) OR
       (reminded_1 = 0 AND start_utc <= ?)) LIMIT 100`
  ).bind(t, t + 24 * 36e5, t + 36e5).all();
  const cache = {};
  for (const b of due.results) {
    const is1 = b.start_utc <= t + 36e5;
    const sql = is1 ? "UPDATE bookings SET reminded_1 = 1, reminded_24 = 1 WHERE id = ? AND reminded_1 = 0" : "UPDATE bookings SET reminded_24 = 1 WHERE id = ? AND reminded_24 = 0";
    const upd = await env.DB.prepare(sql).bind(b.id).run();
    if (!upd.meta.changes) continue;
    if (is1 && b.start_utc - b.created_at < 2 * 36e5) continue;
    const key = b.event_type_id;
    if (!cache[key]) {
      const event2 = await env.DB.prepare("SELECT * FROM event_types WHERE id = ?").bind(b.event_type_id).first();
      const member2 = await env.DB.prepare("SELECT * FROM members WHERE id = ?").bind(b.member_id).first();
      const account = await env.DB.prepare("SELECT * FROM accounts WHERE id = ?").bind(b.account_id).first();
      cache[key] = { event: event2, member: member2, sender: await resendFor(env, account) };
    }
    const { event, member, sender } = cache[key];
    if (!sender) continue;
    const ctx = {
      booking: b,
      event,
      hostName: member.name,
      hostTz: member.time_zone,
      manageUrl: `${env.PUBLIC_BASE}/m/${b.manage_token}`,
      location: b.meet_url || event.location_detail || ""
    };
    await sendMail(sender, { to: b.booker_email, ...reminderEmail(ctx, is1 ? "in 1 hour" : "tomorrow"), reply_to: member.email }).then(() => logEvent(env, b.account_id, is1 ? "reminded_1" : "reminded_24", { booking_id: b.id })).catch((e) => logEvent(env, b.account_id, "email_error", { booking_id: b.id, detail: e.message }));
  }
  await env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(t).run();
}
var index_default = {
  async fetch(req, env) {
    try {
      return withHeaders(await route(req, env));
    } catch (e) {
      console.error(e && e.stack ? e.stack : e);
      const isApi = new URL(req.url).pathname.startsWith("/api/");
      return withHeaders(isApi ? json({ error: "Something went wrong. Try again." }, 500) : html(notFoundPage("Something went wrong. Try again."), 500));
    }
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(cron(env));
  }
};
export {
  index_default as default
};
