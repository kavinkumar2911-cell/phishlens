// PhishLens detector: the same models and rules as the Python project, in the browser.
// Links are only read as text. Nothing is opened and nothing is uploaded.
const MODEL_ONLY = 0.8, INTERCEPT = { email: 2.1858745, url: 0.20773098 };
const models = {};
let R, endings, popular;

export async function load(onProgress) {
  const files = ["email-model", "url-model", "domain-endings", "popular-domains", "rules"];
  let done = 0;
  const [email, url, ends, pop, rules] = await Promise.all(files.map(async (f) => {
    const res = await fetch(`data/${f}.json`);
    if (!res.ok) throw new Error("Could not load " + f);
    const json = await res.json();
    onProgress(++done, files.length);
    return json;
  }));
  models.email = new Map(email.map(([t, idf, w]) => [t, [idf, w]]));
  models.url = new Map(url.map(([t, idf, w]) => [t, [idf, w]]));
  endings = new Set(ends);
  popular = new Set(pop);
  R = rules;
  for (const k of ["SHORTENERS", "OPEN_HOSTS", "OPEN_DOMAINS", "RISKY_TLDS"]) R[k] = new Set(R[k]);
}

const clip = (x, n) => Math.max(-n, Math.min(n, x));
const logit = (p) => Math.log(p / (1 - p));
const verdictOf = (r) => (r >= 0.7 ? "phishing" : r >= 0.4 ? "suspicious" : "safe");
const reason = (title, detail, points) => ({ title, detail, points });

function finish(type, reasons, extra) {
  const risk = 1 / (1 + Math.exp(-clip(reasons.reduce((s, r) => s + r.points, 0), 30)));
  return { type, risk, verdict: verdictOf(risk),
    reasons: reasons.filter((r) => Math.abs(r.points) >= 0.05).sort((a, b) => Math.abs(b.points) - Math.abs(a.points)), ...extra };
}

// The AI alone may only raise suspicion. "Phishing" also needs a clear warning sign.
function modelReason(title, detail, score, signs) {
  const found = signs.reduce((s, r) => s + Math.max(r.points, 0), 0);
  if (found < 0.6 && score + found > MODEL_ONLY) {
    score = MODEL_ONLY - found;
    detail += " No strong warning sign was found, so this is not treated as proof.";
  }
  return reason(title, detail, score);
}

// TF-IDF with logistic regression. Returns the score and each term's share of it.
function scoreTerms(name, terms) {
  const counts = new Map(), shares = new Map();
  for (const t of terms) if (models[name].has(t)) counts.set(t, (counts.get(t) || 0) + 1);
  let norm = 0, score = INTERCEPT[name];
  for (const [t, n] of counts) {
    const v = (1 + Math.log(n)) * models[name].get(t)[0];
    norm += v * v;
    shares.set(t, v);
  }
  norm = Math.sqrt(norm) || 1;
  for (const [t, v] of shares) {
    const s = (v / norm) * models[name].get(t)[1];
    shares.set(t, s);
    score += s;
  }
  return { score: clip(score, 4), shares, counts };
}

/* ---------- Links ---------- */
export function registeredDomain(host) {
  const parts = host.split(".");
  for (let i = 0; i < parts.length; i++) {
    const name = parts.slice(i).join(".");
    if (endings.has("!" + name)) return name;
    if (endings.has(name) || endings.has("*." + parts.slice(i + 1).join("."))) return parts.slice(Math.max(i - 1, 0)).join(".");
  }
  return parts.slice(-2).join(".");
}

function splitUrl(url) {
  url = url.trim().replace(/^[<>"']+|[<>"']+$/g, "");
  const scheme = (url.match(/^([a-z][a-z0-9+.-]*):\/\//i) || [])[1];
  const m = (scheme ? url.slice(scheme.length + 3) : url).match(/^([^/?#]*)([^?#]*)(\?[^#]*)?/);
  const netloc = m[1], address = netloc.slice(netloc.lastIndexOf("@") + 1);
  if (/[[\]]/.test(netloc)) return { scheme: "", host: "", rest: "", hasAt: false };
  return { scheme: (scheme || "").toLowerCase(), host: address.split(":")[0].toLowerCase().replace(/\.+$/, ""),
    rest: m[2] + (m[3] && m[3].length > 1 ? m[3] : ""), hasAt: netloc.includes("@") };
}

const isIp = (h) => /^(\d{1,3}\.){3}\d{1,3}$/.test(h) && h.split(".").every((n) => +n < 256);
const isOfficial = (host, brand) => R.BRANDS[brand].some((d) => host === d || host.endsWith("." + d));
const brandName = (b) => R.DISPLAY[b] || b[0].toUpperCase() + b.slice(1);
const lookalike = (w) => w.replace(/[013457]/g, (c) => ({ 0: "o", 1: "l", 3: "e", 4: "a", 5: "s", 7: "t" })[c]);

function oneEdit(a, b) {
  if (a === b || Math.abs(a.length - b.length) > 1) return false;
  if (a.length > b.length) [a, b] = [b, a];
  let i = 0;
  while (i < a.length && a[i] === b[i]) i++;
  return a.length === b.length ? a.slice(i + 1) === b.slice(i + 1) : a.slice(i) === b.slice(i + 1);
}

function impersonated(host, path) {
  const domain = registeredDomain(host), brands = Object.keys(R.BRANDS);
  if (popular.has(domain) && !R.OPEN_DOMAINS.has(domain) && !R.OPEN_HOSTS.has(host)) return null;
  if (brands.some((b) => isOfficial(host, b))) return null;
  const words = host.split(/[.\-_]/).filter(Boolean);
  for (const b of brands) for (const w of words) {
    if (w === b || (b.length >= 6 && w.includes(b))) return [b, "name"];
    if (b.length >= 5 && lookalike(w) === b) return [b, "lookalike"];
    if (b.length >= 6 && w.length >= 6 && oneEdit(w, b)) return [b, "lookalike"];
  }
  try { path = decodeURIComponent(path); } catch { /* keep it as written */ }
  const segments = path.toLowerCase().split(/[^a-z0-9]+/);
  const inPath = brands.find((b) => b.length >= 5 && segments.includes(b));
  return inPath ? [inPath, "path"] : null;
}

function warningSigns(url) {
  const { scheme, host, rest, hasAt } = splitUrl(url), domain = registeredDomain(host), out = [];
  const add = (...a) => out.push(reason(...a));
  const isOpen = R.OPEN_DOMAINS.has(domain) || R.OPEN_HOSTS.has(host);
  const official = !isOpen && !R.SHORTENERS.has(domain) && Object.keys(R.BRANDS).some((b) => isOfficial(host, b));
  const known = official || (popular.has(domain) && !isOpen), tld = host.split(".").pop();
  if (isIp(host)) add("Uses a raw IP address", `The link goes to ${host} instead of a named website.`, 2);
  if (hasAt) add("Hides the real address with @", `Everything before @ is ignored. The link really opens ${host}.`, 2);
  if (host.includes("xn--")) add("Uses look-alike foreign letters", "The domain is written in punycode, which can imitate normal letters.", 1.5);
  const fake = impersonated(host, rest);
  if (fake) {
    const [b, how] = fake, real = R.BRANDS[b][0];
    add(`Pretends to be ${brandName(b)}`, {
      name: `The address contains “${b}” but belongs to ${domain}, not ${real}.`,
      lookalike: `${domain} is spelled almost like “${b}”. The real site is ${real}.`,
      path: `The page path mentions “${b}” but the site is ${domain}, not ${real}.` }[how], how === "path" ? 1.5 : 3);
  }
  if (R.SHORTENERS.has(domain)) add("Shortened link", `${domain} hides the final destination.`, 1.5);
  else if (official) add("Official website", `${domain} is the brand's own domain.`, -5);
  else if (known) add("Well-known website", `${domain} is on a list of the most visited domains.`, -3);
  if (R.CONTROLLED.some((e) => host.endsWith(e))) add("Restricted domain ending", "Only verified institutions can register this type of domain.", -2);
  if (isOpen) add("Free hosting or form service", "Anyone can publish a page here, including attackers.", 0.8);
  if (R.RISKY_TLDS.has(tld)) add("Domain ending often used for abuse", `.${tld} domains are cheap or free to register.`, 1);
  if (host.split(".").length - domain.split(".").length >= 3) add("Too many sub-domains", "Long chains of sub-domains are used to hide the real domain.", 1);
  const bait = R.BAIT.filter((w) => (host + rest).toLowerCase().includes(w));
  if (bait.length && !known) add("Login or account bait words", `Contains: ${bait.slice(0, 4).join(", ")}.`, Math.min(0.5 * bait.length, 1.5));
  if (scheme === "http" && !known) add("Not encrypted", "The link uses http:// instead of https://.", 0.4);
  return out;
}

export function checkUrl(url) {
  url = url.trim();
  const { scheme, host, rest } = splitUrl(url);
  if (!["", "http", "https"].includes(scheme)) throw new Error("Only http and https links can be checked.");
  if (!host.includes(".") || /\s/.test(url)) throw new Error("That does not look like a web link.");
  const text = `^${host.replace(/^www\./, "")}$${rest === "/" ? "" : rest.slice(0, 300)}`.toLowerCase();
  const grams = [];
  for (let n = 2; n <= 4; n++) for (let i = 0; i + n <= text.length; i++) grams.push(text.slice(i, i + n));
  const { score } = scoreTerms("url", grams), signs = warningSigns(url);
  const main = modelReason("AI model: URL pattern", `The spelling and structure ${score > 0 ? "look" : "do not look"} like known phishing links.`, score, signs);
  return finish("url", [main, ...signs], { url, domain: registeredDomain(host) });
}

/* ---------- Email ---------- */
const TOKEN = /(?<url>(?:https?:\/\/|www\.)\S+)|(?<mail>\S+@\S+\.\w+)|(?<num>\d[\d.,:/-]*)|(?<word>[a-z][a-z']+)/gi;
const LINK = /(?:https?:\/\/|www\.)[^\s<>"')\]]+/gi;
const SECRETS = /\b(?:enter|confirm|verify|provide|update|send|share|submit|reply with)\b[^.\n]{0,40}\b(?:password|pin|otp|cvv|card (?:number|details)|bank (?:account|details)|ssn|social security|credentials|login details)/i;
const WARNING = /\b(?:never|do not|don't|will not|won't)\b[^.\n]{0,40}$/i;
const URGENT = /\b(?:within \d+ (?:hours?|hrs|days?|minutes?)|immediately|urgent(?:ly)?|act now|final (?:notice|warning)|(?:account|access|mailbox)[^.\n]{0,30}(?:suspended|locked|limited|terminated|closed|deactivated|disabled)|will be (?:suspended|terminated|closed|deactivated|deleted))\b/i;
const ADVICE = /\b(?:never|do not|don't) (?:share|disclose|give)\b[^.\n]{0,40}\b(?:otp|pin|password|cvv|code)/i;

// Reads HTML without running it, and pairs each link's shown text with its real address.
export function readHtml(html) {
  const doc = new DOMParser().parseFromString(html, "text/html"), links = [];
  let text = "";
  (function walk(node) {
    if (node.nodeType === 3) { text += node.data; return; }
    const tag = node.nodeName;
    if (tag === "SCRIPT" || tag === "STYLE") return;
    if (["BR", "P", "DIV", "TR", "LI"].includes(tag)) text += "\n";
    node.childNodes.forEach(walk);
    if (tag === "A") links.push([node.textContent.trim(), node.getAttribute("href") || ""]);
  })(doc);
  return { text: text.replace(/\n\s*\n+/g, "\n\n").trim(), links };
}

function explainText(tokens, { shares, counts }) {
  const at = {}, words = {};
  const give = (gram, first, last) => {
    if (!shares.has(gram)) return;
    const part = shares.get(gram) / counts.get(gram) / (last - first + 1);
    for (let i = first; i <= last; i++) at[i] = (at[i] || 0) + part;
  };
  tokens.forEach((t, i) => { give(t.w, i, i); if (i) give(`${tokens[i - 1].w} ${t.w}`, i - 1, i); });
  const highlights = Object.entries(at).map(([i, points]) => {
    words[tokens[i].w] = (words[tokens[i].w] || 0) + points;
    return { start: tokens[i].start, end: tokens[i].end, points };
  });
  return { words, highlights };
}

function address(s) {
  const m = s.match(/^\s*(.*?)\s*<([^<>]*)>\s*$/);
  return m ? { name: m[1].replace(/^"|"$/g, ""), host: hostOf(m[2]) } : { name: "", host: hostOf(s) };
}
const hostOf = (a) => (a.includes("@") ? a.trim().split("@").pop().toLowerCase() : "");

export function checkEmail({ sender = "", subject = "", body = "", replyTo = "", links = [] }) {
  links = [...links];
  if (/<(?:a|p|div|html|table|br)\b/i.test(body)) {
    const page = readHtml(body);
    body = page.text;
    links.push(...page.links);
  }
  if (!body.trim() && !subject.trim()) throw new Error("Paste the email text first.");
  const text = `${subject}\n\n${body}`.trim();
  const tokens = [...text.slice(0, 20000).matchAll(TOKEN)].map((m) => {
    const kind = Object.keys(m.groups).find((k) => m.groups[k] !== undefined);
    return { w: kind === "word" ? m[0].toLowerCase().replace(/^'+|'+$/g, "") : `<${kind}>`, start: m.index, end: m.index + m[0].length };
  });
  const result = scoreTerms("email", tokens.flatMap((t, i) => (i ? [t.w, `${tokens[i - 1].w} ${t.w}`] : [t.w])));
  const { words, highlights } = explainText(tokens, result), score = result.score, sign = score > 0 ? 1 : -1;
  const listed = Object.entries(words).filter(([w, p]) => p * sign > 0.08 && w[0] !== "<").sort((a, b) => (b[1] - a[1]) * sign).slice(0, 6).map(([w]) => w);
  const detail = `The wording is similar to ${score > 0 ? "known scam" : "normal"} emails${listed.length ? ": " + listed.join(", ") : ""}.`;
  const reasons = [], add = (...a) => reasons.push(reason(...a));

  const { name, host } = address(sender), replyHost = address(replyTo).host;
  if (host) {
    const parts = name.toLowerCase().match(/[a-z0-9]+/g) || [], squashed = parts.join("");
    const b = Object.keys(R.BRANDS).find((b) => (parts.includes(b) || (b.length >= 6 && squashed.includes(b)) || host.includes(b)) && !isOfficial(host, b));
    if (b) add(`Sender is not really ${brandName(b)}`, `The email says ${brandName(b)} but was sent from ${host}.`, 2.5);
  }
  if (host && replyHost && registeredDomain(host) !== registeredDomain(replyHost)) add("Replies go somewhere else", `Sent from ${host} but replies go to ${replyHost}.`, 1);
  const secret = text.match(SECRETS), urgent = text.match(URGENT);
  if (secret && !WARNING.test(text.slice(0, secret.index))) add("Asks for private information", `“${secret[0]}”`, 1.5);
  if (urgent) add("Creates pressure", `“${urgent[0]}”`, 0.8);
  if (/\bgift ?cards?\b/i.test(text) && /\b(?:buy|purchase|get|send|scratch)\b/i.test(text)) add("Asks for gift cards", "Gift card requests are a very common scam because the money cannot be recovered.", 2);
  if (ADVICE.test(text) && !reasons.some((r) => r.points > 0)) add("Gives safety advice", "It tells you not to share secrets and does not ask for any.", -1.5);
  for (const [shown, real] of links) {
    const a = splitUrl(shown).host, b = splitUrl(real).host;
    if (/^(?:https?:\/\/)?(?:[\w-]+\.)+[a-z]{2,}(?:\/\S*)?$/i.test(shown) && a && b && registeredDomain(a) !== registeredDomain(b)) {
      add("Link text does not match its target", `Shows ${a} but opens ${b}.`, 2.5);
      break;
    }
  }
  const checked = [];
  for (const u of new Set([...links.map((l) => l[1]), ...(body.match(LINK) || []).map((l) => l.replace(/[.,;:!?]+$/, ""))])) {
    if (checked.length < 20) try { checked.push(checkUrl(u)); } catch { /* not a web link */ }
  }
  if (checked.length) {
    const worst = checked.reduce((a, b) => (b.risk > a.risk ? b : a));
    const trusted = (c) => c.risk < 0.1 && c.reasons.some((r) => r.title === "Official website" || r.title === "Restricted domain ending");
    if (worst.risk >= 0.4) {
      const why = worst.reasons.find((r) => r.points > 0 && !r.title.startsWith("AI"));
      add("Contains a risky link", `${worst.url} (${why ? why.title : "matches known phishing links"})`, clip(0.5 + 0.6 * Math.max(logit(Math.min(worst.risk, 1 - 1e-6)), 0), 3.5));
    } else if (checked.every(trusted)) add("Links go to official websites", [...new Set(checked.map((c) => c.domain))].sort().slice(0, 4).join(", "), -1.5);
  }
  reasons.push(modelReason("AI model: wording", detail, score, reasons));
  return finish("email", reasons, { text, highlights, links: checked });
}

/* ---------- QR codes ---------- */
const KINDS = [["upi:", "Payment request", "Scanning this starts a payment from you. You never need to scan or enter a PIN to receive money."],
  ["bitcoin:", "Crypto payment", "Scanning this starts a crypto payment, which cannot be reversed."],
  ["ethereum:", "Crypto payment", "Scanning this starts a crypto payment, which cannot be reversed."],
  ["wifi:", "Wi-Fi login", "Scanning this joins a Wi-Fi network. Only join networks you trust."],
  ["smsto:", "Text message", "Scanning this prepares an SMS. Premium numbers can cost money."],
  ["sms:", "Text message", "Scanning this prepares an SMS. Premium numbers can cost money."],
  ["tel:", "Phone call", "Scanning this starts a call. Check the number first."],
  ["javascript:", "Script", "This contains program code, not a normal link."]];

export function checkPayload(content) {
  const low = content.trim().toLowerCase(), plain = { type: "qr", content, risk: null };
  if (/^(https?:\/\/|www\.)/.test(low) || (splitUrl(low).host.includes(".") && !/[ :@]/.test(low))) {
    try { return { ...checkUrl(content), type: "qr", content, kind: "Web link" }; }
    catch (e) { return { ...plain, kind: "Web link", verdict: "suspicious", reasons: [reason("Unreadable link", e.message, 1)] }; }
  }
  const k = KINDS.find(([prefix]) => low.startsWith(prefix));
  return k ? { ...plain, kind: k[1], verdict: "suspicious", reasons: [reason(k[1], k[2], 1)] }
    : { ...plain, kind: "Plain text", verdict: "safe", reasons: [reason("No link inside", "This QR code only contains text.", -1)] };
}

// Finds every QR code in a picture. Each code found is painted over before looking again.
export async function readQrCodes(blob) {
  let bitmap;
  try { bitmap = await createImageBitmap(blob); } catch { throw new Error("That file is not a readable image."); }
  const side = Math.max(bitmap.width, bitmap.height), canvas = document.createElement("canvas"), found = new Set();
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  for (const target of [Math.min(side, 1600), Math.min(side * 2, 2400), 800, 500]) {
    const s = target / side, pad = 30;
    canvas.width = bitmap.width * s + 2 * pad;
    canvas.height = bitmap.height * s + 2 * pad;
    ctx.fillStyle = "#fff";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(bitmap, pad, pad, bitmap.width * s, bitmap.height * s);
    for (let i = 0; i < 6; i++) {
      const img = ctx.getImageData(0, 0, canvas.width, canvas.height), code = jsQR(img.data, img.width, img.height);
      if (!code) break;
      if (code.data) found.add(code.data);
      const l = code.location;
      ctx.beginPath();
      for (const p of [l.topLeftCorner, l.topRightCorner, l.bottomRightCorner, l.bottomLeftCorner]) ctx.lineTo(p.x, p.y);
      ctx.fill();
    }
    if (found.size) break;
  }
  return [...found];
}

export async function checkSavedEmail(file) {
  const { default: PostalMime } = await import("./vendor/postal-mime/postal-mime.js");
  const mail = await PostalMime.parse(await file.arrayBuffer());
  const who = (a) => (a ? `${a.name || ""} <${a.address || ""}>` : "");
  const page = mail.html ? readHtml(mail.html) : { text: "", links: [] };
  const plain = mail.text || "", codes = [];
  for (const a of (mail.attachments || []).filter((a) => a.mimeType.startsWith("image/")).slice(0, 10)) {
    try { codes.push(...(await readQrCodes(new Blob([a.content], { type: a.mimeType }))).map(checkPayload)); } catch { /* not a readable picture */ }
  }
  const body = plain.length > page.text.length ? plain : page.text;
  const result = checkEmail({ sender: who(mail.from), replyTo: who(mail.replyTo && mail.replyTo[0]), subject: mail.subject || "",
    body: body || (codes.length ? "(image only)" : ""), links: page.links });
  // A dangerous QR code inside the email makes the whole email dangerous.
  const rank = { safe: 0, suspicious: 1, phishing: 2 }, worst = codes.reduce((a, b) => (!a || rank[b.verdict] > rank[a.verdict] ? b : a), null);
  if (worst && rank[worst.verdict]) {
    result.reasons.unshift(reason("Contains a risky QR code", worst.content.slice(0, 200), 3));
    if (rank[worst.verdict] > rank[result.verdict]) Object.assign(result, { verdict: worst.verdict, risk: Math.max(result.risk, worst.risk || 0.5) });
  }
  return { ...result, qr: codes };
}
