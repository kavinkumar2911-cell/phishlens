import { load, checkEmail, checkUrl, checkPayload, readQrCodes, checkSavedEmail } from "./detector.js";

const $ = (s, root = document) => root.querySelector(s);
const output = $("#output");
const NAMES = { phishing: "Phishing", suspicious: "Suspicious", safe: "Looks safe" };
const ADVICE = {
  phishing: "Do not click, reply or enter any details. Delete it or report it.",
  suspicious: "Be careful. Check with the sender through a contact you already trust.",
  safe: "No strong signs of phishing. Still avoid sharing passwords or codes.",
};
const SAMPLES = {
  scam: ["PayPal Support <service@paypa1-secure.example>", "Your account has been suspended",
    "Dear customer,\n\nWe noticed unusual activity on your account. Your account will be closed within 24 hours.\n\nPlease verify your password and card details here to restore access:\nhttp://paypal.com.account-verify.example/login\n\nPayPal Security Team"],
  real: ["Priya <priya@college.example>", "Notes for tomorrow",
    "Hey,\n\nCan you send me the notes from today's class? I missed the second half. Are we still meeting at 5 to work on the project?\n\nThanks,\nPriya"],
};

const CHECKS = {
  async email(f) {
    const file = f.file.files[0];
    if (file) {
      const r = await checkSavedEmail(file);
      return [r, ...r.qr];
    }
    return [checkEmail({ sender: f.sender.value, subject: f.subject.value, body: f.body.value })];
  },
  async url(f) { return [checkUrl(f.url.value)]; },
  async qr(f) {
    if (!f.file.files[0]) throw new Error("Choose an image first.");
    const codes = await readQrCodes(f.file.files[0]);
    if (!codes.length) throw new Error("No QR code was found. Try a sharper or closer picture.");
    return codes.map(checkPayload);
  },
};
const ready = load((n, all) => { $("#status").textContent = `Loading the AI models… ${n} of ${all}`; });
ready.then(() => { $("#status").textContent = "Ready. Checks run inside your browser."; },
  () => { $("#status").textContent = "The AI models could not load. Check your connection and reload the page."; });

// Results can contain attacker-written text, so it is always added as text, never as HTML.
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

document.querySelectorAll("[role=tab]").forEach((tab) => tab.addEventListener("click", () => {
  document.querySelectorAll("[role=tab]").forEach((t) => {
    t.setAttribute("aria-selected", t === tab);
    document.getElementById(t.getAttribute("aria-controls")).hidden = t !== tab;
  });
}));

function reasonsList(reasons) {
  const box = el("div");
  box.append(el("h3", "", "Why this result"));
  const key = el("div", "key");
  key.append(el("span", "", "safer"), el("span", "", "riskier"));
  box.append(key);
  const list = el("ul", "why");
  const most = Math.max(4, ...reasons.map((r) => Math.abs(r.points)));
  for (const r of reasons) {
    const li = el("li"), text = el("div"), bar = el("div", "bar"), fill = el("i", r.points > 0 ? "up" : "down");
    text.append(el("strong", "", r.title), el("span", "", r.detail));
    fill.style.width = (Math.abs(r.points) / most) * 50 + "%";
    bar.setAttribute("role", "img");
    bar.setAttribute("aria-label", r.points > 0 ? "raises the risk" : "lowers the risk");
    bar.append(fill);
    li.append(text, bar);
    list.append(li);
  }
  box.append(list);
  return box;
}

function highlighted(text, marks) {
  const box = el("div", "message");
  const most = Math.max(0.3, ...marks.map((m) => Math.abs(m.points)));
  let at = 0;
  for (const m of marks) {
    const strength = Math.abs(m.points) / most;
    if (strength < 0.15 || m.start < at) continue;
    box.append(text.slice(at, m.start));
    const mark = el("mark", "", text.slice(m.start, m.end));
    mark.style.background = `rgba(${m.points > 0 ? "220,60,45" : "40,150,85"},${0.12 + strength * 0.4})`;
    box.append(mark);
    at = m.end;
  }
  box.append(text.slice(at));
  return box;
}

function resultCard(r) {
  const box = el("div", "code");
  if (r.content !== undefined) box.append(el("h3", "", "QR code contains: " + r.kind.toLowerCase()), el("p", "found", r.content));
  const top = el("div", "verdict");
  top.append(el("h2", r.verdict, NAMES[r.verdict]));
  if (r.risk !== null) {
    const pct = Math.min(99, Math.max(1, Math.round(r.risk * 100)));
    const score = el("b", r.verdict, pct + "% ");
    score.append(el("small", "", "risk"));
    top.append(score);
    const meter = el("div", "meter " + r.verdict), fill = el("i");
    fill.style.width = pct + "%";
    meter.append(fill);
    box.append(top, meter);
  } else box.append(top);
  box.append(el("p", "advice", ADVICE[r.verdict]), reasonsList(r.reasons));
  if (r.highlights) {
    box.append(el("h3", "", "What the AI noticed in the text"),
      el("p", "hint", "Red words push towards phishing, green words push towards safe."), highlighted(r.text, r.highlights));
  }
  if (r.links && r.links.length) {
    box.append(el("h3", "", "Links found"));
    const ul = el("ul", "links");
    for (const l of r.links) {
      const li = el("li", "", l.url + " ");
      li.append(el("b", l.verdict, NAMES[l.verdict]));
      ul.append(li);
    }
    box.append(ul);
  }
  return box;
}

document.querySelectorAll("form").forEach((form) => form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const button = $(".go", form);
  button.disabled = true;
  try {
    await ready;
    output.replaceChildren(...(await CHECKS[form.id](form)).map(resultCard));
  } catch (err) {
    output.replaceChildren(el("p", "error", err.message));
  }
  button.disabled = false;
  if (innerWidth <= 820) output.scrollIntoView({ behavior: "smooth" });
}));

document.querySelectorAll("[data-sample]").forEach((b) => b.addEventListener("click", () => {
  const f = $("#email");
  f.reset();
  [f.sender.value, f.subject.value, f.body.value] = SAMPLES[b.dataset.sample];
  f.requestSubmit();
}));
document.querySelectorAll("[data-link]").forEach((b) => b.addEventListener("click", () => { $("#url").url.value = b.dataset.link; $("#url").requestSubmit(); }));
document.querySelectorAll("[data-file]").forEach((b) => b.addEventListener("click", async () => {
  const form = b.closest("form"), blob = await (await fetch("samples/" + b.dataset.file)).blob(), box = new DataTransfer();
  form.reset();
  box.items.add(new File([blob], b.dataset.file, { type: blob.type }));
  form.file.files = box.files;
  form.file.dispatchEvent(new Event("change"));
  form.requestSubmit();
}));

const file = $("#qr input"), drop = $("#drop"), preview = $("#preview");
function showPreview() {
  if (!file.files[0]) { preview.hidden = true; return; }
  URL.revokeObjectURL(preview.src);
  preview.src = URL.createObjectURL(file.files[0]);
  preview.hidden = false;
  $("#dropText").textContent = file.files[0].name;
}
function take(files) { if (files.length) { file.files = files; showPreview(); } }
file.addEventListener("change", showPreview);
for (const n of ["dragover", "dragleave", "drop"]) drop.addEventListener(n, (e) => { e.preventDefault(); drop.classList.toggle("over", n === "dragover"); });
drop.addEventListener("drop", (e) => take(e.dataTransfer.files));
document.addEventListener("paste", (e) => { if (!$("#qr").hidden) take(e.clipboardData.files); });
