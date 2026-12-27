/* Wakeboard: popups, job progress and quiet refresh. No dependencies, no build step.
   Without this file every control still works as a plain link or form. */
(() => {
  "use strict";
  const body = document.body;
  if (!("authed" in body.dataset) || !window.HTMLDialogElement) return;
  const base = body.dataset.base;
  const csrf = JSON.parse(body.getAttribute("hx-headers"))["X-CSRF-Token"];
  const url = path => base + "/" + path.replace(/^\//, "");
  const $ = id => document.getElementById(id);
  const sheet = $("sheet"), sheetTitle = $("sheet-title"), sheetBody = $("sheet-body"), sheetActions = $("sheet-actions");
  const still = matchMedia("(prefers-reduced-motion: reduce)");

  /* ---- small helpers ---- */

  // Server data only ever arrives here as text, never as markup.
  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function icon(name) {
    const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg");
    const use = document.createElementNS(ns, "use");
    svg.setAttribute("class", "icon");
    svg.setAttribute("aria-hidden", "true");
    use.setAttribute("href", "#i-" + name);
    svg.append(use);
    return svg;
  }
  function button(text, cls, onclick) {
    const b = el("button", "btn " + (cls || ""), text);
    b.type = "button";
    b.addEventListener("click", onclick);
    return b;
  }
  const setText = (n, t) => { if (n.textContent !== t) n.textContent = t; };
  const clock = s => Math.floor(s / 60) + ":" + String(Math.floor(s % 60)).padStart(2, "0");
  const about = s => s < 100 ? `about ${Math.max(5, Math.round(s / 5) * 5)} seconds` : `about ${Math.round(s / 60)} minutes`;

  /* ---- talking to the server ---- */

  let lost = false;
  function setLost(v) {
    if (v === lost) return;
    lost = v;
    $("offline").hidden = !v;
    sheet.classList.toggle("lost", v);
  }
  async function call(path, opts = {}, timeout = 10000) {
    let r;
    try {
      r = await fetch(url(path), { credentials: "same-origin", cache: "no-store", signal: AbortSignal.timeout(timeout), ...opts });
    } catch (e) {
      setLost(true);
      throw e;
    }
    // A proxy in front answers 502 to 504 while Wakeboard itself is away.
    if (r.status >= 502 && r.status <= 504) { setLost(true); throw new Error("unreachable"); }
    setLost(false);
    if (r.status === 401) { location.assign(url("login")); throw new Error("session ended"); }
    return r;
  }
  async function getJSON(path) {
    const r = await call(path, { headers: { Accept: "application/json" } });
    return { status: r.status, data: await r.json() };
  }

  /* ---- the popup ---- */

  let shown = null;        // id of the job the popup shows
  let view = null;         // its DOM nodes
  let origin = null;       // the card the popup was opened from

  function openSheet(title, opts = {}) {
    sheet.classList.remove("closing");
    sheet.dataset.state = opts.state || "ask";
    setText(sheetTitle, title);
    sheetBody.replaceChildren();
    sheetActions.replaceChildren();
    shown = view = null;
    if (!sheet.open) {
      origin = document.activeElement?.closest("[data-key]")?.dataset.key;
      sheet.showModal();
    }
  }
  function hideSheet() {
    if (!sheet.open || sheet.classList.contains("closing")) return;
    sheet.classList.add("closing");
    setTimeout(() => { if (sheet.classList.contains("closing")) sheet.close(); }, still.matches ? 0 : 170);
  }
  sheet.addEventListener("cancel", e => { e.preventDefault(); hideSheet(); });
  sheet.addEventListener("click", e => { if (e.target === sheet) hideSheet(); });
  sheet.addEventListener("close", () => {
    sheet.classList.remove("closing");
    shown = view = null;
    sessionStorage.removeItem("wb-job");
    // The pressed control may be gone by now (its system runs): stay on the same card.
    if (origin && (!document.activeElement || document.activeElement === body)) {
      document.querySelector(`[data-key="${CSS.escape(origin)}"]`)?.querySelector("a, button, summary")?.focus({ preventScroll: true });
    }
    if (location.pathname.startsWith(url("confirm/"))) location.assign(url(""));
  });

  function showWaiting(title, text) {
    openSheet(title, { state: "running" });
    sheetBody.append(el("p", "now", text));
    sheetActions.append(button("Hide", "", hideSheet));
    sheetTitle.focus();
  }

  function showMessage(title, text, state, again) {
    openSheet(title, { state });
    if (text) sheetBody.append(el("p", "", text));
    sheetActions.append(button("Close", "", hideSheet));
    if (again) sheetActions.append(button("Try again", "main", again));
    sheetActions.firstChild.focus();
  }

  function showAsk(ask) {
    openSheet(ask.title);
    let agree = null;
    if (ask.warn) {
      const w = el("p", "msg warn");
      w.append(el("strong", "", "Warning: "), ask.warn);
      sheetBody.append(w);
    }
    for (const line of ask.body) sheetBody.append(el("p", "", line));
    for (const l of ask.lists) {
      sheetBody.append(el("h3", "", l.head));
      const ul = el("ul", "names");
      for (const n of l.names) ul.append(el("li", "", n));
      sheetBody.append(ul);
    }
    const cancel = button(ask.yes ? "Cancel" : "Close", "", hideSheet);
    sheetActions.append(cancel);
    if (ask.yes) {
      const yes = button(ask.yes, ask.tone, () => run(ask.post, { confirm: "1", ...ask.fields }, ask.doing));
      if (ask.warn) {
        const lab = el("label", "check");
        agree = el("input");
        agree.type = "checkbox";
        agree.addEventListener("change", () => { yes.disabled = !agree.checked; });
        yes.disabled = true;
        lab.append(agree, el("span", "", "I understand that Wakeboard goes offline"));
        sheetBody.append(lab);
      }
      sheetActions.append(yes);
    }
    cancel.focus();
  }

  async function askFrom(path) {
    showWaiting("One moment", "Checking what this affects");
    try {
      const { status, data } = await getJSON(path);
      if (!sheet.open) return;
      if (status === 200) showAsk(data);
      else showMessage("Not possible", data.error, "failed");
    } catch (e) {
      if (sheet.open) showMessage("No answer", "Wakeboard did not answer. Nothing was changed.", "failed", () => askFrom(path));
    }
  }

  async function run(path, fields, title) {
    const again = () => run(path, fields, title);
    showWaiting(title, "Starting");
    let status, data;
    try {
      const r = await call(path, {
        method: "POST", body: new URLSearchParams(fields),
        headers: { Accept: "application/json", "X-CSRF-Token": csrf },
      }, 30000);
      status = r.status;
      data = await r.json();
    } catch (e) {
      // It may have arrived, so do not offer to send it twice.
      if (sheet.open) showMessage("No answer", "Wakeboard did not answer. Check the machine before you try again.", "failed");
      refresh();
      return;
    }
    if (status === 202) {
      track(data);
      if (sheet.open) showJob(data);
      refresh();
    } else if (status >= 400) {
      if (sheet.open) showMessage("That did not start", data.error, "failed", again);
      else toast(data.error, "failed");
    } else if (data.goto != null) {
      location.assign(url(data.goto));
    } else if (sheet.open) showMessage("Done", data.message, "ok");
    else toast(data.message, "ok");
  }

  /* ---- a job in the popup ---- */

  function showJob(job) {
    if (shown !== job.id || !view) {
      openSheet(job.view.title, { state: job.view.state });
      shown = job.id;
      sessionStorage.setItem("wb-job", job.id);
      view = {
        now: el("p", "now"), bar: el("div", "bar"), fill: el("i"), time: el("p", "time"),
        steps: el("div", "parts"), raw: el("details", "raw"), rawList: el("ul"), hint: el("p", "hint bg", "You can close this, and it carries on in the background. Cancel stops Wakeboard from waiting and from doing the later steps. It cannot take back a signal or command that was already sent."),
        state: "", born: performance.now() - job.elapsed_s * 1000,
      };
      view.now.setAttribute("aria-live", "polite");
      view.bar.append(view.fill);
      view.raw.append(el("summary", "", "Details"), view.rawList);
      sheetBody.append(view.now, view.bar, view.time, view.steps, view.raw, view.hint);
      sheetTitle.focus();
    }
    const v = job.view, running = v.state === "running";
    sheet.dataset.state = v.state;
    setText(sheetTitle, v.title);
    setText(view.now, v.now);
    view.now.hidden = !v.now || (v.state === "ok" && v.now === "Done");
    view.hint.hidden = !running;
    view.typical = v.typical_s;
    if (!running && !document.hidden) sessionStorage.removeItem("wb-job");   // seen: do not reopen it
    drawTime(running, job.elapsed_s);
    drawSteps(v);
    const raw = v.parts.flatMap(p => p.steps.filter(s => s.detail).map(s => (v.parts.length > 1 ? p.title + ": " : "") + s.text + ": " + s.detail));
    view.raw.hidden = !raw.length;
    sync(view.rawList, raw, () => el("li"), (li, t) => setText(li, t));
    if (view.state !== v.state || view.cancelling !== v.cancelling) {
      const had = sheetActions.contains(document.activeElement);
      view.state = v.state;
      view.cancelling = v.cancelling;
      sheetActions.replaceChildren(button(running ? "Hide" : v.state === "ok" ? "Done" : "Close", v.state === "ok" ? "main" : "", hideSheet));
      if (running) {
        const stop = button(v.cancelling ? "Cancelling" : "Cancel", "stop", () => { stop.disabled = true; cancelJob(job.id, stop); });
        stop.disabled = v.cancelling;
        sheetActions.append(stop);
      }
      if (v.retry) sheetActions.append(button("Try again", "main", () => retry(v)));
      if (had || !running) sheetActions.firstChild.focus();
    }
  }
  function retry(v) {
    const r = v.retry;
    if (r.ask) askFrom(`confirm/${r.action}?target=${encodeURIComponent(r.target)}`);
    else run(r.post, r.fields, v.title);
  }
  function drawTime(running, elapsed) {
    const t = view.typical;
    view.bar.hidden = !running || !t;
    if (running && t) view.fill.style.transform = `scaleX(${Math.min(0.96, elapsed / t)})`;
    setText(view.time, !running ? `Took ${clock(elapsed)}` :
      clock(elapsed) + (!t ? "" : elapsed > t * 1.3 ? ", longer than usual" : `, usually ${about(t)}`));
  }
  function drawSteps(v) {
    const many = v.parts.length > 1;
    sync(view.steps, v.parts, () => {
      const d = el("div", "part");
      d.append(el("p", "parthead"), el("ol", "steps"));
      return d;
    }, (d, p) => {
      const [head, list] = d.children;
      head.hidden = !many;
      list.hidden = many;
      if (many) {
        head.className = "parthead " + p.state;
        mark(head, { running: "now", ok: "done" }[p.state] || p.state, p.title, p.now);
      } else {
        sync(list, p.steps, () => el("li"), (li, s) => {
          if (li.className !== s.state) li.className = s.state;
          mark(li, s.state, s.text);
        });
      }
    });
  }
  function mark(n, state, text, note) {
    if (n.dataset.mark !== state) {
      n.dataset.mark = state;
      const m = el("span", "mark");
      if (state === "done" || state === "failed" || state === "cancelled") m.append(icon(state === "done" ? "check" : "cross"));
      else if (state === "now") m.append(el("span", "spin"));
      n.replaceChildren(m, el("span", "t"), el("span", "sr", { done: " (done)", failed: " (failed)", cancelled: " (cancelled)", now: " (in progress)", todo: "" }[state]));
    }
    const t = n.children[1];
    if (note == null) setText(t, text);
    else {
      if (!t.firstElementChild) t.append(el("strong"), el("span", "note"));
      setText(t.children[0], text);
      setText(t.children[1], note);
    }
  }
  function sync(parent, items, make, fill) {
    while (parent.children.length > items.length) parent.lastElementChild.remove();
    items.forEach((it, i) => {
      if (!parent.children[i]) parent.append(make());
      fill(parent.children[i], it);
    });
  }
  setInterval(() => {
    if (view && view.state === "running" && !lost) drawTime(true, (performance.now() - view.born) / 1000);
  }, 500);

  /* ---- following jobs ---- */

  const running = new Set();
  let jobTimer = 0;
  function track(job) {
    if (job.state !== "running") return;
    running.add(job.id);
    if (!jobTimer) jobTimer = setTimeout(followJobs, 700);
  }
  async function followJobs() {
    let ended = false;
    for (const id of [...running]) {
      try {
        const { status, data } = await getJSON("jobs/" + encodeURIComponent(id));
        if (!running.has(id)) continue;      // cancelled meanwhile: this answer is from before
        if (status === 404) {
          running.delete(id);
          if (shown === id) showMessage("Lost track of this", "Wakeboard restarted and no longer follows this action. Look at the machine to see how it ended.", "failed");
          continue;
        }
        if (status !== 200) continue;
        if (shown === id && sheet.open) showJob(data);
        if (data.state === "running") continue;
        running.delete(id);
        ended = true;
        if (shown !== id || !sheet.open) toast(data.view.title, data.view.state, data);
      } catch (e) { break; }   // the bar says so; try again below
    }
    if (ended) refresh();
    jobTimer = running.size ? setTimeout(followJobs, document.hidden ? 5000 : 1000) : 0;
  }
  async function cancelJob(id, btn) {
    try {
      const r = await call(`jobs/${encodeURIComponent(id)}/cancel`, {
        method: "POST", headers: { Accept: "application/json", "X-CSRF-Token": csrf },
      });
      const data = await r.json();
      if (r.status !== 200) {              // most likely it finished just now: following it shows how
        if (shown !== id) toast(data.error, "failed");
      } else {
        const over = data.state !== "running" && running.delete(id);
        if (shown === id && sheet.open) showJob(data);
        else if (over) toast(data.view.title, data.view.state, data);
      }
    } catch (e) {
      if (shown !== id) toast("Wakeboard did not answer, so this may still be running.", "failed");
      btn.disabled = false;
    }
    refresh();
  }
  async function openJob(id) {
    showWaiting("One moment", "Loading");
    try {
      const { status, data } = await getJSON("jobs/" + encodeURIComponent(id));
      if (!sheet.open) return;
      if (status !== 200) return showMessage("Not found", "Wakeboard no longer remembers this action. The audit log does.", "failed");
      track(data);
      showJob(data);
    } catch (e) {
      if (sheet.open) showMessage("No answer", "Wakeboard did not answer.", "failed", () => openJob(id));
    }
  }

  function toast(text, state, job) {
    const t = el("div", "toast " + state);
    t.append(icon(state === "ok" ? "check" : "warn"), el("span", "", text));
    const gone = () => { t.classList.add("closing"); setTimeout(() => t.remove(), still.matches ? 0 : 170); };
    if (job && state !== "ok") t.append(button("Details", "quiet", () => { gone(); openJob(job.id); }));
    $("toasts").append(t);
    setTimeout(gone, state === "ok" ? 5000 : 12000);
  }

  /* ---- quiet refresh ---- */

  const polled = document.querySelector("[data-poll]");
  let etag = "", pollTimer = 0, polling = false, pollAgain = false;

  // Make `a` look like `b` without replacing what has not changed, so focus, open menus,
  // scroll position and running transitions survive.
  function morph(a, b) {
    if (a.nodeType !== b.nodeType || a.nodeName !== b.nodeName) return a.replaceWith(b);
    if (a.nodeType !== 1) { if (a.data !== b.data) a.data = b.data; return; }
    for (const { name } of [...a.attributes]) {
      if (!b.hasAttribute(name) && !(name === "open" || name.startsWith("data-js") || (a.dataset.ask != null && (name === "role" || name === "aria-haspopup")))) a.removeAttribute(name);
    }
    for (const { name, value } of [...b.attributes]) if (a.getAttribute(name) !== value) a.setAttribute(name, value);
    const from = [...a.childNodes], to = [...b.childNodes];
    to.forEach((n, i) => from[i] ? morph(from[i], n) : a.append(n));
    from.slice(to.length).forEach(n => n.remove());
  }
  function swap(html) {
    const t = document.createElement("template");
    t.innerHTML = html;                       // our own server-rendered, escaped fragment
    const fresh = [...t.content.firstElementChild.children];
    const old = new Map([...polled.children].map(n => [n.dataset.key, n]));
    fresh.forEach((n, i) => {
      const cur = old.get(n.dataset.key);
      if (cur) {
        old.delete(n.dataset.key);
        if ($("status") && cur.className !== n.className && !n.classList.contains("busy")) {   // the device page's numbers
          window.htmx?.ajax("GET", url(polled.dataset.poll.replace(/card$/, "status")), { target: "#status", swap: "outerHTML" });
        }
        const had = cur.contains(document.activeElement);
        if (polled.children[i] !== cur) polled.insertBefore(cur, polled.children[i] || null);
        morph(cur, n);
        if (had && !cur.contains(document.activeElement)) cur.querySelector("a, button, summary")?.focus({ preventScroll: true });
      } else polled.insertBefore(n, polled.children[i] || null);
    });
    old.forEach(n => n.remove());
    enhance();
  }
  function enhance() {
    for (const a of document.querySelectorAll("a[data-ask]")) {
      a.setAttribute("role", "button");
      a.setAttribute("aria-haspopup", "dialog");
    }
    for (const b of document.querySelectorAll('[data-job][data-state="running"]')) track({ id: b.dataset.job, state: "running" });
  }
  async function refresh() {
    if (!polled) return;
    if (polling) { pollAgain = true; return; }
    polling = true;
    clearTimeout(pollTimer);
    try {
      const r = await call(polled.dataset.poll, { headers: { "HX-Request": "true", ...(etag && { "If-None-Match": etag }) } });
      if (r.status === 200) {
        etag = r.headers.get("etag") || "";
        swap(await r.text());
      } else if (r.status === 404) location.assign(url(""));
    } catch (e) { /* the bar says so */ }
    polling = false;
    if (pollAgain) { pollAgain = false; return refresh(); }
    if (!document.hidden) pollTimer = setTimeout(refresh, running.size ? 2000 : 5000);
  }
  document.addEventListener("visibilitychange", () => {
    clearTimeout(pollTimer);
    if (document.hidden) return;
    refresh();
    if (running.size) { clearTimeout(jobTimer); jobTimer = setTimeout(followJobs, 0); }
  });

  /* ---- presses ---- */

  document.addEventListener("click", e => {
    const menu = e.target.closest("details.menu");
    for (const d of document.querySelectorAll("details.menu[open]")) {
      if (d !== menu || e.target.closest(".item")) d.open = false;
    }
    const plain = e.button === 0 && !e.ctrlKey && !e.metaKey && !e.shiftKey;
    const a = e.target.closest("a[data-ask]");
    if (a && plain) {
      e.preventDefault();
      if (a.dataset.ask) showAsk(JSON.parse(a.dataset.ask));
      else askFrom(a.getAttribute("href").slice(base.length));
      return;
    }
    const j = e.target.closest("[data-job]");
    if (j) openJob(j.dataset.job);
  });
  document.addEventListener("submit", e => {
    const f = e.target;
    if (f.matches("[data-run]")) {
      e.preventDefault();
      const fields = Object.fromEntries(new FormData(f));
      delete fields.csrf;
      run(f.getAttribute("action").slice(base.length), fields, f.dataset.title);
    } else if (f.matches("[data-cancel]")) {
      e.preventDefault();
      const b = f.querySelector("button");
      b.disabled = true;
      cancelJob(f.dataset.cancel, b);
    } else if (f.matches("[data-ask-form]")) {
      e.preventDefault();
      const q = new URLSearchParams({ target: f.dataset.target, preset: f.elements.preset.value });
      askFrom(`confirm/${f.dataset.askForm}?${q}`);
    }
  });
  document.addEventListener("keydown", e => {
    const a = e.target.closest?.("a[data-ask]");
    if (a && e.key === " ") { e.preventDefault(); a.click(); return; }
    const menu = e.target.closest?.("details.menu[open]");
    if (!menu) return;
    const items = [menu.querySelector("summary"), ...menu.querySelectorAll(".item")];
    if (e.key === "Escape") { menu.open = false; items[0].focus(); }
    else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const i = items.indexOf(document.activeElement) + (e.key === "ArrowDown" ? 1 : -1);
      items[Math.max(0, Math.min(items.length - 1, i))].focus();
    }
  });
  // Open upwards when there is no room below.
  document.addEventListener("toggle", e => {
    const d = e.target;
    if (!d.matches?.("details.menu")) return;
    delete d.dataset.jsUp;
    if (d.open && d.querySelector(".pop").getBoundingClientRect().bottom > innerHeight - 8
        && d.getBoundingClientRect().top > d.querySelector(".pop").offsetHeight + 16) d.dataset.jsUp = "1";
  }, true);

  /* ---- start ---- */

  enhance();
  if (polled) pollTimer = setTimeout(refresh, 2000);
  getJSON("jobs").then(({ data }) => {
    const open = sessionStorage.getItem("wb-job");
    for (const job of data.jobs || []) {
      track(job);
      if (job.id === open && !sheet.open) showJob(job);
    }
  }).catch(() => {});
})();
