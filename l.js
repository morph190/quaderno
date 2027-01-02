(() => {
  const E = new TextEncoder(), S = localStorage, K = "q.k", box = document.getElementById("lock"), msg = document.getElementById("m");
  const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
  const raw = h => new Uint8Array(h.match(/../g).map(x => parseInt(x, 16)));
  const derive = async p => hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: E.encode("quaderno-2027-01"), iterations: 310000 },
    await crypto.subtle.importKey("raw", E.encode(p.trim().toUpperCase().replace(/[-\s]/g, "")), "PBKDF2", false, ["deriveBits"]), 256));
  const open = async (n, h) => {
    const r = await fetch(n + ".bin?" + Math.floor(Date.now() / 6e4), { cache: "no-cache" });
    if (!r.ok) throw Object.assign(new Error("rete"), { net: true });
    const b = new Uint8Array(await r.arrayBuffer());
    const k = await crypto.subtle.importKey("raw", raw(h), "AES-GCM", false, ["decrypt"]);
    const z = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b.subarray(0, 12), additionalData: E.encode(n) }, k, b.subarray(12));
    return new Response(new Blob([z]).stream().pipeThrough(new DecompressionStream("gzip"))).json();
  };
  const start = async h => {
    const a = await open("a", h);
    S.setItem(K, h);
    window.Q = { open: n => open(n, h), lock: () => { S.removeItem(K); location.replace(location.pathname); } };
    const s = document.createElement("style"); s.textContent = a.css; document.head.append(s);
    box.remove(); document.body.insertAdjacentHTML("afterbegin", a.html);
    const j = document.createElement("script"); j.src = URL.createObjectURL(new Blob([a.js], { type: "text/javascript" })); document.body.append(j);
  };
  const fail = e => { box.hidden = false; msg.textContent = e.net || e instanceof TypeError ? "Connessione non riuscita. Riprova tra poco." : "Chiave non valida."; document.getElementById("k").focus(); };
  document.getElementById("f").addEventListener("submit", async e => {
    e.preventDefault(); msg.textContent = "";
    const b = e.target.querySelector("button"); b.disabled = true;
    try { await start(await derive(document.getElementById("k").value)); } catch (x) { fail(x); }
    b.disabled = false;
  });
  (async () => {
    const m = location.hash.match(/k=([^&]+)/);
    if (m) history.replaceState(null, "", location.pathname);
    const h = m ? await derive(decodeURIComponent(m[1])) : S.getItem(K);
    if (!h) { box.hidden = false; return; }
    try { await start(h); } catch (e) { if (!(e.net || e instanceof TypeError)) S.removeItem(K); fail(e); }
  })();
})();
