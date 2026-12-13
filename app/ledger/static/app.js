(function () {
  const base = window.LEDGER_BASE;
  const btn = document.getElementById("start");
  const status = document.getElementById("status");
  if (!btn) return;
  btn.addEventListener("click", async () => {
    btn.disabled = true;
    status.textContent = "Starting export…";
    const r = await fetch(base + "/api/v1/exports", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ dataset: "customers", format: "csv" }),
    });
    const job = await r.json();
    if (!r.ok || !job.id) { status.textContent = job.message || "Export failed."; btn.disabled = false; return; }
    const poll = async () => {
      const s = await (await fetch(base + "/api/v1/exports/" + job.id, { credentials: "same-origin" })).json();
      if (s.message) { status.textContent = s.message; btn.disabled = false; return; }
      status.textContent = "Export " + s.status + " — " + s.progress + "%";
      if (s.status === "complete" && s.download_url) {
        document.getElementById("dl-link").href = s.download_url;
        document.getElementById("dl").hidden = false;
        btn.disabled = false;
        return;
      }
      setTimeout(poll, 2000);
    };
    setTimeout(poll, 1500);
  });
})();
