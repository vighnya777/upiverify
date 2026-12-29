(function () {
  document.querySelectorAll("[data-copy]").forEach(function (btn) {
    btn.addEventListener("click", async function () {
      const val = btn.getAttribute("data-copy");
      if (!val) return;
      try {
        await navigator.clipboard.writeText(val);
        const orig = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(function () { btn.textContent = orig; }, 1400);
      } catch (_) {}
    });
  });

  const root = document.getElementById("upi-tracker");
  if (!root) return;

  const expiresIso = root.dataset.expiresAt;
  const statusUrl = root.dataset.statusUrl;
  const receiptUrl = root.dataset.receiptUrl;
  const countdownEl = document.getElementById("upi-countdown");

  if (expiresIso && countdownEl) {
    const expiresMs = new Date(expiresIso).getTime();
    const tick = function () {
      const diff = Math.max(0, Math.floor((expiresMs - Date.now()) / 1000));
      const m = String(Math.floor(diff / 60)).padStart(2, "0");
      const s = String(diff % 60).padStart(2, "0");
      countdownEl.textContent = diff > 0 ? "Expires in " + m + ":" + s : "Order expired";
      if (diff === 0) window.location.reload();
    };
    tick();
    setInterval(tick, 1000);
  }

  if (statusUrl) {
    setInterval(async function () {
      try {
        const resp = await fetch(statusUrl, { credentials: "same-origin" });
        if (!resp.ok) return;
        const data = await resp.json();
        if (data.status === "PAID" && receiptUrl) {
          window.location.href = receiptUrl;
        } else if (data.status && data.status !== "PENDING") {
          window.location.reload();
        }
      } catch (_) {}
    }, 5000);
  }
})();
