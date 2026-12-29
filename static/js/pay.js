(function () {
  document.querySelectorAll("[data-copy]").forEach(function (btn) {
    btn.addEventListener("click", async function () {
      var val = btn.getAttribute("data-copy");
      var label = btn.getAttribute("data-copy-label") || "Copied to clipboard";
      if (!val) return;
      try {
        await navigator.clipboard.writeText(val);
        var orig = btn.textContent;
        btn.textContent = "Copied!";
        if (window.showToast) window.showToast(label, "success");
        setTimeout(function () { btn.textContent = orig; }, 1400);
      } catch (_) {
        if (window.showToast) window.showToast("Copy failed — copy manually", "danger");
      }
    });
  });

  var root = document.getElementById("upi-tracker");
  if (!root) return;

  var expiresIso = root.dataset.expiresAt;
  var statusUrl = root.dataset.statusUrl;
  var receiptUrl = root.dataset.receiptUrl;
  var countdownEl = document.getElementById("upi-countdown");

  if (expiresIso && countdownEl) {
    var expiresMs = new Date(expiresIso).getTime();
    var tick = function () {
      var diff = Math.max(0, Math.floor((expiresMs - Date.now()) / 1000));
      var m = String(Math.floor(diff / 60)).padStart(2, "0");
      var s = String(diff % 60).padStart(2, "0");
      countdownEl.textContent = diff > 0 ? "Expires in " + m + ":" + s : "Order expired";
      if (diff === 0) window.location.reload();
    };
    tick();
    setInterval(tick, 1000);
  }

  if (statusUrl) {
    setInterval(async function () {
      try {
        var resp = await fetch(statusUrl, { credentials: "same-origin" });
        if (!resp.ok) return;
        var data = await resp.json();
        if (data.status === "PAID" && receiptUrl) {
          if (window.showToast) window.showToast("Payment verified! Opening receipt…", "success");
          window.location.href = receiptUrl;
        } else if (data.status && data.status !== "PENDING") {
          window.location.reload();
        }
      } catch (_) {}
    }, 5000);
  }
})();
