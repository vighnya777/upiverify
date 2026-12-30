(function () {
  var root = document.getElementById("upi-tracker");
  if (!root) return;

  var expiresIso = root.dataset.expiresAt;
  var statusUrl = root.dataset.statusUrl;
  var receiptUrl = root.dataset.receiptUrl;
  var countdownEl = document.getElementById("upi-countdown");
  var verifyTitle = document.getElementById("verifying-title");
  var verifySub = document.getElementById("verifying-sub");
  var utrForm = document.getElementById("utr-verify-form");

  if (utrForm && verifyTitle && verifySub) {
    utrForm.addEventListener("submit", function () {
      verifyTitle.textContent = "Verifying UTR…";
      verifySub.textContent = "Checking MailSetu & bank alerts right now";
    });
  }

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
    var checks = 0;
    var inFlight = false;
    var pollStatus = async function () {
      if (inFlight) return;
      inFlight = true;
      try {
        var resp = await fetch(statusUrl, { credentials: "same-origin", cache: "no-store" });
        if (!resp.ok) return;
        var data = await resp.json();
        checks += 1;
        if (data.status === "PAID" && receiptUrl) {
          if (verifyTitle) verifyTitle.textContent = "Payment confirmed!";
          if (verifySub) verifySub.textContent = "Redirecting to your receipt…";
          if (window.showToast) window.showToast("Payment verified! Opening receipt…", "success");
          window.location.href = receiptUrl;
        } else if (data.status && data.status !== "PENDING") {
          window.location.reload();
        } else if (verifySub) {
          verifySub.textContent = "Instant webhook active · Live check #" + checks + " (every 2s)";
        }
      } catch (_) {
      } finally {
        inFlight = false;
      }
    };
    setInterval(pollStatus, 2000);
  }
})();
