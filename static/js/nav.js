(function () {
  window.showToast = function (message, type) {
    if (!message) return;
    var stack = document.getElementById("toast-stack");
    if (!stack) {
      stack = document.createElement("div");
      stack.id = "toast-stack";
      stack.className = "toast-stack";
      stack.setAttribute("aria-live", "polite");
      document.body.appendChild(stack);
    }
    var item = document.createElement("div");
    item.className = "toast" + (type ? " toast-" + type : "");
    item.textContent = message;
    stack.appendChild(item);
    setTimeout(function () {
      item.style.opacity = "0";
      item.style.transition = "opacity 0.25s ease";
      setTimeout(function () { item.remove(); }, 260);
    }, 3200);
  };

  function initUI() {
    // 1. Mobile Hamburger Drawer
    var toggle = document.getElementById("nav-toggle");
    var closeBtn = document.getElementById("nav-close");
    var sidebar = document.getElementById("admin-sidebar") || document.getElementById("public-drawer");
    var backdrop = document.getElementById("drawer-backdrop");

    if (toggle && sidebar && backdrop) {
      function openDrawer() {
        sidebar.classList.add("open");
        backdrop.classList.add("open");
        toggle.setAttribute("aria-expanded", "true");
        document.body.style.overflow = "hidden";
      }
      function closeDrawer() {
        sidebar.classList.remove("open");
        backdrop.classList.remove("open");
        toggle.setAttribute("aria-expanded", "false");
        document.body.style.overflow = "";
      }
      toggle.addEventListener("click", function () {
        if (sidebar.classList.contains("open")) closeDrawer();
        else openDrawer();
      });
      if (closeBtn) closeBtn.addEventListener("click", closeDrawer);
      backdrop.addEventListener("click", closeDrawer);
      document.addEventListener("keydown", function (e) {
        if (e.key === "Escape") closeDrawer();
      });
    }

    // 2. Password visibility toggles
    document.querySelectorAll("[data-toggle-pw]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var targetId = btn.getAttribute("data-toggle-pw");
        var input = document.getElementById(targetId);
        if (!input) return;
        var showing = input.type === "text";
        input.type = showing ? "password" : "text";
        btn.textContent = showing ? "Show" : "Hide";
        btn.setAttribute("aria-pressed", showing ? "false" : "true");
      });
    });

    // 3. Loading state on form submit buttons
    document.querySelectorAll("form").forEach(function (form) {
      form.addEventListener("submit", function () {
        var btn = form.querySelector('button[type="submit"]');
        if (btn && !btn.classList.contains("is-loading")) {
          btn.classList.add("is-loading");
        }
      });
    });

    // 4. Global Copy-to-Clipboard buttons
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

    // 5. Copy buttons inside API Docs code blocks
    document.querySelectorAll("[data-copy-code]").forEach(function (btn) {
      btn.addEventListener("click", async function () {
        var wrap = btn.closest(".code-wrap");
        var pre = wrap ? wrap.querySelector("pre") : null;
        if (!pre) return;
        try {
          await navigator.clipboard.writeText(pre.textContent.trim());
          var orig = btn.textContent;
          btn.textContent = "Copied!";
          if (window.showToast) window.showToast("Code copied to clipboard", "success");
          setTimeout(function () { btn.textContent = orig; }, 1400);
        } catch (_) {
          if (window.showToast) window.showToast("Copy failed — copy manually", "danger");
        }
      });
    });

    // 6. Registration password strength & match indicator
    var regForm = document.getElementById("register-form");
    if (regForm) {
      var pwInput = document.getElementById("password");
      var cfInput = document.getElementById("confirm_password");
      var fill = document.getElementById("pw-strength-fill");
      var label = document.getElementById("pw-strength-label");
      var matchHint = document.getElementById("pw-match-hint");
      var reqItems = document.querySelectorAll("#pw-reqs li");

      function updateStrength() {
        var val = pwInput ? pwInput.value : "";
        var checks = {
          len: val.length >= 8,
          upper: /[A-Z]/.test(val),
          lower: /[a-z]/.test(val),
          num: /[0-9[^A-Za-z0-9]/.test(val) || /[^A-Za-z0-9]/.test(val) || /[0-9]/.test(val)
        };
        var score = Object.values(checks).filter(Boolean).length;
        reqItems.forEach(function (li) {
          var key = li.getAttribute("data-req");
          li.classList.toggle("met", Boolean(checks[key]));
        });
        if (fill && label) {
          var pct = (score / 4) * 100;
          fill.style.width = pct + "%";
          var states = [
            { text: "Enter at least 8 characters", color: "#cbd5e1" },
            { text: "Weak", color: "#ef4444" },
            { text: "Fair", color: "#f59e0b" },
            { text: "Good", color: "#10b981" },
            { text: "Strong", color: "#059669" }
          ];
          var st = states[score] || states[0];
          fill.style.background = st.color;
          label.textContent = val ? "Strength: " + st.text : "Strength: " + states[0].text;
        }
        updateMatch();
      }

      function updateMatch() {
        if (!pwInput || !cfInput || !matchHint) return;
        if (!cfInput.value) {
          matchHint.textContent = "";
          cfInput.setCustomValidity("");
          return;
        }
        if (pwInput.value === cfInput.value) {
          matchHint.textContent = "Passwords match";
          matchHint.style.color = "#059669";
          cfInput.setCustomValidity("");
        } else {
          matchHint.textContent = "Passwords do not match";
          matchHint.style.color = "#dc2626";
          cfInput.setCustomValidity("Passwords do not match");
        }
      }

      if (pwInput) pwInput.addEventListener("input", updateStrength);
      if (cfInput) cfInput.addEventListener("input", updateMatch);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initUI);
  } else {
    initUI();
  }
})();
