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
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initUI);
  } else {
    initUI();
  }
})();
