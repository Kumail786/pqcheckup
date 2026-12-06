/* Post-Quantum Checkup: result polling and copy buttons. No third-party code, no tracking. */
(function () {
  "use strict";

  var poller = document.querySelector("[data-status-url]");
  if (poller && window.fetch) {
    var url = poller.getAttribute("data-status-url");
    var progress = document.getElementById("progress-text");
    var attempts = 0;
    var schedule = function () {
      attempts += 1;
      if (attempts > 240) { return; }
      window.setTimeout(check, attempts < 30 ? 1500 : 4000);
    };
    var check = function () {
      window.fetch(url, { headers: { Accept: "application/json" }, cache: "no-store", credentials: "same-origin" })
        .then(function (response) {
          if (!response.ok) { throw new Error("status " + response.status); }
          return response.json();
        })
        .then(function (data) {
          if (data.state === "done" || data.state === "error") {
            window.location.reload();
            return;
          }
          if (progress && data.progress) { progress.textContent = data.progress; }
          schedule();
        })
        .catch(schedule);
    };
    schedule();
  }

  var buttons = document.querySelectorAll("[data-copy-target]");
  Array.prototype.forEach.call(buttons, function (button) {
    var target = document.getElementById(button.getAttribute("data-copy-target"));
    if (!target) { return; }
    button.hidden = false;
    var label = button.textContent;
    var copied = function () {
      button.textContent = "Copied";
      window.setTimeout(function () { button.textContent = label; }, 2000);
    };
    var fallback = function () {
      target.focus();
      target.select();
      try { if (document.execCommand("copy")) { copied(); } } catch (e) { /* select is enough */ }
    };
    button.addEventListener("click", function () {
      var text = target.value || target.textContent || "";
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(copied, fallback);
      } else {
        fallback();
      }
    });
  });
})();
