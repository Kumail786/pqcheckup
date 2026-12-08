/* Post-Quantum Checkup: result polling, copy buttons and the zip drop zone.
   Progressive enhancement only: every page works without this file. No third-party code, no client-side tracking. */
(function () {
  "use strict";

  /* ---------------------------------------------------------------- pending result: poll and show stages */
  var poller = document.querySelector("[data-status-url]");

  var normalise = function (text, prefix) {
    var msg = String(text || "").toLowerCase();
    if (prefix && msg.indexOf(prefix) === 0) { msg = msg.slice(prefix.length); }
    if (msg.indexOf("code: ") === 0) { msg = msg.slice(6).replace(/^[0-9 ]+/, ""); }
    return msg;
  };

  var showStage = function (text) {
    if (!poller) { return; }
    var list = poller.querySelector(".stages");
    if (!list) { return; }
    var prefix = (poller.getAttribute("data-prefix") || "").toLowerCase();
    var msg = normalise(text, prefix);
    var items = list.querySelectorAll("[data-stage]");
    var current = -1;
    Array.prototype.forEach.call(items, function (item, index) {
      if (msg.indexOf(item.getAttribute("data-stage")) === 0) { current = index; }
    });
    if (current < 0) { return; }
    /* Website probes run side by side, so only the first step can honestly be called done. */
    var sequential = list.hasAttribute("data-sequential");
    Array.prototype.forEach.call(items, function (item, index) {
      var state = item.querySelector(".state");
      var done = index < current && (sequential || index === 0);
      item.classList.toggle("is-active", index === current);
      item.classList.toggle("is-done", done);
      if (state) { state.textContent = index === current ? "now" : (done ? "done" : ""); }
    });
  };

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
          if (progress && data.progress) {
            progress.textContent = data.progress;
            showStage(data.progress);
          }
          schedule();
        })
        .catch(schedule);
    };
    schedule();
  }

  /* ---------------------------------------------------------------- copy buttons */
  var selectText = function (target) {
    if (typeof target.select === "function") {
      target.focus();
      target.select();
      return;
    }
    if (window.getSelection && document.createRange) {
      var range = document.createRange();
      range.selectNodeContents(target);
      var selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
    }
  };

  var buttons = document.querySelectorAll("[data-copy-target]");
  Array.prototype.forEach.call(buttons, function (button) {
    var target = document.getElementById(button.getAttribute("data-copy-target"));
    if (!target) { return; }
    button.hidden = false;
    /* Change only the text, so an icon inside the button stays. */
    var textNode = null;
    Array.prototype.forEach.call(button.childNodes, function (node) {
      if (node.nodeType === 3 && node.nodeValue.trim()) { textNode = node; }
    });
    if (!textNode) { return; }
    var label = textNode.nodeValue;
    var copied = function () {
      textNode.nodeValue = " Copied";
      window.setTimeout(function () { textNode.nodeValue = label; }, 2000);
    };
    var fallback = function () {
      selectText(target);
      try { if (document.execCommand("copy")) { copied(); } } catch (e) { /* the selection is enough */ }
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

  /* ---------------------------------------------------------------- zip drop zone */
  var zone = document.querySelector("[data-dropzone]");
  var input = zone ? zone.querySelector('input[type="file"]') : null;
  if (zone && input && window.DataTransfer) {
    var depth = 0;
    var leave = function () { depth = 0; zone.classList.remove("is-over"); };
    zone.addEventListener("dragenter", function (event) {
      event.preventDefault();
      depth += 1;
      zone.classList.add("is-over");
    });
    zone.addEventListener("dragover", function (event) { event.preventDefault(); });
    zone.addEventListener("dragleave", function () {
      depth -= 1;
      if (depth <= 0) { leave(); }
    });
    zone.addEventListener("drop", function (event) {
      event.preventDefault();
      leave();
      var files = event.dataTransfer && event.dataTransfer.files;
      if (!files || !files.length) { return; }
      try {
        var picked = new window.DataTransfer();
        picked.items.add(files[0]);
        input.files = picked.files;
        input.dispatchEvent(new Event("change", { bubbles: true }));
      } catch (e) { /* older browsers: the user can still choose the file with the button */ }
    });
  }
})();
