// Dhrubotara Diagnostics (fictional) -- progressive enhancement only.
// External file because the Content-Security-Policy forbids inline scripts.
(function () {
  "use strict";
  // mobile menu
  var burger = document.querySelector(".burger");
  var menu = document.querySelector(".menu");
  if (burger && menu) burger.addEventListener("click", function () { menu.classList.toggle("open"); });

  // live table filter: <input data-filter="#table-id"> + optional chips [data-cat]
  document.querySelectorAll("[data-filter]").forEach(function (input) {
    var table = document.querySelector(input.getAttribute("data-filter"));
    if (!table) return;
    var rows = Array.prototype.slice.call(table.querySelectorAll("tbody tr"));
    var cat = "all";
    var counter = document.querySelector(input.getAttribute("data-count") || "#__none");
    function apply() {
      var q = input.value.trim().toLowerCase(), shown = 0;
      rows.forEach(function (r) {
        var ok = r.textContent.toLowerCase().indexOf(q) !== -1 && (cat === "all" || r.getAttribute("data-cat") === cat);
        r.style.display = ok ? "" : "none";
        if (ok) shown++;
      });
      if (counter) counter.textContent = shown;
    }
    input.addEventListener("input", apply);
    document.querySelectorAll(".chip[data-cat]").forEach(function (chip) {
      chip.addEventListener("click", function () {
        document.querySelectorAll(".chip[data-cat]").forEach(function (c) { c.classList.remove("active"); });
        chip.classList.add("active");
        cat = chip.getAttribute("data-cat");
        apply();
      });
    });
    apply();
  });

  // dropzone: show chosen file name, drag & drop
  document.querySelectorAll(".dropzone").forEach(function (dz) {
    var input = dz.querySelector("input[type=file]");
    var name = dz.querySelector(".fname");
    function show() {
      if (!input.files.length || !name) return;
      name.textContent = input.files.length === 1 ? input.files[0].name : input.files.length + " files: " +
        Array.prototype.map.call(input.files, function (f) { return f.name; }).join(", ");
    }
    input.addEventListener("change", show);
    ["dragenter", "dragover"].forEach(function (ev) { dz.addEventListener(ev, function (e) { e.preventDefault(); dz.classList.add("drag"); }); });
    ["dragleave", "drop"].forEach(function (ev) { dz.addEventListener(ev, function (e) { e.preventDefault(); dz.classList.remove("drag"); }); });
    dz.addEventListener("drop", function (e) { if (e.dataTransfer.files.length) { input.files = e.dataTransfer.files; show(); } });
  });

  // copy buttons
  document.querySelectorAll("[data-copy]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var text = btn.getAttribute("data-copy");
      if (navigator.clipboard) navigator.clipboard.writeText(text);
      var old = btn.textContent; btn.textContent = "Copied"; setTimeout(function () { btn.textContent = old; }, 1500);
    });
  });

  // booking: today as minimum date
  var date = document.querySelector("input[type=date][data-min-today]");
  if (date) {
    var d = new Date(), max = new Date(); max.setDate(max.getDate() + 30);
    function iso(x) { return x.toISOString().slice(0, 10); }
    date.min = iso(d); date.max = iso(max);
  }

  // count-up animation for stats
  if ("IntersectionObserver" in window) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (!en.isIntersecting) return;
        var el = en.target, raw = el.getAttribute("data-count-to"), m = raw.match(/[\d,]+/);
        io.unobserve(el);
        if (!m) return;
        var target = parseInt(m[0].replace(/,/g, ""), 10), start = null;
        function tick(ts) {
          if (!start) start = ts;
          var p = Math.min((ts - start) / 1100, 1), v = Math.round(target * (1 - Math.pow(1 - p, 3)));
          el.textContent = raw.replace(m[0], v.toLocaleString("en-US"));
          if (p < 1) requestAnimationFrame(tick);
        }
        requestAnimationFrame(tick);
      });
    }, { threshold: .4 });
    document.querySelectorAll("[data-count-to]").forEach(function (el) { io.observe(el); });
  }

  // tabs (SOC page); #hash opens the matching tab, e.g. /trust#ai
  var tabs = document.querySelectorAll(".tab[data-tab]");
  function openTab(id) {
    var panel = document.getElementById("tab-" + id);
    if (!panel) return false;
    tabs.forEach(function (t) { t.classList.toggle("active", t.getAttribute("data-tab") === id); });
    document.querySelectorAll(".tab-panel").forEach(function (p) { p.classList.toggle("active", p === panel); });
    return true;
  }
  tabs.forEach(function (t) {
    t.addEventListener("click", function () { var id = t.getAttribute("data-tab"); openTab(id); history.replaceState(null, "", "#" + id); });
  });
  if (tabs.length && location.hash && openTab(location.hash.slice(1))) {
    setTimeout(function () { document.querySelector(".tabs").scrollIntoView({ block: "start" }); }, 50);
  }

  // back-to-top button
  var top = document.querySelector(".to-top");
  if (top) {
    window.addEventListener("scroll", function () { top.classList.toggle("show", window.scrollY > 600); }, { passive: true });
    top.addEventListener("click", function (e) { e.preventDefault(); window.scrollTo({ top: 0, behavior: "smooth" }); });
  }

  // card filter (evidence gallery): text + requirement chips
  var cf = document.querySelector("[data-filter-cards]");
  if (cf) {
    var cards = Array.prototype.slice.call(document.querySelectorAll(cf.getAttribute("data-filter-cards") + " > *"));
    var req = "all", cnt = document.querySelector(cf.getAttribute("data-count"));
    var applyCards = function () {
      var q = cf.value.trim().toLowerCase(), n = 0;
      cards.forEach(function (c) {
        var reqs = (c.getAttribute("data-reqs") || "").split(",").map(function (x) { return x.trim(); });
        var ok = c.textContent.toLowerCase().indexOf(q) !== -1 && (req === "all" || reqs.indexOf(req) !== -1);
        c.style.display = ok ? "" : "none"; if (ok) n++;
      });
      if (cnt) cnt.textContent = n;
    };
    cf.addEventListener("input", applyCards);
    document.querySelectorAll(".chip[data-req]").forEach(function (chip) {
      chip.addEventListener("click", function () {
        document.querySelectorAll(".chip[data-req]").forEach(function (c) { c.classList.remove("active"); });
        chip.classList.add("active"); req = chip.getAttribute("data-req"); applyCards();
      });
    });
  }

  // tamper lab: live SHA-256 playground (Web Crypto, needs HTTPS)
  var pg = document.getElementById("pg-text");
  if (pg) {
    var original = pg.value, base = null;
    var hashEl = document.getElementById("pg-hash"), baseEl = document.getElementById("pg-base"), st = document.getElementById("pg-status");
    var hex = function (buf) { return Array.prototype.map.call(new Uint8Array(buf), function (b) { return ("0" + b.toString(16)).slice(-2); }).join(""); };
    var sha = function (t) { return crypto.subtle.digest("SHA-256", new TextEncoder().encode(t)).then(hex); };
    var okHtml = st.innerHTML;
    var render = function () {
      sha(pg.value).then(function (h) {
        hashEl.textContent = h;
        var ok = h === base;
        hashEl.classList.toggle("bad", !ok);
        st.className = ok ? "passed" : "critical";
        st.innerHTML = ok ? okHtml : '<h3>&#9888; Critical alert: tamper detected</h3><p>The digest no longer matches the one inside the pathologist\'s signature. ' +
          'A verifier reports this document as <b>MODIFIED</b>.</p><div class="hashbox bad">signature check: digest mismatch<br>expected ' + base.slice(0, 32) + '…<br>computed ' + h.slice(0, 32) + '…</div>';
      });
    };
    if (!(window.crypto && crypto.subtle)) {
      hashEl.textContent = "Web Crypto is only available over HTTPS.";
    } else {
      sha(original).then(function (h) { base = h; baseEl.textContent = h; render(); });
      pg.addEventListener("input", render);
      document.getElementById("pg-tamper").addEventListener("click", function () {
        pg.value = original.replace("Conclusion: NORMAL", "Conclusion: ABNORMAL - modified by attacker"); render();
      });
      document.getElementById("pg-reset").addEventListener("click", function () { pg.value = original; render(); });
    }
  }
})();
