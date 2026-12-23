// Applies the stored appearance before the first paint.
(function () {
  var mode = "system";
  try { mode = localStorage.getItem("theme") || "system"; } catch (_) { /* storage is blocked */ }
  if (mode === "light" || mode === "dark") document.documentElement.dataset.theme = mode;
})();
