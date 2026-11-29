/* Triage page: load a .txt or .csv file into the import box; the server parses it. */
(function () {
  const file = document.querySelector("[data-import-file]");
  const text = document.querySelector("[data-import-text]");
  if (!file || !text) return;
  file.addEventListener("change", function () {
    const f = file.files && file.files[0];
    if (!f) return;
    if (f.size > 90 * 1024) {
      text.value = "";
      file.setCustomValidity("That file is over 90 kB. Split it and import the parts.");
      file.reportValidity();
      return;
    }
    file.setCustomValidity("");
    f.text().then(function (body) {
      text.value = body;
    });
  });
})();
