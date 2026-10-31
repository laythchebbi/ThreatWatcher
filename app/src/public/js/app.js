/* Threat Watcher client script: the row actions that avoid a full form post. */
(function () {
  const TW = (window.TW = window.TW || {});
  // Zulu clock in the top bar: text only, updated on each minute boundary.
  const clock = document.querySelector("[data-zulu]");
  function tick() {
    const now = new Date();
    if (clock) {
      clock.textContent = now.toISOString().slice(11, 16) + "Z";
      clock.setAttribute("datetime", now.toISOString());
    }
    setTimeout(tick, 60_000 - (now.getTime() % 60_000) + 50);
  }
  if (clock) tick();

  function post(url) {
    return fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { accept: "application/json" },
    }).then(function (r) {
      if (!r.ok) throw new Error("HTTP " + r.status);
      return r.json();
    });
  }
  TW.mentionAction = function (domainId, mentionId, action) {
    return post("/domains/" + domainId + "/mentions/" + mentionId + "/" + action);
  };
  TW.sightingAction = function (domainId, sightingId, action) {
    return post("/domains/" + domainId + "/sightings/" + sightingId + "/" + action);
  };
})();
