/* Threat Watcher client script: the row actions that avoid a full form post. */
(function () {
  const TW = (window.TW = window.TW || {});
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
