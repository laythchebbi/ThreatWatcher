/* Threat Watcher client script: the row actions that avoid a full form post. */
(function () {
  const TW = (window.TW = window.TW || {});
  // Zulu clock in the top bar: text only, updated on each minute boundary. Its tooltip also
  // gives the reader's own time, so a 2 a.m. alert needs no mental time-zone sum.
  const clock = document.querySelector("[data-zulu]");
  let zone = "";
  try {
    zone = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
  } catch {
    zone = "";
  }
  function tick() {
    const now = new Date();
    if (clock) {
      clock.textContent = now.toISOString().slice(11, 16) + "Z";
      clock.setAttribute("datetime", now.toISOString());
      const local = now.toLocaleTimeString([], {
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      });
      clock.title =
        !zone || zone === "UTC" || zone === "Etc/UTC"
          ? "Current time, UTC"
          : "Current time, UTC. " + local + " where you are (" + zone.replace(/_/g, " ") + ").";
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

  // Watch status: poll while a watch runs or is queued, then say it ended and offer the
  // results. Never reloads by itself (a reload moves focus and restarts screen readers).
  const status = document.querySelector("[data-watch-status]");
  if (status) {
    const since = status.getAttribute("data-since");
    const url =
      status.getAttribute("data-watch-status") +
      (since ? "?since=" + encodeURIComponent(since) : "");
    let failures = 0;
    let timer = null;
    const schedule = () => {
      if (!document.hidden) timer = setTimeout(check, 10_000);
    };
    const plural = (n, one, many) => n + " " + (n === 1 ? one : many);
    // A one-line briefing of what the watch found, in the order an analyst asks.
    const briefing = (f) => {
      if (!f) return ".";
      if (!f.events) return ". Nothing changed.";
      const parts = [];
      if (f.newLookalikes) parts.push(plural(f.newLookalikes, "new lookalike", "new lookalikes"));
      if (f.urgent) parts.push(f.urgent + " rated high or critical");
      if (!parts.length) parts.push(plural(f.events, "change", "changes") + ", no new lookalikes");
      return ": " + parts.join(", ") + ".";
    };
    const finish = (at, found) => {
      const when = at ? new Date(at).toISOString().slice(11, 16) + " UTC" : "just now";
      status.textContent = "Watch finished at " + when + briefing(found) + " ";
      const link = document.createElement("a");
      link.href = window.location.pathname;
      link.textContent = "Show results";
      status.appendChild(link);
      status.setAttribute("data-new", ""); // one cyan wash, like new rows
      const scan = document.querySelector('form[action$="/scan"] button');
      if (scan) scan.disabled = false;
    };
    const check = () => {
      timer = null;
      fetch(url, { credentials: "same-origin", headers: { accept: "application/json" } })
        .then((r) => {
          if (!r.ok) throw new Error("HTTP " + r.status);
          return r.json();
        })
        .then((s) => {
          failures = 0;
          if (s.watching) schedule();
          else finish(s.lastWatchedAt, s.found);
        })
        .catch(() => {
          if (++failures < 5) schedule();
        });
    };
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && !timer && status.querySelector("a") === null) check();
    });
    schedule();
  }
})();
