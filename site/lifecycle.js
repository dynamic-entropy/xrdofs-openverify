{
  // Steps follow OpenVerifyFile::open in src/XrdOfsOpenVerifyFile.cc.
  // [from, to, text, options]. A step without `to` happens inside the redirector and lights up a part of it.
  const ask = ["client", "plugin", "Read open for an LFN. The path is normalized to start at the first /store/."];
  const list = ["plugin", "rucio", "list_replicas on a cache miss. Tape replicas are discarded and the rest ordered: site A, site B."];
  const empty = ["rucio", "plugin", "Empty replica list. It is cached for 60 s."];
  const miss = ["plugin", "", "Result cache miss for the replica at site A.", { part: "results" }];
  const admit = ["plugin", "", "Site A is not quarantined. This open becomes the single-flight leader and is admitted.", { part: "slots" }];
  const probe = (site, text, options) => ["plugin", site, text, { probe: true, ...options }];
  const redirect = (site, text = `Redirect to the PFN at site ${site.toUpperCase()}. The client opens it directly.`) => ["client", site, text, { hop: true }];
  const cases = [
    { name: "First replica passes", outcome: "Outcome: rucio_verified, attempt 1.", steps: [
      ask, list, miss, admit,
      probe("a", "Probe of site A: open, stat, vector read of the first and last byte. All succeed."),
      ["plugin", "", "Positive entry for 120 s. The score of site A decays.", { part: "results" }], redirect("a")] },
    { name: "First replica fails", outcome: "Outcome: rucio_verified, attempt 2.", broken: "a", steps: [
      ask, list, miss,
      probe("a", "Probe of site A fails or times out.", { fail: true }),
      ["plugin", "", "Negative entry for 15 s ±20%. The score of site A rises, and its endpoint is added to the local tried= list.", { part: "scores" }],
      probe("b", "Probe of site B succeeds."), redirect("b")] },
    { name: "Cached result", outcome: "Outcome: rucio_cache. No outbound request.", steps: [
      ask,
      ["plugin", "", "Replica list cache hit, at most 60 s old. Ordering is reapplied for this client.", { part: "copies" }],
      ["plugin", "", "Positive entry for the replica at site A, at most 120 s old.", { part: "results" }], redirect("a")] },
    { name: "Site quarantined", outcome: "Outcome: rucio_verified, attempt 2. Site A is not contacted.", broken: "a", steps: [
      ask, list, miss,
      ["plugin", "", "Site A is quarantined and no recovery probe is due, so the replica is skipped.", { part: "scores" }],
      probe("b", "Probe of site B succeeds."), redirect("b")] },
    { name: "cmsd fallback", outcome: "Outcome: cmsd_verified.", steps: [
      ask, list, empty,
      ["plugin", "cmsd", "The open is forwarded to the wrapped OFS, which queries cmsd with the merged tried= list."],
      ["cmsd", "plugin", "cmsd selects an endpoint: site B here, a regional redirector in many cases. A stall would be passed to the client."],
      probe("b", "Probe of that endpoint, following its redirects. On failure cmsd is queried again, up to 3 attempts."),
      redirect("b", "cmsd's redirect is returned to the client.")] },
    { name: "Live locator", outcome: "Outcome: locator_verified. cmsd is not queried.", steps: [
      ask, list, empty,
      probe("a", "Stat to every site, sent in parallel. Site A: not found."),
      probe("b", "Site B: found. The site is recorded for this directory."),
      probe("b", "Probe of the replica at site B succeeds."), redirect("b")] },
    { name: "HTTP, no replica", outcome: "Outcome: http_refused. AAA regional redirectors do not serve HTTPS, so cmsd is not queried.", steps: [
      ask, list, empty,
      ["plugin", "client", "502 for paths covered by a static xrootd.redirect, normally /store. Otherwise 404.", { fail: true }]] },
    { name: "Queue full", outcome: "Outcome: rucio_unverified. No negative entry, no change to the site's score.", steps: [
      ask, list, miss,
      ["plugin", "", "128 leaders are already queued. The probe is not admitted.", { part: "slots" }],
      redirect("a", "The redirect to site A is passed through unverified.")] },
  ];
  const parts = { copies: "Replica list cache", results: "Result cache", scores: "Site health (EWMA)", slots: "Admission control" };
  const names = { client: ["Client"], rucio: ["Rucio", "catalogue"], cmsd: ["cmsd", "manager"], a: ["Site A"], b: ["Site B"] };
  const wide = {
    size: [760, 470], box: [110, 62], part: [176, 36],
    client: [75, 225], plugin: [330, 225, 210, 270], rucio: [685, 50], cmsd: [685, 158], a: [685, 290], b: [685, 400],
    hop: { a: "M75 258C75 470 520 480 628 300", b: "M75 258C60 500 440 460 626 408" },
  };
  const narrow = {
    size: [360, 570], box: [92, 54], part: [160, 34],
    client: [56, 40], plugin: [205, 250, 190, 250], rucio: [190, 40], cmsd: [306, 40], a: [170, 480], b: [300, 480],
    hop: { a: "M40 68C20 230 30 440 120 478", b: "M30 68C0 260 0 640 250 546Q286 534 296 511" },
  };

  const byId = id => document.getElementById(id);
  const svg = byId("diagram"), list_ = byId("steps"), buttons = byId("cases");
  const still = matchMedia("(prefers-reduced-motion: reduce)");
  let current = 0, step = 0, timer = 0;

  function route(layout, from, to, lane) {
    const [x1, y1, w1 = layout.box[0], h1 = layout.box[1]] = layout[from];
    const [x2, y2, w2 = layout.box[0], h2 = layout.box[1]] = layout[to];
    const sideways = layout === wide, right = Math.sign(x2 - x1), down = Math.sign(y2 - y1);
    const clamp = (v, middle, size) => Math.max(middle - size / 2 + 14, Math.min(middle + size / 2 - 14, v));
    // Each line ends at the edge of its box. Replies and repeated probes run beside the first line.
    return sideways
      ? [x1 + right * w1 / 2, clamp(y2, y1, h1) + lane, x2 - right * (w2 / 2 + 8), clamp(y1, y2, h2) + lane]
      : [clamp(x2, x1, w1) + lane, y1 + down * h1 / 2, clamp(x1, x2, w2) + lane, y2 - down * (h2 / 2 + 8)];
  }

  function draw() {
    const layout = svg.clientWidth < 560 ? narrow : wide;
    const scene = cases[current], [width, height] = layout.size;
    const active = scene.steps[step];
    const [sx, sy, sw, sh] = layout.plugin;
    const lanes = {};
    let shapes = "";
    for (const [id, [title, sub]] of Object.entries(names)) {
      const [x, y] = layout[id], [w, h] = layout.box;
      shapes += `<rect class="node ${scene.broken === id ? "broken" : ""}" x="${x - w / 2}" y="${y - h / 2}" width="${w}" height="${h}"/>
        <text x="${x}" y="${y - (sub ? 9 : 0)}">${title}</text>${sub ? `<text class="sub" x="${x}" y="${y + 12}">${sub}</text>` : ""}`;
    }
    shapes += `<g><rect class="node plugin" x="${sx - sw / 2}" y="${sy - sh / 2}" width="${sw}" height="${sh}"/>
      <text x="${sx}" y="${sy - sh / 2 + 24}">OpenVerify</text><text class="sub" x="${sx}" y="${sy - sh / 2 + 44}">on the redirector</text>`;
    Object.entries(parts).forEach(([id, title], i) => {
      const [w, h] = layout.part, y = sy - sh / 2 + 80 + i * (h + 9);
      shapes += `<g><rect class="chip ${active[3]?.part === id ? "on" : ""}" x="${sx - w / 2}" y="${y - h / 2}" width="${w}" height="${h}"/><text class="sub" x="${sx}" y="${y}">${title}</text></g>`;
    });
    shapes += "</g>";
    scene.steps.slice(0, step + 1).forEach(([from, to, , options = {}], i) => {
      if (!to) return;
      const pair = [from, to].sort().join();
      const lane = lanes[pair] = lanes[pair] === undefined ? 0 : lanes[pair] + 14;
      const state = `${i === step ? "now" : "past"} ${options.fail ? "fail" : ""} ${options.probe || to === "rucio" || from === "rucio" || to === "cmsd" || from === "cmsd" ? "probe" : ""}`;
      const [x1, y1, x2, y2] = options.hop ? [] : route(layout, from, to, lane);
      const d = options.hop ? layout.hop[to] : `M${x1} ${y1}L${x2} ${y2}`;
      shapes += `<path class="${state}" d="${d}" marker-end="url(#${options.fail ? "cross" : "arrow"})"/>`;
      if (i === step && !still.matches) {
        shapes += `<circle class="${options.fail ? "fail" : ""}" r="8"><animateMotion dur="1.1s" begin="0s" repeatCount="indefinite" path="${d}"/></circle>`;
      }
    });
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    svg.innerHTML = `<defs>
      <marker id="arrow" viewBox="0 0 10 10" refX="5" refY="5" markerWidth="14" markerHeight="14" markerUnits="userSpaceOnUse" orient="auto"><path d="M0 0L10 5L0 10z" style="fill:var(--ink);stroke:none"/></marker>
      <marker id="cross" viewBox="0 0 10 10" refX="5" refY="5" markerWidth="16" markerHeight="16" markerUnits="userSpaceOnUse"><path d="M1 1L9 9M9 1L1 9" style="stroke:var(--bad);stroke-width:2.5"/></marker>
    </defs>${shapes}`;

    [...list_.querySelectorAll("button")].forEach((button, i) => {
      if (i === step) button.setAttribute("aria-current", "step");
      else button.removeAttribute("aria-current");
    });
    const last = step === scene.steps.length - 1;
    byId("outcome").textContent = last ? scene.outcome : "";
    byId("back").disabled = step === 0;
    byId("next").disabled = last;
    byId("play").textContent = timer ? "Pause" : last ? "Replay" : "Play";
  }

  function pause() {
    clearInterval(timer);
    timer = 0;
  }

  function show(index) {
    pause();
    step = index;
    draw();
  }

  function choose(index) {
    current = index;
    [...buttons.children].forEach((button, i) => button.setAttribute("aria-pressed", i === index));
    list_.replaceChildren(...cases[index].steps.map(([, , text], i) => {
      const item = document.createElement("li"), button = document.createElement("button");
      const label = document.createElement("span");
      label.textContent = text;
      button.append(label);
      button.onclick = () => show(i);
      item.append(button);
      return item;
    }));
    show(0);
  }

  cases.forEach((scene, i) => {
    const button = document.createElement("button");
    button.textContent = scene.name;
    button.onclick = () => choose(i);
    buttons.append(button);
  });
  byId("back").onclick = () => show(step - 1);
  byId("next").onclick = () => show(step + 1);
  byId("play").onclick = () => {
    if (timer) {
      pause();
    } else {
      if (step === cases[current].steps.length - 1) step = 0;
      timer = setInterval(() => {
        step++;
        if (step === cases[current].steps.length - 1) pause();
        draw();
      }, 2600);
    }
    draw();
  };
  choose(1);
  show(3);
  const resize = new ResizeObserver(draw);
  resize.observe(svg);
}
