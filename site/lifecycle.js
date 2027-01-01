{
  // Steps follow OpenVerifyFile::open in src/XrdOfsOpenVerifyFile.cc.
  // [from, to, text, options]. A step without `to` happens inside the redirector and lights up a part of it.
  const ask = ["client", "plugin", "The client opens a file by its name."];
  const list = ["plugin", "rucio", "OpenVerify asks Rucio for all copies, unless it did so in the last 60 seconds. Copies on tape are dropped."];
  const empty = ["rucio", "plugin", "Rucio does not know the file."];
  const miss = ["plugin", "", "There is no recent result for the copy at site A.", { part: "results" }];
  const healthy = ["plugin", "", "Site A is not in quarantine. The check gets a free slot.", { part: "slots" }];
  const check = (site, text, options) => ["plugin", site, text, { probe: true, ...options }];
  const go = (site, text = `The client goes to site ${site.toUpperCase()} and reads the file there.`) => ["client", site, text, { hop: true }];
  const cases = [
    { name: "First copy works", outcome: "One check, then a redirect.", steps: [
      ask, list, miss, healthy,
      check("a", "It opens the file at site A, asks for its size, and reads the first and the last byte. That works."),
      ["plugin", "", "The result is kept for 120 seconds.", { part: "results" }], go("a")] },
    { name: "First copy is broken", outcome: "The client never notices site A.", broken: "a", steps: [
      ask, list, miss,
      check("a", "The file at site A cannot be read.", { fail: true }),
      ["plugin", "", "The failure is kept for about 15 seconds, and the score of site A gets worse.", { part: "scores" }],
      check("b", "The copy at site B can be read."), go("b")] },
    { name: "Asked recently", outcome: "No network traffic, except with the client.", steps: [
      ask,
      ["plugin", "", "The list of copies is still known from the last request.", { part: "copies" }],
      ["plugin", "", "The copy at site A passed a check less than 120 seconds ago.", { part: "results" }], go("a")] },
    { name: "Site in quarantine", outcome: "No time is lost at a site that is down.", broken: "a", steps: [
      ask, list, miss,
      ["plugin", "", "Site A failed too often. It is in quarantine and is skipped. About once a minute, one request checks it again.", { part: "scores" }],
      check("b", "The copy at site B can be read."), go("b")] },
    { name: "Not in Rucio", outcome: "cmsd is the last resort, and its answer is checked too.", steps: [
      ask, list, empty,
      ["plugin", "cmsd", "OpenVerify asks cmsd, the normal way to find files."],
      ["cmsd", "plugin", "cmsd names the next host. Here that is site B, but often it is a regional redirector."],
      check("b", "The check follows that redirect and reads the file. If it fails, cmsd is asked for another host, up to three times."),
      go("b")] },
    { name: "Not in Rucio, with locator", outcome: "Found without cmsd.", steps: [
      ask, list, empty,
      check("a", "The locator asks the sites whether they have the file. Site A says no."),
      check("b", "Site B says yes. The locator remembers the site for other files in the same directory."),
      check("b", "The usual check follows: the file at site B can be read."), go("b")] },
    { name: "Not in Rucio, over HTTP", outcome: "An HTTP client is never sent into cmsd, where its redirects would not work.", steps: [
      ask, list, empty,
      ["plugin", "client", "The client gets an error at once. For paths in /store this is normally 502.", { fail: true }]] },
    { name: "Queue is full", outcome: "Under too much load, it behaves like a normal redirector.", steps: [
      ask, list, miss,
      ["plugin", "", "All slots are in use and 128 checks are already waiting.", { part: "slots" }],
      go("a", "The client goes to site A without a check. Metrics count this separately.")] },
  ];
  const parts = { copies: "List of copies", results: "Check results", scores: "Site scores", slots: "Check slots" };
  const names = { client: ["Client"], rucio: ["Rucio", "catalogue"], cmsd: ["cmsd", "cluster"], a: ["Site A"], b: ["Site B"] };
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
    // Each line ends at the edge of its box. Replies and repeated checks run beside the first line.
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
    byId("play").textContent = timer ? "Pause" : last ? "Play again" : "Play";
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
