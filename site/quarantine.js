{
  // The same formula and limits as src/OpenVerifyHostReliability.cc.
  const enter = 0.6, leave = 0.4, minChecks = 20, probesDuringOutage = 4;
  const svg = document.getElementById("score");
  const fail = document.getElementById("fail"), success = document.getElementById("success");

  function simulate(alphaFail, alphaSuccess) {
    const scores = [0];
    let score = 0;
    const bad = () => scores.push(score = alphaFail + (1 - alphaFail) * score);
    do bad(); while (scores.length - 1 < minChecks || score < enter);
    const out = scores.length - 1;
    for (let i = 0; i < probesDuringOutage; i++) bad();
    const recovery = scores.length - 1;
    do scores.push(score = (1 - alphaSuccess) * score); while (score > leave);
    const back = scores.length - 1;
    for (let i = 0; i < 12; i++) scores.push(score = (1 - alphaSuccess) * score);
    return { scores, out, recovery, back };
  }

  function draw() {
    const run = simulate(+fail.value, +success.value);
    document.getElementById("fail-value").textContent = (+fail.value).toFixed(2);
    document.getElementById("success-value").textContent = (+success.value).toFixed(2);
    document.getElementById("verdict").textContent =
      `Left out after ${run.out} failed checks. Back after ${run.back - run.recovery} good ones, about one a minute.`;
    const width = svg.clientWidth, height = 320, left = 36, right = 8, top = 30, bottom = 34;
    const x = i => left + i / (run.scores.length - 1) * (width - left - right);
    const y = v => top + (1 - v) * (height - top - bottom);
    const line = (v, name) => `<line class="limit" x1="${left}" x2="${width - right}" y1="${y(v)}" y2="${y(v)}"/><text x="${left - 8}" y="${y(v) + 5}" text-anchor="end">${name}</text>`;
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    svg.innerHTML = `
      <rect class="zone" x="${x(run.out)}" width="${x(run.back) - x(run.out)}" y="${top}" height="${height - top - bottom}"/>
      <text class="zone-label" x="${(x(run.out) + x(run.back)) / 2}" y="20" text-anchor="middle">in quarantine</text>
      ${line(1, "1")}${line(enter, "0.6")}${line(leave, "0.4")}${line(0, "0")}
      <polyline points="${run.scores.map((v, i) => `${x(i)},${y(v)}`).join(" ")}"/>
      <text x="${left}" y="${height - 8}">site goes down</text>
      <text x="${Math.min(x(run.recovery), width - right - 108)}" y="${height - 8}">site works again</text>`;
  }

  fail.oninput = success.oninput = draw;
  const resize = new ResizeObserver(draw);
  resize.observe(svg);
}
