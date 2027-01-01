{
  const input = document.getElementById("filter");
  const groups = [...document.querySelectorAll(".group")];
  input.oninput = () => {
    const words = input.value.toLowerCase().split(/\s+/);
    let found = false;
    for (const group of groups) {
      let any = false;
      for (const row of group.querySelectorAll("tbody tr")) {
        const text = row.textContent.toLowerCase();
        row.hidden = !words.every(word => text.includes(word));
        any ||= !row.hidden;
      }
      group.hidden = !any;
      found ||= any;
    }
    document.getElementById("none").textContent = found ? "" : "No setting matches.";
  };
}
