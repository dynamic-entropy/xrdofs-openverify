// Loaded in the head without defer, so that a saved theme applies before the first paint.
{
  const root = document.documentElement;
  const themes = ["system", "light", "dark"];
  let theme = "system";
  try {
    theme = localStorage.getItem("openverify-theme");
  } catch {} // storage can be blocked
  if (!themes.includes(theme)) theme = "system";

  const apply = () => {
    if (theme === "system") delete root.dataset.theme;
    else root.dataset.theme = theme;
  };
  apply();

  addEventListener("DOMContentLoaded", () => {
    const button = document.createElement("button");
    button.id = "theme";
    const label = () => { button.textContent = `Theme: ${theme}`; };
    button.onclick = () => {
      theme = themes[(themes.indexOf(theme) + 1) % themes.length];
      apply();
      label();
      try {
        localStorage.setItem("openverify-theme", theme);
      } catch {}
    };
    label();
    document.querySelector("nav").append(button);
  });
}
