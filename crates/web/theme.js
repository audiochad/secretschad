{
  const root = document.documentElement;
  const dark = matchMedia("(prefers-color-scheme: dark)");
  const apply = (theme) => theme && root.setAttribute("data-theme", theme);
  try {
    apply(localStorage.getItem("theme"));
  } catch {}
  document.addEventListener("click", (event) => {
    if (!event.target.closest("#theme")) return;
    const now = root.getAttribute("data-theme") ?? (dark.matches ? "dark" : "light");
    const next = now === "dark" ? "light" : "dark";
    apply(next);
    try {
      localStorage.setItem("theme", next);
    } catch {}
  });
}
