// Preserve links to the catalogue and method sections from before the split.
function followOldLink() {
  if (["#catalogue", "#process", "#about", "#evidence"].includes(location.hash)) {
    location.replace("/releases" + location.search + location.hash);
  }
}
followOldLink();
window.addEventListener("hashchange", followOldLink);

const hero = document.querySelector(".hero");
const motion = document.querySelector("#motion");
const reduced = matchMedia("(prefers-reduced-motion: reduce)");
function animate(enabled) {
  hero.classList.toggle("playing", enabled);
  motion.ariaLabel = enabled ? "Pause animation" : "Play animation";
  motion.title = motion.ariaLabel;
}
animate(!reduced.matches);
motion.hidden = false;
motion.addEventListener("click", () => animate(!hero.classList.contains("playing")));
reduced.addEventListener("change", () => animate(!reduced.matches));
