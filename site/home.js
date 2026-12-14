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
