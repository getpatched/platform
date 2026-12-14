// Fragments are not sent to the Worker. Keep bookmarks from both previous layouts.
function followOldLink() {
  if (["#process", "#about"].includes(location.hash)) {
    location.replace("/method" + location.search + location.hash);
  } else if (["/", "/index.html"].includes(location.pathname) && ["#catalogue", "#evidence"].includes(location.hash)) {
    location.replace("/releases" + location.search + location.hash);
  }
}
followOldLink();
window.addEventListener("hashchange", followOldLink);
