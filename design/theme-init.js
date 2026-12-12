(function () {
  var root = document.documentElement;
  var theme = "auto";
  var style = "clean";
  try {
    var savedTheme = localStorage.getItem("patrol-theme");
    if (savedTheme === "light" || savedTheme === "dark" || savedTheme === "auto") {
      theme = savedTheme;
    }
    var savedStyle = localStorage.getItem("patrol-style");
    if (savedStyle === "clean" || savedStyle === "editorial" || savedStyle === "product" || savedStyle === "swiss") {
      style = savedStyle;
    }
  } catch (_) {}
  if (theme === "light" || theme === "dark") {
    root.setAttribute("data-theme", theme);
  } else {
    root.removeAttribute("data-theme");
  }
  if (style === "clean") {
    root.removeAttribute("data-style");
  } else {
    root.setAttribute("data-style", style);
  }
  // The same rule as `resolveLocale` in `i18n.ts`, before the first paint: pt-PT and pt are pt-BR.
  var locale = "en";
  try {
    var savedLocale = localStorage.getItem("patrol-locale");
    if (savedLocale === "en" || savedLocale === "pt-BR") {
      locale = savedLocale;
    } else {
      var languages = navigator.languages || [navigator.language || ""];
      for (var i = 0; i < languages.length; i += 1) {
        var tag = String(languages[i]).toLowerCase();
        if (tag === "pt" || tag.indexOf("pt-") === 0) {
          locale = "pt-BR";
          break;
        }
        if (tag === "en" || tag.indexOf("en-") === 0) {
          break;
        }
      }
    }
  } catch (_) {}
  root.setAttribute("lang", locale);
})();
