// marks the nav link whose path is the longest prefix of the current page
(function () {
  var best = null, len = 0, p = location.pathname;
  document.querySelectorAll(".navbar .nav-link[href^='/'], .navbar .dropdown-item").forEach(function (a) {
    var h = a.getAttribute("href");
    if ((p === h || p.indexOf(h + "/") === 0) && h.length > len) { best = a; len = h.length; }
  });
  if (best) best.setAttribute("aria-current", "page");
})();
