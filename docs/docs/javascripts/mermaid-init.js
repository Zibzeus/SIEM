(function () {
  function isDarkScheme() {
    return document.body.getAttribute("data-md-color-scheme") === "slate";
  }

  function getMermaidConfig() {
    var dark = isDarkScheme();
    if (dark) {
      return {
        startOnLoad: false,
        securityLevel: "loose",
        theme: "base",
        themeVariables: {
          darkMode: true,
          background: "#090C12",
          primaryColor: "#141924",
          primaryBorderColor: "#0F766E",
          primaryTextColor: "#EEF2F8",
          secondaryColor: "#1A2130",
          secondaryBorderColor: "#2DD4BF",
          secondaryTextColor: "#E2E8F0",
          tertiaryColor: "#1F1418",
          tertiaryBorderColor: "#F59E0B",
          tertiaryTextColor: "#FCA5A5",
          lineColor: "#2DD4BF",
          textColor: "#EEF2F8",
          mainBkg: "#141924",
          nodeBorder: "#2E4366",
          clusterBkg: "#0F141E",
          clusterBorder: "#2A364B",
          edgeLabelBackground: "#0B0E14",
          actorBkg: "#141924",
          actorBorder: "#0F766E",
          actorTextColor: "#EEF2F8",
          actorLineColor: "#2DD4BF",
          signalColor: "#99F6E4",
          signalTextColor: "#EEF2F8",
          labelBoxBkgColor: "#141924",
          labelBoxBorderColor: "#303D56",
          noteBkgColor: "#1A2130",
          noteBorderColor: "#2DD4BF",
          noteTextColor: "#EEF2F8",
          attributeBackgroundColorOdd: "#141924",
          attributeBackgroundColorEven: "#1A2130"
        },
        flowchart: { curve: "basis", padding: 14, htmlLabels: true },
        sequence: { diagramMarginX: 24, actorMargin: 42, mirrorActors: false }
      };
    }
    return {
      startOnLoad: false,
      securityLevel: "loose",
      theme: "base",
      themeVariables: {
        darkMode: false,
        background: "#F8FAFC",
        primaryColor: "#EBF5FF",
        primaryBorderColor: "#0F766E",
        primaryTextColor: "#0F172A",
        secondaryColor: "#F1F5F9",
        secondaryBorderColor: "#0284C7",
        secondaryTextColor: "#1E293B",
        tertiaryColor: "#FEF2F2",
        tertiaryBorderColor: "#F59E0B",
        tertiaryTextColor: "#7F1D1D",
        lineColor: "#0F766E",
        textColor: "#0F172A",
        mainBkg: "#FFFFFF",
        nodeBorder: "#0F766E",
        clusterBkg: "#F1F5F9",
        clusterBorder: "#CBD5E1",
        edgeLabelBackground: "#FFFFFF"
      },
      flowchart: { curve: "basis", padding: 14, htmlLabels: true }
    };
  }

  async function renderAllMermaid() {
    if (typeof window.mermaid === "undefined") return;
    window.mermaid.initialize(getMermaidConfig());

    var nodes = document.querySelectorAll("pre.mermaid, div.mermaid");
    for (var i = 0; i < nodes.length; i++) {
      var el = nodes[i];
      var codeEl = el.querySelector("code");
      if (!el.getAttribute("data-mermaid-src")) {
        var raw = codeEl ? codeEl.textContent : el.textContent;
        el.setAttribute("data-mermaid-src", raw);
      }
      var src = el.getAttribute("data-mermaid-src");
      if (!src || !src.trim()) continue;
      el.removeAttribute("data-processed");
      el.innerHTML = "";
      try {
        var out = await window.mermaid.render("rastro-mmd-" + i + "-" + Date.now(), src);
        el.innerHTML = out.svg;
      } catch (err) {
        el.textContent = src;
      }
    }
  }

  function observeThemeToggle() {
    var obs = new MutationObserver(function (muts) {
      for (var i = 0; i < muts.length; i++) {
        if (muts[i].attributeName === "data-md-color-scheme") {
          renderAllMermaid();
          break;
        }
      }
    });
    if (document.body) {
      obs.observe(document.body, { attributes: true });
    }
  }

  if (typeof window.document$ !== "undefined") {
    window.document$.subscribe(function () {
      renderAllMermaid();
    });
  }
  document.addEventListener("DOMContentLoaded", function () {
    observeThemeToggle();
    renderAllMermaid();
  });
})();
