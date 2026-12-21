(() => {
  const toggle = document.querySelector(".nav-toggle");
  const nav = document.getElementById("site-nav");

  if (toggle && nav) {
    const setOpen = (open) => {
      toggle.setAttribute("aria-expanded", String(open));
      toggle.textContent = open ? "Close" : "Menu";
      nav.classList.toggle("is-open", open);
    };

    toggle.addEventListener("click", () => {
      setOpen(toggle.getAttribute("aria-expanded") !== "true");
    });

    nav.addEventListener("click", (event) => {
      if (event.target instanceof HTMLAnchorElement) {
        setOpen(false);
      }
    });

    document.addEventListener("click", (event) => {
      if (
        nav.classList.contains("is-open") &&
        event.target instanceof Node &&
        !nav.contains(event.target) &&
        !toggle.contains(event.target)
      ) {
        setOpen(false);
      }
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && nav.classList.contains("is-open")) {
        setOpen(false);
        toggle.focus();
      }
    });

    const desktop = window.matchMedia("(min-width: 880px)");
    desktop.addEventListener("change", (event) => {
      if (event.matches) {
        setOpen(false);
      }
    });
  }

  const lightbox = document.getElementById("gif-dialog");
  const lightboxTrigger = document.querySelector("[data-lightbox]");

  if (lightbox && lightboxTrigger && typeof lightbox.showModal === "function") {
    const closeButton = lightbox.querySelector("[data-lightbox-close]");

    lightboxTrigger.addEventListener("click", () => {
      lightbox.showModal();
      document.body.classList.add("modal-open");
      if (closeButton) {
        closeButton.focus();
      }
    });

    if (closeButton) {
      closeButton.addEventListener("click", () => lightbox.close());
    }

    lightbox.addEventListener("click", (event) => {
      if (event.target === lightbox) {
        lightbox.close();
      }
    });

    lightbox.addEventListener("close", () => {
      document.body.classList.remove("modal-open");
      lightboxTrigger.focus();
    });
  }

  document.querySelectorAll("[data-copy]").forEach((button) => {
    let resetTimer;
    const use = button.querySelector("use");
    const label = button.querySelector(".sr-only");

    const setState = (copied) => {
      if (use) {
        use.setAttribute("href", copied ? "#i-check" : "#i-copy");
      }
      const text = copied ? "Copied" : "Copy";
      if (label) {
        label.textContent = text;
      }
      button.setAttribute("aria-label", copied ? "Copied" : "Copy command");
      button.title = text;
    };

    button.addEventListener("click", async () => {
      const block = button.closest(".code");
      const code = block ? block.querySelector("code") : null;
      if (!code) {
        return;
      }

      const text = code.innerText;
      let copied = false;
      try {
        if (navigator.clipboard && window.isSecureContext) {
          await navigator.clipboard.writeText(text);
          copied = true;
        }
      } catch (error) {
        copied = false;
      }

      if (!copied) {
        const selection = window.getSelection();
        if (selection) {
          const range = document.createRange();
          range.selectNodeContents(code);
          selection.removeAllRanges();
          selection.addRange(range);
          copied = Boolean(document.execCommand && document.execCommand("copy"));
        }
      }

      setState(copied);
      window.clearTimeout(resetTimer);
      resetTimer = window.setTimeout(() => setState(false), 1800);
    });
  });
})();
