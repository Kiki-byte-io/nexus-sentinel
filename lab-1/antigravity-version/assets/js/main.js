/**
 * Interactive UI controls for NEXUS//SENTINEL Lab 1:
 * - Mobile navigation toggle + Escape handling + active section highlight
 * - IntersectionObserver scroll reveals (respecting prefers-reduced-motion)
 * - Password visibility toggle, live strength meter, and non-submitting demo auth form
 * - Footer copyright year
 */
(() => {
  "use strict";

  const COMMON_PASSWORDS = new Set([
    "password",
    "password123",
    "12345678",
    "123456789",
    "1234567890",
    "qwerty123",
    "letmein1",
    "admin123",
    "welcome1",
    "iloveyou",
    "nexus123"
  ]);

  function setFooterYear() {
    const yearEl = document.getElementById("footer-year");
    if (yearEl) {
      yearEl.textContent = String(new Date().getFullYear());
    }
  }

  function initMobileMenu() {
    const toggleBtn = document.getElementById("menu-toggle");
    const mobileMenu = document.getElementById("mobile-menu");
    if (!toggleBtn || !mobileMenu) return;

    const menuLinks = mobileMenu.querySelectorAll("a[href^='#']");

    function openMenu() {
      mobileMenu.hidden = false;
      requestAnimationFrame(() => {
        mobileMenu.classList.add("is-open");
      });
      toggleBtn.setAttribute("aria-expanded", "true");
      toggleBtn.setAttribute("aria-label", "Close navigation menu");
    }

    function closeMenu(returnFocus) {
      mobileMenu.classList.remove("is-open");
      mobileMenu.hidden = true;
      toggleBtn.setAttribute("aria-expanded", "false");
      toggleBtn.setAttribute("aria-label", "Open navigation menu");
      if (returnFocus) {
        toggleBtn.focus();
      }
    }

    toggleBtn.addEventListener("click", () => {
      const expanded = toggleBtn.getAttribute("aria-expanded") === "true";
      if (expanded) {
        closeMenu(false);
      } else {
        openMenu();
      }
    });

    menuLinks.forEach((link) => {
      link.addEventListener("click", () => {
        closeMenu(false);
      });
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && toggleBtn.getAttribute("aria-expanded") === "true") {
        closeMenu(true);
      }
    });
  }

  function initActiveNavObserver() {
    const navLinks = Array.from(document.querySelectorAll("header nav a.nav-link[href^='#']"));
    if (navLinks.length === 0) return;

    const sections = navLinks
      .map((link) => {
        const id = link.getAttribute("href").slice(1);
        return document.getElementById(id);
      })
      .filter(Boolean);

    function setActive(sectionId) {
      navLinks.forEach((link) => {
        const matches = link.getAttribute("href") === `#${sectionId}`;
        if (matches) {
          link.setAttribute("aria-current", "page");
        } else {
          link.removeAttribute("aria-current");
        }
      });
    }

    navLinks.forEach((link) => {
      link.addEventListener("click", () => {
        const targetId = link.getAttribute("href").slice(1);
        setActive(targetId);
      });
    });

    if ("IntersectionObserver" in window && sections.length > 0) {
      const observer = new IntersectionObserver(
        (entries) => {
          const visible = entries
            .filter((entry) => entry.isIntersecting)
            .sort((a, b) => b.intersectionRatio - a.intersectionRatio);
          if (visible.length > 0) {
            setActive(visible[0].target.id);
          }
        },
        {
          rootMargin: "-20% 0px -55% 0px",
          threshold: [0.1, 0.25, 0.5]
        }
      );

      sections.forEach((section) => observer.observe(section));
    }
  }

  function initScrollReveal() {
    const items = document.querySelectorAll(".reveal-item");
    if (items.length === 0) return;

    const prefersReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (prefersReducedMotion || !("IntersectionObserver" in window)) {
      items.forEach((item) => item.classList.add("is-visible"));
      return;
    }

    document.documentElement.classList.add("js-reveal-ready");

    const observer = new IntersectionObserver(
      (entries, obs) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            obs.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.15 }
    );

    items.forEach((item) => observer.observe(item));
  }

  function evaluatePasswordScore(password) {
    if (!password) return 0;
    if (COMMON_PASSWORDS.has(password.trim().toLowerCase())) return 0;

    let score = 0;
    if (password.length >= 8) score += 1;
    if (password.length >= 12) score += 1;
    if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score += 1;
    if (/[0-9]/.test(password) || /[^A-Za-z0-9]/.test(password)) score += 1;
    return score;
  }

  function initDemoAuthForm() {
    const form = document.getElementById("demo-form");
    const emailInput = document.getElementById("demo-email");
    const passwordInput = document.getElementById("demo-password");
    const otpInput = document.getElementById("demo-otp");
    const togglePasswordBtn = document.getElementById("toggle-password");
    const strengthSegments = Array.from(document.querySelectorAll("[data-strength-segment]"));
    const strengthLabel = document.getElementById("strength-text");
    const emailError = document.getElementById("email-error");
    const passwordError = document.getElementById("password-error");
    const otpError = document.getElementById("otp-error");
    const formStatus = document.getElementById("demo-form-status");

    if (!form || !emailInput || !passwordInput || !otpInput) return;

    const styles = getComputedStyle(document.documentElement);
    const colors = {
      empty: styles.getPropertyValue("--color-border").trim() || "#263042",
      muted: styles.getPropertyValue("--color-muted").trim() || "#8A94A8",
      critical: styles.getPropertyValue("--color-critical").trim() || "#F43F5E",
      criticalText: styles.getPropertyValue("--color-critical-text").trim() || "#FB7185",
      warn: styles.getPropertyValue("--color-warn").trim() || "#F59E0B",
      accent: styles.getPropertyValue("--color-accent").trim() || "#22D3EE",
      highlight: styles.getPropertyValue("--color-highlight").trim() || "#B8FF50"
    };

    function updateStrengthMeter(password) {
      if (!strengthLabel || strengthSegments.length === 0) return;

      if (!password) {
        strengthSegments.forEach((seg) => {
          seg.style.backgroundColor = colors.empty;
        });
        strengthLabel.textContent = "Strength: —";
        strengthLabel.style.color = colors.muted;
        return;
      }

      const score = evaluatePasswordScore(password);
      let label = "Weak";
      let barColor = colors.critical;
      let textColor = colors.criticalText;
      let activeCount = 1;

      if (score === 2) {
        label = "Fair";
        barColor = colors.warn;
        textColor = colors.warn;
        activeCount = 2;
      } else if (score === 3) {
        label = "Good";
        barColor = colors.accent;
        textColor = colors.accent;
        activeCount = 3;
      } else if (score >= 4) {
        label = "Strong";
        barColor = colors.highlight;
        textColor = colors.highlight;
        activeCount = 4;
      }

      strengthSegments.forEach((seg, index) => {
        seg.style.backgroundColor = index < activeCount ? barColor : colors.empty;
      });
      strengthLabel.textContent = `Strength: ${label}`;
      strengthLabel.style.color = textColor;
    }

    function clearFieldError(input, errorEl) {
      input.removeAttribute("aria-invalid");
      if (errorEl) {
        errorEl.textContent = "";
      }
    }

    function setFieldError(input, errorEl, message) {
      input.setAttribute("aria-invalid", "true");
      if (errorEl) {
        errorEl.textContent = message;
      }
    }

    if (togglePasswordBtn) {
      togglePasswordBtn.addEventListener("click", () => {
        const isHidden = passwordInput.type === "password";
        passwordInput.type = isHidden ? "text" : "password";
        togglePasswordBtn.setAttribute("aria-pressed", String(isHidden));
        togglePasswordBtn.setAttribute("aria-label", isHidden ? "Hide password" : "Show password");
        togglePasswordBtn.textContent = isHidden ? "Hide" : "Show";
      });
    }

    passwordInput.addEventListener("input", () => {
      updateStrengthMeter(passwordInput.value);
      if (passwordInput.value.length >= 8) {
        clearFieldError(passwordInput, passwordError);
      }
    });

    emailInput.addEventListener("input", () => {
      clearFieldError(emailInput, emailError);
    });

    otpInput.addEventListener("input", () => {
      clearFieldError(otpInput, otpError);
    });

    form.addEventListener("submit", (event) => {
      event.preventDefault();

      if (formStatus) {
        formStatus.textContent = "";
        formStatus.hidden = true;
      }

      clearFieldError(emailInput, emailError);
      clearFieldError(passwordInput, passwordError);
      clearFieldError(otpInput, otpError);

      const emailVal = emailInput.value.trim();
      const passwordVal = passwordInput.value;
      const otpVal = otpInput.value.trim();

      let firstInvalid = null;

      if (!emailVal || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(emailVal)) {
        setFieldError(emailInput, emailError, "Enter a valid email address (for example, analyst@example.test).");
        firstInvalid = firstInvalid || emailInput;
      }

      if (passwordVal.length < 8) {
        setFieldError(passwordInput, passwordError, "Password must be at least 8 characters long.");
        firstInvalid = firstInvalid || passwordInput;
      }

      if (otpVal !== "" && !/^[0-9]{6}$/.test(otpVal)) {
        setFieldError(otpInput, otpError, "Enter a 6-digit numeric MFA code, or leave blank in demo mode.");
        firstInvalid = firstInvalid || otpInput;
      }

      if (firstInvalid) {
        firstInvalid.focus();
        return;
      }

      if (formStatus) {
        formStatus.textContent = "Demo only: no account was checked, and nothing was sent or stored.";
        formStatus.hidden = false;
      }

      passwordInput.value = "";
      passwordInput.type = "password";
      if (togglePasswordBtn) {
        togglePasswordBtn.setAttribute("aria-pressed", "false");
        togglePasswordBtn.setAttribute("aria-label", "Show password");
        togglePasswordBtn.textContent = "Show";
      }
      otpInput.value = "";
      updateStrengthMeter("");
    });

    updateStrengthMeter("");
  }

  document.addEventListener("DOMContentLoaded", () => {
    setFooterYear();
    initMobileMenu();
    initActiveNavObserver();
    initScrollReveal();
    initDemoAuthForm();
  });
})();
