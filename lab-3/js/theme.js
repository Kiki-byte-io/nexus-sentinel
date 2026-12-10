/**
 * theme.js — the Dark / Light / Cyberpunk switch in the header.
 *
 * Loaded in <head> as a normal (blocking) script, NOT a module, so the theme is applied before
 * the first paint: the page never flashes dark and then turns light.
 * It only sets <html data-theme="…">; styles.css swaps the colour tokens.
 *
 * Which theme: the user's saved choice if there is a valid one; otherwise the system setting
 * (light if the system prefers light, else dark), followed live until the user picks a theme.
 */
(() => {
  const KEY = 'nexus-lab3-theme';
  const THEMES = new Set(['dark', 'light', 'cyber']);    // the only accepted values (validation)
  const BAR_COLOUR = { dark: '#0B0F17', light: '#F3F5F9', cyber: '#070908' };
  const root = document.documentElement;
  const systemLight = window.matchMedia?.('(prefers-color-scheme: light)');

  /** The saved choice, or null if nothing valid is saved or storage is blocked. */
  function savedChoice() {
    try {
      const value = localStorage.getItem(KEY);
      return THEMES.has(value) ? value : null;
    } catch {
      return null;
    }
  }
  const systemTheme = () => (systemLight?.matches ? 'light' : 'dark');

  /** Cyberpunk uses Lab 1's fonts (Inter, JetBrains Mono). They are fetched only the
   *  first time that theme is shown: a stylesheet in <head> would delay the whole app on a slow
   *  network, and Dark/Light never need them. Offline, the CSS falls back to system fonts. */
  function loadCyberFonts() {
    if (document.getElementById('cyber-fonts')) return;
    const link = document.createElement('link');
    link.id = 'cyber-fonts';
    link.rel = 'stylesheet';
    link.href = 'https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;600;700;800&display=swap';
    document.head.append(link);
  }

  function apply(theme) {
    const t = THEMES.has(theme) ? theme : systemTheme();
    // Switch instantly: without this, every hover transition would animate from the old theme's
    // colours, and for a moment the page would show a mix of both themes.
    root.classList.add('theme-switching');
    requestAnimationFrame(() => requestAnimationFrame(() => root.classList.remove('theme-switching')));
    root.dataset.theme = t;
    if (t === 'cyber') loadCyberFonts();
    document.querySelector('meta[name="theme-color"]')?.setAttribute('content', BAR_COLOUR[t]);
    const radio = document.querySelector(`#theme-switch input[value="${t}"]`);
    if (radio) radio.checked = true;
    return t;
  }

  apply(savedChoice());                                  // runs before the page is drawn

  // The system switched between light and dark: follow it, unless the user has chosen a theme.
  systemLight?.addEventListener?.('change', () => {
    if (!savedChoice()) apply(null);
  });

  document.addEventListener('DOMContentLoaded', () => {
    apply(root.dataset.theme);                           // tick the matching radio button
    document.getElementById('theme-switch')?.addEventListener('change', (e) => {
      const t = apply(e.target.value);
      try {
        localStorage.setItem(KEY, t);
      } catch {
        /* storage blocked (private mode): the theme still applies for this visit */
      }
    });
  });

  // Another tab changed the theme: follow it (or the system, if that tab's choice was cleared).
  window.addEventListener('storage', (e) => {
    if (e.key === KEY || e.key === null) apply(savedChoice());
  });
})();
