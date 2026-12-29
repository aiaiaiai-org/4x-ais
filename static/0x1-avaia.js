// © 2026 aiaiaiai · aiaiaiai.org
// SPDX-License-Identifier: Apache-2.0

(() => {
  const form = document.querySelector('form[data-avaia-mood]');
  if (!form) return;
  const initial = form.dataset.avaiaMood;
  let timer;

  // Observe native submission, including password-manager requestSubmit().
  form.addEventListener('submit', (event) => {
    queueMicrotask(() => {
      if (event.defaultPrevented) return;
      clearTimeout(timer);
      form.dataset.avaiaMood = 'neutral';
      timer = setTimeout(() => { form.dataset.avaiaMood = 'impatient'; }, 5000);
    });
  });
  window.addEventListener('pagehide', () => {
    clearTimeout(timer);
    form.dataset.avaiaMood = initial;
  });

  // The look at a typed password. The server keeps the button hidden, so
  // without this script nobody meets a button that does nothing.
  for (const eye of form.querySelectorAll('[data-password-eye]')) {
    const password = eye.closest('.password-field').querySelector('input');
    const show = (shown) => {
      password.type = shown ? 'text' : 'password';
      eye.setAttribute('aria-pressed', String(shown));
    };
    password.autocapitalize = 'none';
    password.spellcheck = false;
    eye.hidden = false;
    eye.addEventListener('click', () => show(password.type === 'password'));
    // Looking is not signing in: this is not the gesture that lets a filled
    // password send the form.
    for (const gesture of ['pointerdown', 'touchstart', 'keydown']) {
      eye.addEventListener(gesture, (event) => event.stopPropagation(), { passive: true });
    }
    // Password managers save from a password field, and a page restored from
    // history must not show what was typed.
    form.addEventListener('submit', () => show(false));
    window.addEventListener('pagehide', () => show(false));
  }
})();
