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
})();
