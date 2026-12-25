// © 2026 aiaiaiai · aiaiaiai.org
// SPDX-License-Identifier: Apache-2.0

// Asks again whether the sign-in was allowed. The button does the same.
(() => {
  'use strict';
  const step = document.querySelector('input[name="step"][value="await"]');
  if (step) setTimeout(() => step.form.submit(), 3000);
})();
