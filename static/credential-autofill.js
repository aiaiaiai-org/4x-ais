// © 2026 aiaiaiai · aiaiaiai.org
// SPDX-License-Identifier: Apache-2.0

// The browser's password manager owns credentials. This script does not store,
// inspect, send, or log a password; it only requests the existing form submit
// after an explicitly initiated password AutoFill. Manual typing stays manual.
(() => {
  'use strict';

  const form = document.querySelector('form.identity-form');
  const step = form?.querySelector('input[name="step"]');
  const entry = form?.querySelector('[data-saved-login]');
  if (!entry && step?.value !== 'sign_in') return;

  const username = form.querySelector('input[autocomplete="username"]');
  const password = form.querySelector('input[autocomplete="current-password"]');
  const button = form.querySelector('button[type="submit"]');
  const fixedAddress = form.querySelector('input[type="hidden"][name="pub_dress"]');
  if (!username || !password || !button) return;

  let interacted = false;
  let passwordAutofilled = false;
  let submitting = false;
  let scheduled = false;

  const prefix = form.querySelector('select[name="prefix"]');
  // AIS can prefill the body from its remembered address. Keep that body
  // intact (it may start with 0x) and accept a password-only autofill for it.
  const rememberedBody = entry ? username.defaultValue : '';
  let lastValue = rememberedBody || undefined;
  let choices;
  let addressConfirmed = !entry || Boolean(rememberedBody);
  let continueLabel;
  if (entry) {
    username.name = 'pub_dress';
    entry.hidden = false;
    entry.disabled = false;
    // Both fields are in sight from here on, so a page may name the action at
    // once instead of the step.
    continueLabel = button.dataset.entryLabel || button.lastChild.textContent;
  }

  function updateButton() {
    if (entry) button.lastChild.textContent = password.value ? button.dataset.loginLabel : continueLabel;
  }
  updateButton();

  function closeChoices() {
    choices?.remove();
    choices = null;
  }

  // keepPrefix: a pasted bare body reopens the choices but keeps the chosen cell.
  function openChoices(keepPrefix = false) {
    if (!keepPrefix) prefix.value = '';
    if (choices) return;
    choices = document.createElement('div');
    choices.className = 'prefix-choices';
    choices.setAttribute('role', 'group');
    choices.setAttribute('aria-label', prefix.getAttribute('aria-label'));
    for (const option of prefix.options) {
      const choice = document.createElement('button');
      choice.type = 'button';
      choice.textContent = option.text;
      choice.addEventListener('click', () => {
        prefix.value = option.value;
        closeChoices();
        username.focus();
        maybeSubmit();
      });
      choices.append(choice);
    }
    username.closest('.address-field').after(choices);
  }

  // Keep the complete username when selecting credentials. Only manual
  // editing and the identify request use the separate selector and body.
  let fullAddress = false;
  let editedBody = false;
  function showAddress() {
    if (fullAddress || !prefix.value || !username.value || choices) return;
    username.value = '0x' + prefix.value + username.value;
    lastValue = username.value;
    fullAddress = true;
    editedBody = false;
    prefix.hidden = true;
  }

  function editBody() {
    if (!fullAddress || username.value !== lastValue) return;
    username.value = username.value.slice(3);
    lastValue = username.value;
    fullAddress = false;
    editedBody = true;
    prefix.hidden = false;
  }

  function syncAddress(saved = false, pasted = false, freshAutofill = false) {
    // A new WebKit autofill animation can replace the edited body with an
    // identical string that is actually a complete saved address. Do not
    // infer a new credential from subsequent value-only checks.
    if (!prefix || (lastValue === username.value && !(freshAutofill && editedBody))) return;
    const match = /^0x(.?)(.*)$/isu.exec(username.value);
    if (!match && !saved) return;
    addressConfirmed = true;
    editedBody = false;
    const digit = match?.[1].toLowerCase();
    const valid = digit && /^[0-9a-f]$/.test(digit);
    fullAddress = Boolean(valid && !pasted);
    prefix.hidden = fullAddress;
    if (match) {
      const value = fullAddress ? '0x' + digit + match[2] : match[2];
      // Avoid clearing WebKit's AutoFill state by rewriting an identical value.
      if (username.value !== value) username.value = value;
    }
    lastValue = username.value;
    if (valid) {
      prefix.value = digit;
      closeChoices();
    } else {
      openChoices(pasted && !match);
    }
  }

  if (prefix) {
    prefix.required = true;
    if (rememberedBody) showAddress();
    username.addEventListener('focus', editBody);
    password.addEventListener('focus', () => {
      if (username.matches(':-webkit-autofill')) syncAddress(true);
      if (addressConfirmed) showAddress();
    });
    const wrapper = form.querySelector('[data-sign-in-prefix]');
    if (wrapper) {
      syncAddress();
      wrapper.hidden = false;
    }
    prefix.addEventListener('change', () => {
      closeChoices();
      maybeSubmit();
    });
    username.addEventListener('input', (event) => {
      const pasted = event.inputType === 'insertFromPaste' || event.inputType === 'insertFromDrop';
      if (pasted) {
        // A clipboard edit is not a saved credential, even when the field
        // still displays the full address after autofill while focused.
        lastValue = undefined;
        syncAddress(true, true);
        return;
      }
      if (fullAddress && username.value !== lastValue) {
        syncAddress(true);
        return;
      }
      // Typing edits the body. A paste or manager may replace it with a full address.
      if (event.inputType === 'insertText' || event.inputType?.startsWith('delete')) {
        addressConfirmed = true;
        lastValue = undefined;
        // A filled username can arrive as `insertText`; the pseudo-class
        // tells it apart from typing.
        if (username.matches(':-webkit-autofill')) syncAddress(true);
        return;
      }
      if (event.inputType === 'insertFromAutoFill' || event.inputType === 'insertReplacementText') lastValue = undefined;
      syncAddress(event.inputType === 'insertReplacementText' ||
        event.inputType === 'insertFromAutoFill' || username.matches(':-webkit-autofill'));
    });
    username.addEventListener('change', () => {
      if (username.matches(':-webkit-autofill')) syncAddress(true);
    });
    // WebKit can fill a saved username as plain `insertText`, or without an
    // input event at all. Its :-webkit-autofill animation (auth.css) is the
    // signal to synchronize the selector as soon as the manager fills it,
    // not only when the form submits.
    username.addEventListener('animationstart', (event) => {
      if (event.animationName === 'credential-autofill-start') {
        syncAddress(true, false, true);
        maybeSubmit();
      }
    });
    form.addEventListener('submit', (event) => {
      if (username.matches(':-webkit-autofill') || (fullAddress && username.value !== lastValue)) {
        syncAddress(true);
      }
      if (!prefix.value || !username.value || (fullAddress && username.value.length === 3)) {
        event.preventDefault();
        username.focus();
        return;
      }
      if (!password.value) {
        editBody();
        if (entry) username.name = 'slug';
        return;
      }
      step.value = 'sign_in';
      username.name = 'pub_dress';
      if (!fullAddress) username.value = '0x' + prefix.value + username.value;
    });
  }

  function hasBrowserAutofill() {
    try {
      return password.matches(':-webkit-autofill');
    } catch {
      return false;
    }
  }

  function maybeSubmit() {
    if (!interacted || !passwordAutofilled || submitting || scheduled) return;
    scheduled = true;
    // Password managers may fill the username and password in separate events.
    requestAnimationFrame(() => {
      scheduled = false;
      if (submitting || !interacted || !passwordAutofilled) return;
      // An invalid-credentials response must never trigger an autofill retry loop.
      if (document.querySelector('.identity-error')) return;
      if (prefix && username.matches(':-webkit-autofill')) syncAddress(true);
      if (!addressConfirmed || (prefix && !prefix.value)) return;
      if (fullAddress && username.value.length === 3) return;
      if (!username.value.trim() || !password.value || !form.checkValidity()) return;
      // The slug skin intentionally hides the full address. Never silently
      // switch its account when a different credential was selected.
      if (fixedAddress && username.value !== fixedAddress.value) return;
      form.requestSubmit(button); // validates and sends the existing OIDC form
    });
  }

  form.addEventListener('pointerdown', () => { interacted = true; }, { passive: true });
  form.addEventListener('touchstart', () => { interacted = true; }, { passive: true });
  form.addEventListener('keydown', () => { interacted = true; });
  form.addEventListener('submit', (event) => {
    if (!event.defaultPrevented) submitting = true;
  });

  function syncFilledAddress() {
    if (prefix && username.matches(':-webkit-autofill')) syncAddress(true);
  }

  password.addEventListener('animationstart', (event) => {
    updateButton();
    syncFilledAddress();
    if (event.animationName !== 'credential-autofill-start' || !interacted) return;
    passwordAutofilled = true;
    maybeSubmit();
  });
  password.addEventListener('input', (event) => {
    updateButton();
    syncFilledAddress();
    if (event.inputType === 'insertText' || event.inputType?.startsWith('delete')) {
      passwordAutofilled = false;
      return;
    }
    if (!interacted || !event.isTrusted) return;
    // Safari uses :-webkit-autofill; some managers emit a replacement input.
    if (hasBrowserAutofill() ||
        event.inputType === 'insertReplacementText' ||
        event.inputType === 'insertFromAutoFill') {
      passwordAutofilled = true;
      maybeSubmit();
    }
  });
  password.addEventListener('change', () => {
    updateButton();
    if (interacted && hasBrowserAutofill()) {
      passwordAutofilled = true;
      maybeSubmit();
    }
  });
  username.addEventListener('input', maybeSubmit);
  username.addEventListener('change', maybeSubmit);
})();
