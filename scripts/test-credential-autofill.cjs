// © 2026 aiaiaiai · aiaiaiai.org
// SPDX-License-Identifier: Apache-2.0

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

const source = readFileSync(join(__dirname, '../static/credential-autofill.js'), 'utf8');

function harness({ fixed = false, error = false, valid = true, cell = false, rememberedBody = '', entryLabel } = {}) {
  const frames = [];
  const submissions = [];
  let isAutofilled = false;
  let usernameAutofilled = false;
  const element = (value = '') => {
    const listeners = {};
    return {
      value,
      defaultValue: value,
      addEventListener(name, fn) {
        (listeners[name] ||= []).push(fn);
      },
      dispatch(name, data = {}) {
        const event = {
          target: this, defaultPrevented: false,
          preventDefault() { this.defaultPrevented = true; }, ...data,
        };
        for (const fn of listeners[name] || []) fn(event);
        return event;
      },
    };
  };
  const username = element(cell ? rememberedBody : '0x0sky');
  const prefix = element('0');
  prefix.options = Array.from('0123456789abcdef', value => ({ value, text: '0x' + value }));
  prefix.getAttribute = () => 'Prefix';
  username.matches = (query) => query === ':-webkit-autofill' && usernameAutofilled;
  username.focus = () => username.dispatch('focus');
  let choices;
  username.closest = () => ({ after(node) { choices = node; } });
  const step = element(cell ? 'identify' : 'sign_in');
  const entry = cell ? {} : null;
  const password = element();
  password.matches = (query) => query === ':-webkit-autofill' && isAutofilled;
  const button = element();
  button.lastChild = { textContent: 'Continue' };
  button.dataset = { loginLabel: 'Sign in', entryLabel };
  const address = fixed ? element('0x0sky') : null;
  const form = element();
  form.querySelector = (query) => {
    const fields = {
      'input[name="step"]': step,
      '[data-saved-login]': entry,
      'select[name="prefix"]': cell ? prefix : null,
      'input[autocomplete="username"]': username,
      'input[autocomplete="current-password"]': password,
      'button[type="submit"]': button,
      'input[type="hidden"][name="pub_dress"]': address,
    };
    return fields[query] || null;
  };
  form.checkValidity = () => valid;
  form.requestSubmit = (target) => {
    if (!form.dispatch('submit').defaultPrevented) submissions.push(target);
  };
  const document = {
    createElement() {
      return Object.assign(element(), {
        children: [], setAttribute() {}, remove() { choices = null; },
        append(child) { this.children.push(child); },
      });
    },
    querySelector(query) {
      if (query === 'form.identity-form') return form;
      if (query === '.identity-error') return error ? {} : null;
      return null;
    },
  };
  vm.runInNewContext(source, { document, requestAnimationFrame: fn => frames.push(fn) });
  return {
    form, username, password, button, submissions, prefix, step,
    get choices() { return choices; },
    fillAddress(value) {
      username.value = value;
      username.dispatch('input', { inputType: 'insertReplacementText' });
    },
    markUsernameAutofilled(value = true) { usernameAutofilled = value; },
    interact() { form.dispatch('pointerdown'); },
    type(value) {
      password.value = value;
      password.dispatch('input', { isTrusted: true, inputType: 'insertText' });
    },
    autofill(value) {
      password.value = value;
      isAutofilled = true;
      password.dispatch('input', { isTrusted: true, inputType: 'insertReplacementText' });
    },
    animateAutofill() {
      password.dispatch('animationstart', { animationName: 'credential-autofill-start' });
    },
    flush() { while (frames.length) frames.shift()(); },
  };
}

test('the entry button names the step, then the action once a password is there', () => {
  const page = harness({ cell: true });
  assert.equal(page.button.lastChild.textContent, 'Continue');
  page.type('manual password');
  assert.equal(page.button.lastChild.textContent, 'Sign in');
  page.type('');
  assert.equal(page.button.lastChild.textContent, 'Continue');
});

test('a page may name the action as soon as both fields are in sight', () => {
  const page = harness({ cell: true, entryLabel: 'Sign in' });
  assert.equal(page.button.lastChild.textContent, 'Sign in');
  page.type('manual password');
  assert.equal(page.button.lastChild.textContent, 'Sign in');
  page.type('');
  assert.equal(page.button.lastChild.textContent, 'Sign in');
});

test('manual typing never automatically submits', () => {
  const page = harness();
  page.interact();
  page.type('manual password');
  page.flush();
  assert.equal(page.submissions.length, 0);
});

test('automatic initial fill without a user action never submits', () => {
  const page = harness();
  page.autofill('saved password');
  page.flush();
  assert.equal(page.submissions.length, 0);
});

test('selected password-manager credentials submit once', () => {
  const page = harness();
  page.interact();
  page.autofill('saved password');
  page.flush();
  page.animateAutofill();
  page.flush();
  assert.deepEqual(page.submissions, [page.button]);
});

test('username and password can arrive in separate autofill events', () => {
  const page = harness();
  page.username.value = '';
  page.interact();
  page.autofill('saved password');
  page.flush();
  assert.equal(page.submissions.length, 0);
  page.username.value = '0x0sky';
  page.username.dispatch('change');
  page.flush();
  assert.equal(page.submissions.length, 1);
});

test('slug skin cannot silently switch a hidden address', () => {
  const page = harness({ fixed: true });
  page.username.value = '0x1another';
  page.interact();
  page.autofill('saved password');
  page.flush();
  assert.equal(page.submissions.length, 0);
});

test('credential errors and invalid forms never trigger retry loops', () => {
  for (const config of [{ error: true }, { valid: false }]) {
    const page = harness(config);
    page.interact();
    page.autofill('saved password');
    page.flush();
    assert.equal(page.submissions.length, 0);
  }
});

test('autofill animation can trigger submission without an input event', () => {
  const page = harness();
  page.interact();
  page.password.value = 'saved password';
  page.animateAutofill();
  page.flush();
  assert.equal(page.submissions.length, 1);
});

test('cell login splits a saved address and submits the matching pair once', () => {
  for (const passwordFirst of [false, true]) {
    const page = harness({ cell: true });
    page.interact();
    if (passwordFirst) {
      page.username.value = 'previous';
      page.autofill('saved password');
      page.flush();
      assert.equal(page.submissions.length, 0);
    }
    page.fillAddress('0x0sky');
    assert.equal(page.prefix.value, '0');
    assert.equal(page.username.value, '0x0sky');
    if (!passwordFirst) page.autofill('saved password');
    page.flush();
    assert.deepEqual(page.submissions, [page.button]);
    assert.equal(page.step.value, 'sign_in');
    assert.equal(page.username.name, 'pub_dress');
    assert.equal(page.username.value, '0x0sky');
    assert.equal(page.password.value, 'saved password');
  }
});

test('password-only autofill submits a remembered address once', () => {
  for (const body of ['sky', '0x0sky']) {
    const page = harness({ cell: true, rememberedBody: body });
    page.interact();
    page.autofill('saved password');
    page.flush();
    page.animateAutofill();
    page.flush();
    assert.deepEqual(page.submissions, [page.button]);
    assert.equal(page.step.value, 'sign_in');
    assert.equal(page.username.value, '0x0' + body);
  }
});

test('manual password entry for a remembered address waits for submit', () => {
  const page = harness({ cell: true, rememberedBody: 'sky' });
  page.interact();
  page.type('manual password');
  page.flush();
  assert.equal(page.submissions.length, 0);
});

test('an invalid or missing saved prefix waits for an explicit cell choice', () => {
  for (const saved of ['0xgsky', 'sky']) {
    const page = harness({ cell: true });
    page.interact();
    page.fillAddress(saved);
    page.autofill('saved password');
    page.flush();
    assert.equal(page.username.value, 'sky');
    assert.equal(page.prefix.value, '');
    assert.equal(page.submissions.length, 0);
    assert.deepEqual(page.choices.children.map(choice => choice.textContent),
      Array.from('0123456789abcdef', digit => '0x' + digit));
    page.choices.children[15].dispatch('click');
    page.flush();
    assert.equal(page.username.value, '0xfsky');
    assert.equal(page.password.value, 'saved password');
    assert.deepEqual(page.submissions, [page.button]);
  }
});

test('each clipboard paste parses once, even if it equals the previously displayed body', () => {
  const page = harness({ cell: true });
  page.interact();
  function paste(value) {
    page.username.value = value;
    page.username.dispatch('input', { inputType: 'insertFromPaste' });
    page.username.dispatch('change');
    page.flush();
  }

  paste('0x1da');
  assert.equal(page.prefix.value, '1');
  assert.equal(page.username.value, 'da');
  paste('0x10x0sky');
  assert.equal(page.prefix.value, '1');
  assert.equal(page.username.value, '0x0sky');
  paste('0x0sky');
  assert.equal(page.prefix.value, '0');
  assert.equal(page.username.value, 'sky');
  paste('sky');
  assert.equal(page.prefix.value, '0');
  assert.equal(page.username.value, 'sky');
  assert.equal(page.choices.children.length, 16);
  assert.equal(page.submissions.length, 0);
  page.choices.children[1].dispatch('click');
  page.autofill('saved password');
  page.flush();
  assert.equal(page.username.value, '0x1sky');
  assert.deepEqual(page.submissions, [page.button]);
});

test('a nested split is not parsed again by later autofill signals', () => {
  const page = harness({ cell: true });
  page.interact();
  page.fillAddress('0x10x0sky');
  assert.equal(page.prefix.value, '1');
  assert.equal(page.username.value, '0x10x0sky');
  page.markUsernameAutofilled();
  page.username.dispatch('change');
  page.autofill('saved password');
  page.flush();
  assert.deepEqual(page.submissions, [page.button]);
  assert.equal(page.username.value, '0x10x0sky');
});

test('a dropped address parses again, even if it equals the previously displayed body', () => {
  const page = harness({ cell: true });
  page.interact();
  page.username.value = '0x10x0sky';
  page.username.dispatch('input', { inputType: 'insertFromPaste' });
  assert.equal(page.username.value, '0x0sky');
  page.username.value = '0x0sky';
  page.username.dispatch('input', { inputType: 'insertFromDrop' });
  assert.equal(page.prefix.value, '0');
  assert.equal(page.username.value, 'sky');
});

test('a pasted bare body replaces the body, keeps the chosen cell and reopens the choices', () => {
  for (const cell of ['0', 'd']) {
    const page = harness({ cell: true });
    page.interact();
    page.username.value = '0x' + cell + 'sky';
    page.username.dispatch('input', { inputType: 'insertFromPaste' });
    assert.equal(page.prefix.value, cell);
    assert.equal(page.username.value, 'sky');
    assert.ok(!page.choices);
    for (const body of ['sky', 'other']) {
      page.username.value = body;
      page.username.dispatch('input', { inputType: 'insertFromPaste' });
      page.flush();
      assert.equal(page.prefix.value, cell);
      assert.equal(page.username.value, body);
      assert.equal(page.choices.children.length, 16);
    }
    page.prefix.dispatch('change');
    assert.ok(!page.choices);
    page.autofill('saved password');
    page.flush();
    assert.equal(page.username.value, '0x' + cell + 'other');
    assert.deepEqual(page.submissions, [page.button]);
  }
});

test('typed bodies stay manual and a later bare paste keeps the chosen cell', () => {
  const page = harness({ cell: true });
  page.interact();
  page.prefix.value = 'd';
  page.username.value = 'sky';
  page.username.dispatch('input', { inputType: 'insertText' });
  assert.ok(!page.choices);
  page.username.value = 'sky';
  page.username.dispatch('input', { inputType: 'insertFromPaste' });
  assert.equal(page.prefix.value, 'd');
  assert.equal(page.username.value, 'sky');
  assert.equal(page.choices.children.length, 16);
  page.username.value = '0x1new';
  page.username.dispatch('input', { inputType: 'insertFromPaste' });
  assert.equal(page.prefix.value, '1');
  assert.equal(page.username.value, 'new');
  assert.ok(!page.choices);
});

test('a username filled as insertText splits at once, not only at submit', () => {
  const page = harness({ cell: true });
  page.interact();
  page.prefix.value = 'f';
  page.username.value = 'rSb';
  page.username.dispatch('input', { inputType: 'insertText' });
  // WebKit fills the saved address as plain text and marks it autofilled.
  page.markUsernameAutofilled();
  page.username.value = '0xfrSb';
  page.username.dispatch('input', { inputType: 'insertText' });
  assert.equal(page.prefix.value, 'f');
  assert.equal(page.username.value, '0xfrSb');
  assert.equal(page.submissions.length, 0);
});

test('the autofill animation on the username splits a silently filled address', () => {
  const page = harness({ cell: true });
  page.interact();
  page.username.value = '0xfrSb';
  page.username.dispatch('animationstart', { animationName: 'credential-autofill-start' });
  assert.equal(page.prefix.value, 'f');
  assert.equal(page.username.value, '0xfrSb');
  page.autofill('saved password');
  page.flush();
  assert.deepEqual(page.submissions, [page.button]);
  assert.equal(page.username.value, '0xfrSb');
});

test('typed text is never split, even when it starts like an address', () => {
  const page = harness({ cell: true });
  page.interact();
  page.prefix.value = '1';
  page.username.value = '0x0sky';
  page.username.dispatch('input', { inputType: 'insertText' });
  assert.equal(page.prefix.value, '1');
  assert.equal(page.username.value, '0x0sky');
});

test('remembered usernames expose one whole prefix before password focus and after editing', () => {
  const page = harness({ cell: true, rememberedBody: '0x0sky' });
  assert.equal(page.username.value, '0x00x0sky');
  assert.equal(page.prefix.hidden, true);
  page.username.dispatch('focus');
  assert.equal(page.username.value, '0x0sky');
  assert.equal(page.prefix.hidden, false);
  page.prefix.value = '7';
  page.prefix.dispatch('change');
  page.password.dispatch('focus');
  page.password.dispatch('focus');
  assert.equal(page.username.value, '0x70x0sky');
  page.form.dispatch('submit');
  assert.equal(page.username.name, 'slug');
  assert.equal(page.username.value, '0x0sky');
  assert.equal(page.prefix.value, '7');
});

test('changing only the saved discriminator retains the exact slug and submits once', () => {
  const page = harness({ cell: true, rememberedBody: 'Sky' });
  page.interact();
  page.fillAddress('0xfSky');
  page.password.dispatch('focus');
  assert.equal(page.username.value, '0xfSky');
  assert.equal(page.prefix.value, 'f');
  page.autofill('saved password');
  page.flush();
  assert.deepEqual(page.submissions, [page.button]);
  assert.equal(page.username.value, '0xfSky');
});

test('a prefix without a body cannot trigger a password submission', () => {
  const page = harness({ cell: true });
  page.interact();
  page.fillAddress('0x7');
  page.autofill('saved password');
  page.flush();
  assert.equal(page.submissions.length, 0);
});

test('a saved address equal to the edited body replaces the previous prefix', () => {
  const page = harness({ cell: true, rememberedBody: '0x7sky' });
  page.username.dispatch('focus');
  page.fillAddress('0x7sky');
  assert.equal(page.prefix.value, '7');
  assert.equal(page.username.value, '0x7sky');
});

test('a silent autofill matching the edited nested slug changes to the selected address', () => {
  const page = harness({ cell: true, rememberedBody: '0x7sky' });
  page.interact();
  page.username.dispatch('focus');
  assert.equal(page.username.value, '0x7sky');
  page.markUsernameAutofilled();
  page.username.dispatch('animationstart', { animationName: 'credential-autofill-start' });
  page.autofill('saved password');
  page.flush();
  assert.deepEqual(page.submissions, [page.button]);
  assert.equal(page.username.value, '0x7sky');
  assert.equal(page.prefix.value, '7');
});

test('password-only autofill after editing retains the nested slug without a new username signal', () => {
  const page = harness({ cell: true, rememberedBody: '0x7sky' });
  page.interact();
  page.username.dispatch('focus');
  page.password.dispatch('focus');
  page.autofill('saved password');
  page.flush();
  assert.deepEqual(page.submissions, [page.button]);
  assert.equal(page.username.value, '0x00x7sky');
});

test('a prevented incomplete-address submit does not disable subsequent automatic submission', () => {
  const page = harness({ cell: true });
  page.interact();
  page.fillAddress('0x7');
  assert.equal(page.form.dispatch('submit').defaultPrevented, true);
  page.fillAddress('0x7sky');
  page.autofill('saved password');
  page.flush();
  assert.deepEqual(page.submissions, [page.button]);
  assert.equal(page.username.value, '0x7sky');
});

test('pasting or dropping a bare slug after autofill keeps the chosen prefix', () => {
  for (const inputType of ['insertFromPaste', 'insertFromDrop']) {
    const page = harness({ cell: true });
    page.interact();
    page.username.dispatch('focus');
    page.fillAddress('0x7sky');
    page.username.value = 'other';
    page.username.dispatch('input', { inputType });
    assert.equal(page.prefix.value, '7');
    assert.equal(page.prefix.hidden, false);
    assert.equal(page.username.value, 'other');
    assert.ok(page.choices);
    page.prefix.dispatch('change');
    page.autofill('saved password');
    page.flush();
    assert.deepEqual(page.submissions, [page.button]);
    assert.equal(page.username.value, '0x7other');
  }
});

test('a late silent username autofill schedules submission after the password frame', () => {
  const page = harness({ cell: true });
  page.interact();
  page.autofill('saved password');
  page.flush();
  assert.equal(page.submissions.length, 0);
  page.username.value = '0x7sky';
  page.markUsernameAutofilled();
  page.username.dispatch('animationstart', { animationName: 'credential-autofill-start' });
  page.flush();
  assert.deepEqual(page.submissions, [page.button]);
  assert.equal(page.username.value, '0x7sky');
});

// static/0x1-avaia.js: the look at a typed password, over a form that lets
// events bubble the way a browser does.
const avaiaSource = readFileSync(join(__dirname, '../static/0x1-avaia.js'), 'utf8');

function eyeHarness() {
  const target = (parent) => {
    const listeners = {};
    const attributes = {};
    return {
      attributes,
      setAttribute(name, value) { attributes[name] = value; },
      addEventListener(name, fn) { (listeners[name] ||= []).push(fn); },
      dispatch(name) {
        const event = { stopped: false, defaultPrevented: false, stopPropagation() { this.stopped = true; } };
        for (let at = this; at && !event.stopped; at = at.parent) at.fire(name, event);
        return event;
      },
      fire(name, event) { for (const fn of listeners[name] || []) fn(event); },
      parent,
    };
  };
  const window = target();
  const form = target();
  const password = Object.assign(target(form), { type: 'password' });
  const field = { querySelector: () => password };
  const eye = Object.assign(target(form), { hidden: true, closest: () => field });
  Object.assign(form, { dataset: { avaiaMood: 'neutral' }, querySelectorAll: () => [eye] });
  vm.runInNewContext(avaiaSource, {
    document: { querySelector: () => form },
    window,
    queueMicrotask: () => {},
    setTimeout: () => 0,
    clearTimeout: () => {},
  });
  return { window, form, password, eye };
}

test('the eye appears with its script, shows the password and hides it again', () => {
  const { password, eye } = eyeHarness();
  assert.equal(eye.hidden, false);
  assert.equal(password.type, 'password');
  eye.dispatch('click');
  assert.equal(password.type, 'text');
  assert.equal(eye.attributes['aria-pressed'], 'true');
  eye.dispatch('click');
  assert.equal(password.type, 'password');
  assert.equal(eye.attributes['aria-pressed'], 'false');
});

test('a shown password is hidden again before it is sent or left behind', () => {
  for (const leave of [({ form }) => form.dispatch('submit'), ({ window }) => window.dispatch('pagehide')]) {
    const page = eyeHarness();
    page.eye.dispatch('click');
    leave(page);
    assert.equal(page.password.type, 'password');
    assert.equal(page.eye.attributes['aria-pressed'], 'false');
  }
});

test('looking at the password is not the gesture that may sign in', () => {
  const { form, password, eye } = eyeHarness();
  const heard = [];
  for (const gesture of ['pointerdown', 'touchstart', 'keydown']) {
    form.addEventListener(gesture, () => heard.push(gesture));
    eye.dispatch(gesture);
  }
  assert.deepEqual(heard, []);
  password.dispatch('pointerdown');
  assert.deepEqual(heard, ['pointerdown']);
});
