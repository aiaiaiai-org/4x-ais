// © 2026 aiaiaiai · aiaiaiai.org
// SPDX-License-Identifier: MPL-2.0
// Asks the host where the sign-in stands, plays the matching stages, taps
// the Telegram haptic engine on each one and closes the Mini App. While
// another client is active, the chat waits for that client to agree; a
// refusal marks the request 🚫 and the Mini App stays open. It speaks the
// Mini App bridge directly: Telegram's SDK does not survive the cross-origin
// hops through AIS. Outside Telegram the bridge is absent and the page
// simply stays.
(function () {
  'use strict';
  var PROGRESS = document.body.dataset.progressOrigin + '/api/v1/telegram/login/progress';
  var POLL = 1200, ERRORS = 3;
  var STEP = 500, CHECK = 330, HOLD = 1400;
  function send(type, data) {
    var proxy = window.TelegramWebviewProxy;
    if (proxy && proxy.postEvent) {
      proxy.postEvent(type, JSON.stringify(data || {}));
      return;
    }
    var message = JSON.stringify({ eventType: type, eventData: data || {} });
    var external = window.external;
    if (external && 'notify' in external) {
      external.notify(message);
    } else if (window.parent !== window) {
      window.parent.postMessage(message, 'https://web.telegram.org');
    }
  }
  // The bot's chat, from the client registry; empty when it has none.
  var chatBot = document.body.dataset.chatBot || '';
  // Some clients ignore a close; the chat is then opened instead, which
  // brings the person back to it all the same.
  var CLOSE_FALLBACK = 2000;
  var closeRequested = false, chatRequested = false, fallbackTimer = null;
  function openChat() {
    if (chatRequested) return;
    chatRequested = true;
    if (fallbackTimer !== null) {
      clearTimeout(fallbackTimer);
      fallbackTimer = null;
    }
    send('web_app_open_tg_link', { path_full: '/' + chatBot });
  }
  function close() {
    if (closeRequested || chatRequested) return;
    closeRequested = true;
    send('web_app_close');
    if (!chatBot) return;
    fallbackTimer = setTimeout(function () {
      fallbackTimer = null;
      if (document.visibilityState !== 'hidden') openChat();
    }, CLOSE_FALLBACK);
  }
  function returnToChat() {
    if (chatBot) openChat();
    else close();
  }
  function haptic(kind) {
    send('web_app_trigger_haptic_feedback', kind === 'light'
      ? { type: 'impact', impact_style: 'light' }
      : { type: 'notification', notification_type: kind });
  }
  // Telegram waits for this before it honours anything else the page asks.
  send('web_app_ready');
  var back = document.getElementById('back');
  if (back) back.addEventListener('click', returnToChat);
  var result = document.getElementById('stages');
  if (!result) return;
  var approval = document.getElementById('approval');
  var note = document.getElementById('note');
  var root = document.documentElement;
  var reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  // The sky at the top edge of the picture, and the world's own ground colour.
  send('web_app_set_header_color', { color: '#d2bdcf' });
  send('web_app_set_background_color', { color: '#3d4778' });

  // Avaia flies to the right corner once the sign-in runs and home again
  // when it went well. A flight waits for the one before it to land, and her
  // face changes only after she lands.
  var FLIGHT = 1200, LIFT = 300;
  var body = document.body;
  var landsAt = 0;
  function untilLanded() { return Math.max(0, landsAt - Date.now()); }
  // `after` holds a flight back at least that long: the first one must start
  // after the page has been drawn, or there is nothing to fly from.
  function fly(where, then, after) {
    var delay = Math.max(untilLanded(), reduced ? 0 : after || 0);
    landsAt = Date.now() + delay + (reduced ? 0 : FLIGHT);
    setTimeout(function () {
      if (!reduced) body.dataset.avaiaFlight = where === 'right' ? 'out' : 'home';
      body.dataset.avaiaAt = where;
      setTimeout(function () {
        delete body.dataset.avaiaFlight;
        if (then) then();
      }, reduced ? 0 : FLIGHT);
    }, delay);
  }
  function feel(mood) {
    setTimeout(function () { body.dataset.avaiaMood = mood; }, untilLanded());
  }
  var waitTimer;
  function finishReaction(mood) {
    clearTimeout(waitTimer);
    feel(mood);
  }
  // Closing waits until the last face has been seen for a moment.
  function closeSoon() {
    setTimeout(close, untilLanded() + HOLD);
  }

  function show(list, count) {
    list.style.setProperty('--shown', String(count));
    list.children[count - 1].classList.add('shown');
  }
  // Plays `list` from stage `from` to its end, then closes.
  function play(list, from) {
    var stages = Array.prototype.slice.call(list.children);
    if (reduced) {
      root.classList.remove('playing');
      // The whole list is in view at once, so it takes its final place.
      show(list, stages.length);
      haptic('success');
      closeSoon();
      return;
    }
    root.classList.add('playing');
    stages.slice(from).forEach(function (stage, offset) {
      var index = from + offset;
      var last = index === stages.length - 1;
      setTimeout(function () { show(list, index + 1); }, offset * STEP);
      setTimeout(function () {
        stage.classList.add('done');
        haptic(last ? 'success' : 'light');
        if (last) {
          root.classList.add('finished');
          closeSoon();
        }
      }, offset * STEP + CHECK);
    });
  }
  function awaitApproval(label) {
    if (!approval.hidden) return;
    result.hidden = true;
    approval.hidden = false;
    root.classList.add('playing');
    show(approval, 1);
    if (note) note.textContent = label
      ? 'Підтвердь вхід на клієнті «' + label + '».'
      : 'Підтвердь вхід на активному клієнті.';
    root.classList.add('finished');
    if (back) back.hidden = true;
  }
  function refuse(text) {
    finishReaction('sad');
    var list = approval.hidden ? result : approval;
    result.hidden = list !== result;
    approval.hidden = list !== approval;
    root.classList.add('playing', 'finished');
    show(list, 1);
    list.children[0].classList.add('refused');
    if (note) note.textContent = text;
    if (back) back.hidden = false;
    haptic('error');
  }
  function signedIn() {
    clearTimeout(waitTimer);
    fly('home', function () { body.dataset.avaiaMood = 'happy'; });
    if (approval.hidden) {
      play(result, 0);
    } else {
      approval.children[0].classList.add('done');
      haptic('light');
      if (note) note.textContent = 'Повертаю в чат.';
      root.classList.remove('finished');
      play(approval, 1);
    }
  }

  var state = null;
  try {
    state = new URLSearchParams(window.location.hash.slice(1)).get('state');
    if (state) {
      window.history.replaceState({ loginState: state }, '', window.location.pathname + window.location.search);
    } else {
      state = window.history.state && window.history.state.loginState;
    }
  } catch (e) { /* A WebView may disable the History API. */ }
  var unavailable = 'Не вдалося перевірити вхід. Повернися в чат, щоб перевірити результат.';
  var failed = 'Вхід не вдався. Надішли /login у чаті ще раз.';
  // Core sends a state only once it recorded how the callback went. Without
  // one it refused the callback, so there is nothing to wait for.
  if (!state || !window.fetch) {
    refuse(failed);
    return;
  }
  // Until the host answers, the first stage spins; nothing is checked yet.
  root.classList.add('playing');
  show(result, 1);
  fly('right', null, LIFT);
  waitTimer = setTimeout(function () { feel('impatient'); }, 5000);
  var errors = 0;
  function poll() {
    window.fetch(PROGRESS + '?state=' + encodeURIComponent(state), {
      cache: 'no-store', credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer'
    }).then(function (response) {
      if (!response.ok) throw new Error(String(response.status));
      return response.json();
    }).then(function (progress) {
      errors = 0;
      switch (progress.stage) {
        case 'signed_in': return signedIn();
        case 'awaiting_approval':
          awaitApproval(progress.active_client);
          break;
        case 'declined':
          return refuse('Вхід не підтверджено. Чат лишився неактивним.');
        case 'failed':
          return refuse(failed);
        case 'waiting': break;
        default: return refuse(unavailable);
      }
      setTimeout(poll, POLL);
    }).catch(function () {
      errors += 1;
      if (errors >= ERRORS) return refuse(unavailable);
      setTimeout(poll, POLL);
    });
  }
  poll();
})();
