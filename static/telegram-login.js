// © 2026 aiaiaiai · aiaiaiai.org
// SPDX-License-Identifier: Apache-2.0
// Telegram sign-in without a client secret: Telegram's Login library opens its
// window and hands back the ID token it signed, and this posts the token to
// AIS, which verifies it. Only the Telegram sign-in page, which has no password
// field, loads either script.
(function () {
  "use strict";
  var form = document.getElementById("telegram-login");
  var login = window.Telegram && window.Telegram.Login;
  if (!form) { return; }
  var button = form.querySelector("button");
  var failure = form.querySelector("[data-telegram-failure]");
  if (!login) {
    failure.hidden = false;
    return;
  }

  function finish(result) {
    if (!result || result.error || typeof result.id_token !== "string") {
      failure.hidden = false;
      return;
    }
    button.disabled = true;
    form.elements.namedItem("id_token").value = result.id_token;
    form.submit();
  }

  button.addEventListener("click", function () {
    failure.hidden = true;
    login.auth({
      client_id: Number(form.dataset.clientId),
      nonce: form.dataset.nonce,
      lang: document.documentElement.lang
    }, finish);
  });

  button.hidden = false;
})();
