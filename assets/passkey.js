// Passkeys (WebAuthn): sign in with one as the second step, use one as the code when changing passkeys, and register one on the account page. No dependencies.
(function () {
  var b64 = {
    dec: function (s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return Uint8Array.from(atob(s), function (c) { return c.charCodeAt(0); }); },
    enc: function (b) { return btoa(String.fromCharCode.apply(null, new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  };
  function post(url, fields, csrf) {
    var headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
    if (csrf) headers['X-CSRF-Token'] = csrf;
    return fetch(url, { method: 'POST', headers: headers, body: new URLSearchParams(fields), credentials: 'same-origin' }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) { if (!r.ok) throw new Error(j.error || 'The request failed.'); return j; });
    });
  }
  function say(el, text) { if (el) el.textContent = text; }
  // The text to put in the code field: the account's password is checked, a challenge comes back, the authenticator signs it.
  function passkeyCode(email, password) {
    return post('/ui/login/passkey', { email: email, password: password }).then(function (o) {
      var pk = o.publicKey;
      pk.challenge = b64.dec(pk.challenge);
      pk.allowCredentials.forEach(function (c) { c.id = b64.dec(c.id); });
      return navigator.credentials.get({ publicKey: pk }).then(function (cred) {
        var a = cred.response;
        return 'passkey:' + JSON.stringify({ cid: o.cid, id: b64.enc(cred.rawId), clientDataJSON: b64.enc(a.clientDataJSON), authenticatorData: b64.enc(a.authenticatorData), signature: b64.enc(a.signature) });
      });
    });
  }
  if (!window.PublicKeyCredential) {
    document.querySelectorAll('[data-passkey-login],[data-passkey-signin],[data-passkey-add],[data-passkey-fill]').forEach(function (b) { b.disabled = true; b.title = 'This browser does not support passkeys.'; });
  }
  // Sign in with a passkey alone: no email, password or code. The browser offers the passkeys it holds for this site; the passkey names the account.
  document.querySelectorAll('[data-passkey-login]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var msg = btn.closest('form').querySelector('[data-passkey-msg]');
      say(msg, '');
      post('/ui/login/passkey/options', {}).then(function (o) {
        var pk = o.publicKey;
        pk.challenge = b64.dec(pk.challenge);
        return navigator.credentials.get({ publicKey: pk }).then(function (cred) {
          var a = cred.response;
          return post('/ui/login/passkey/finish', { cid: o.cid, id: b64.enc(cred.rawId), clientDataJSON: b64.enc(a.clientDataJSON), authenticatorData: b64.enc(a.authenticatorData), signature: b64.enc(a.signature) });
        });
      }).then(function () { location.href = '/ui/domains'; }).catch(function (e) { say(msg, e.message); });
    });
  });
  document.querySelectorAll('[data-passkey-signin]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var form = btn.closest('form'), msg = form.querySelector('[data-passkey-msg]');
      say(msg, '');
      passkeyCode(form.elements.email.value, form.elements.password.value).then(function (code) {
        form.elements.code.value = code;
        form.submit();
      }).catch(function (e) { say(msg, e.message); });
    });
  });
  // "Use a passkey" next to a code field on the account page: fills the field, the user then presses the form's own button.
  document.querySelectorAll('[data-passkey-fill]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var form = btn.closest('form'), root = btn.closest('[data-email]');
      var pw = form ? form.elements.password : document.getElementById('pkpw'), code = form ? form.elements.code : document.getElementById('pkcode');
      var msg = document.querySelector('[data-passkey-msg]');
      say(msg, '');
      passkeyCode(root.getAttribute('data-email'), pw.value).then(function (c) { code.value = c; }).catch(function (e) { say(msg, e.message); });
    });
  });
  document.querySelectorAll('[data-passkey-add]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var box = btn.closest('[data-csrf]'), csrf = box.getAttribute('data-csrf'), msg = box.querySelector('[data-passkey-msg]');
      var code = document.getElementById('pkcode');
      say(msg, '');
      post('/ui/me/passkeys/begin', { password: document.getElementById('pkpw').value, code: code ? code.value : '' }, csrf).then(function (o) {
        var pk = o.publicKey;
        pk.challenge = b64.dec(pk.challenge);
        pk.user.id = b64.dec(pk.user.id);
        pk.excludeCredentials.forEach(function (c) { c.id = b64.dec(c.id); });
        return navigator.credentials.create({ publicKey: pk }).then(function (cred) {
          return post('/ui/me/passkeys/finish', { cid: o.cid, name: document.getElementById('pkname').value, clientDataJSON: b64.enc(cred.response.clientDataJSON), attestationObject: b64.enc(cred.response.attestationObject) }, csrf);
        });
      }).then(function () { location.reload(); }).catch(function (e) { say(msg, e.message); });
    });
  });
})();
