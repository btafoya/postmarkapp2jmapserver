// Passkeys (WebAuthn): sign in with one as the second step, and register one on the account page. No dependencies.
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
  if (!window.PublicKeyCredential) {
    document.querySelectorAll('[data-passkey-signin],[data-passkey-add]').forEach(function (b) { b.disabled = true; b.title = 'This browser does not support passkeys.'; });
  }
  document.querySelectorAll('[data-passkey-signin]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var form = btn.closest('form'), msg = form.querySelector('[data-passkey-msg]');
      say(msg, '');
      post('/ui/login/passkey', { email: form.elements.email.value, password: form.elements.password.value }).then(function (o) {
        var pk = o.publicKey;
        pk.challenge = b64.dec(pk.challenge);
        pk.allowCredentials.forEach(function (c) { c.id = b64.dec(c.id); });
        return navigator.credentials.get({ publicKey: pk }).then(function (cred) {
          var a = cred.response;
          form.elements.code.value = 'passkey:' + JSON.stringify({ cid: o.cid, id: b64.enc(cred.rawId), clientDataJSON: b64.enc(a.clientDataJSON), authenticatorData: b64.enc(a.authenticatorData), signature: b64.enc(a.signature) });
          form.submit();
        });
      }).catch(function (e) { say(msg, e.message); });
    });
  });
  document.querySelectorAll('[data-passkey-add]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var box = btn.closest('[data-csrf]'), csrf = box.getAttribute('data-csrf'), msg = box.querySelector('[data-passkey-msg]');
      say(msg, '');
      post('/ui/me/passkeys/begin', { password: box.querySelector('[name=password]').value }, csrf).then(function (o) {
        var pk = o.publicKey;
        pk.challenge = b64.dec(pk.challenge);
        pk.user.id = b64.dec(pk.user.id);
        pk.excludeCredentials.forEach(function (c) { c.id = b64.dec(c.id); });
        return navigator.credentials.create({ publicKey: pk }).then(function (cred) {
          return post('/ui/me/passkeys/finish', { cid: o.cid, name: box.querySelector('[name=name]').value, clientDataJSON: b64.enc(cred.response.clientDataJSON), attestationObject: b64.enc(cred.response.attestationObject) }, csrf);
        });
      }).then(function () { location.reload(); }).catch(function (e) { say(msg, e.message); });
    });
  });
})();
