// Account photo upload: reads the chosen file, checks its size, and posts it (base64) to /ui/me/photo with the CSRF token. No dependencies.
(function () {
  var input = document.querySelector('[data-photo-file]');
  if (!input) return;
  var box = input.closest('[data-csrf]'), msg = box.querySelector('[data-photo-msg]');
  input.addEventListener('change', function () {
    var file = input.files[0];
    if (!file) return;
    if (file.size > 262144) { msg.textContent = 'The photo must be at most 256 KiB.'; return; }
    var reader = new FileReader();
    reader.onload = function () {
      var bytes = new Uint8Array(reader.result), s = '';
      for (var i = 0; i < bytes.length; i += 8192) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
      fetch('/ui/me/photo', { method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-CSRF-Token': box.getAttribute('data-csrf') },
        body: new URLSearchParams({ data: btoa(s) }) })
        .then(function (r) { return r.json().catch(function () { return {}; }).then(function (j) { if (!r.ok) throw new Error(j.error || 'The request failed.'); location.reload(); }); })
        .catch(function (e) { msg.textContent = e.message; });
    };
    reader.readAsArrayBuffer(file);
  });
})();
