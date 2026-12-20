(function () {
  'use strict';

  var loadedSettings = null;

  function addNotification(message, type) {
    var container = document.getElementById('profile-notifications');
    if (!container) return;

    var el = document.createElement('div');
    el.className = 'alert-message ' + (type || 'notice');
    var p = document.createElement('p');
    p.textContent = message;
    el.appendChild(p);
    container.innerHTML = '';
    container.appendChild(el);
  }

  function populateForm(settings) {
    loadedSettings = settings;
    document.getElementById('field-enabled').checked = settings.enabled === '1';
    document.getElementById('field-protocol').value = settings.protocol || 'vmess';
    document.getElementById('field-uuid').value = settings.uuid || '';
    document.getElementById('field-host').value = settings.host || '';
    document.getElementById('field-port').value = settings.port || '443';
    document.getElementById('field-path').value = settings.path || '/api01';
  }

  function readForm() {
    return {
      enabled: document.getElementById('field-enabled').checked ? '1' : '0',
      protocol: document.getElementById('field-protocol').value,
      uuid: document.getElementById('field-uuid').value.trim(),
      host: document.getElementById('field-host').value.trim(),
      port: document.getElementById('field-port').value.trim(),
      path: document.getElementById('field-path').value.trim()
    };
  }

  function loadSettings() {
    return fetch('/api/cfscanner/settings').then(function (res) {
      if (!res.ok) throw new Error('Failed to load profile (' + res.status + ')');
      return res.json();
    }).then(populateForm).catch(function (err) {
      addNotification('Unable to load profile: ' + err.message, 'error');
    });
  }

  function handleSave(event) {
    event.preventDefault();
    var saveBtn = document.getElementById('profile-save');
    saveBtn.disabled = true;

    fetch('/api/cfscanner/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(readForm())
    }).then(function (res) {
      return res.json().then(function (body) {
        if (!res.ok || !body.ok) {
          throw new Error((body && body.message) || 'Failed to save profile');
        }
        return body;
      });
    }).then(function (body) {
      populateForm(body.settings);
      addNotification(body.message || 'Profile saved', 'success');
    }).catch(function (err) {
      addNotification('Unable to save profile: ' + err.message, 'error');
    }).finally(function () {
      saveBtn.disabled = false;
    });
  }

  function init() {
    document.getElementById('profile-form').addEventListener('submit', handleSave);
    document.getElementById('profile-reset').addEventListener('click', function () {
      if (loadedSettings) {
        populateForm(loadedSettings);
        addNotification('Form reset to saved profile', 'notice');
      }
    });
    loadSettings();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
