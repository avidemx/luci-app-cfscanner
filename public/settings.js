(function () {
  'use strict';

  var loadedSettings = null;

  function addNotification(message, type) {
    var container = document.getElementById('settings-notifications');
    if (!container) return;

    var el = document.createElement('div');
    el.className = 'alert-message ' + (type || 'notice');
    var p = document.createElement('p');
    p.textContent = message;
    el.appendChild(p);
    container.innerHTML = '';
    container.appendChild(el);
  }

  function updateConditionalFields() {
    var frontingChecked = document.getElementById('field-fronting').checked;
    var uploadChecked = document.getElementById('field-upload').checked;

    document.getElementById('row-fronting-timeout').classList.toggle('hidden', !frontingChecked);
    document.getElementById('row-upload-speed').classList.toggle('hidden', !uploadChecked);
    document.getElementById('row-upload-time').classList.toggle('hidden', !uploadChecked);
    document.getElementById('row-upload-latency').classList.toggle('hidden', !uploadChecked);
  }

  function populateForm(settings) {
    loadedSettings = settings;
    document.getElementById('field-enabled').checked = settings.enabled === '1';
    document.getElementById('field-protocol').value = settings.protocol || 'vmess';
    document.getElementById('field-uuid').value = settings.uuid || '';
    document.getElementById('field-host').value = settings.host || '';
    document.getElementById('field-port').value = settings.port || '443';
    document.getElementById('field-path').value = settings.path || '/api01';
    document.getElementById('field-subnets').value = settings.subnets || '/usr/share/cfscanner/cf.local.iplist';
    document.getElementById('field-threads').value = settings.threads || '4';
    document.getElementById('field-tries').value = settings.tries || '1';
    document.getElementById('field-fronting').checked = settings.fronting === '1';
    document.getElementById('field-fronting_timeout').value = settings.fronting_timeout || '1';
    document.getElementById('field-download_speed').value = settings.download_speed || '50';
    document.getElementById('field-download_time').value = settings.download_time || '2';
    document.getElementById('field-download_latency').value = settings.download_latency || '3';
    document.getElementById('field-upload').checked = settings.upload === '1';
    document.getElementById('field-upload_speed').value = settings.upload_speed || '50';
    document.getElementById('field-upload_time').value = settings.upload_time || '2';
    document.getElementById('field-upload_latency').value = settings.upload_latency || '3';
    updateConditionalFields();
  }

  function readForm() {
    return {
      enabled: document.getElementById('field-enabled').checked ? '1' : '0',
      protocol: document.getElementById('field-protocol').value,
      uuid: document.getElementById('field-uuid').value.trim(),
      host: document.getElementById('field-host').value.trim(),
      port: document.getElementById('field-port').value.trim(),
      path: document.getElementById('field-path').value.trim(),
      subnets: document.getElementById('field-subnets').value.trim(),
      threads: document.getElementById('field-threads').value.trim(),
      tries: document.getElementById('field-tries').value.trim(),
      fronting: document.getElementById('field-fronting').checked ? '1' : '0',
      fronting_timeout: document.getElementById('field-fronting_timeout').value.trim(),
      download_speed: document.getElementById('field-download_speed').value.trim(),
      download_time: document.getElementById('field-download_time').value.trim(),
      download_latency: document.getElementById('field-download_latency').value.trim(),
      upload: document.getElementById('field-upload').checked ? '1' : '0',
      upload_speed: document.getElementById('field-upload_speed').value.trim(),
      upload_time: document.getElementById('field-upload_time').value.trim(),
      upload_latency: document.getElementById('field-upload_latency').value.trim()
    };
  }

  function setupTabs() {
    var buttons = document.querySelectorAll('.cbi-tabmenu button[data-tab]');
    var panels = document.querySelectorAll('.cbi-tabcontainer[data-tab-panel]');

    buttons.forEach(function (button) {
      button.addEventListener('click', function () {
        var target = button.getAttribute('data-tab');
        buttons.forEach(function (btn) {
          btn.classList.toggle('active', btn === button);
        });
        panels.forEach(function (panel) {
          panel.classList.toggle('active', panel.getAttribute('data-tab-panel') === target);
        });
      });
    });
  }

  function loadSettings() {
    return fetch('/api/cfscanner/settings').then(function (res) {
      if (!res.ok) throw new Error('Failed to load settings (' + res.status + ')');
      return res.json();
    }).then(populateForm).catch(function (err) {
      addNotification('Unable to load settings: ' + err.message, 'error');
    });
  }

  function handleSave(event) {
    event.preventDefault();
    var saveBtn = document.getElementById('settings-save');
    saveBtn.disabled = true;

    fetch('/api/cfscanner/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(readForm())
    }).then(function (res) {
      return res.json().then(function (body) {
        if (!res.ok || !body.ok) {
          throw new Error((body && body.message) || 'Failed to save settings');
        }
        return body;
      });
    }).then(function (body) {
      populateForm(body.settings);
      addNotification(body.message || 'Settings saved', 'success');
    }).catch(function (err) {
      addNotification('Unable to save settings: ' + err.message, 'error');
    }).finally(function () {
      saveBtn.disabled = false;
    });
  }

  function init() {
    setupTabs();
    document.getElementById('field-fronting').addEventListener('change', updateConditionalFields);
    document.getElementById('field-upload').addEventListener('change', updateConditionalFields);
    document.getElementById('settings-form').addEventListener('submit', handleSave);
    document.getElementById('settings-reset').addEventListener('click', function () {
      if (loadedSettings) {
        populateForm(loadedSettings);
        addNotification('Form reset to saved configuration', 'notice');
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
