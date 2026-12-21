(function () {
  'use strict';

  var loadedSettings = null;

  function addNotification(message, type) {
    var container = document.getElementById('speed-notifications');
    if (!container) return;

    var el = document.createElement('div');
    el.className = 'alert-message ' + (type || 'notice');
    var p = document.createElement('p');
    p.textContent = message;
    el.appendChild(p);
    container.innerHTML = '';
    container.appendChild(el);

    window.setTimeout(function () {
      if (el.parentNode === container) {
        container.removeChild(el);
      }
    }, type === 'error' ? 6000 : 2500);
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
    document.getElementById('field-threads').value = settings.threads || '4';
    document.getElementById('field-tries').value = settings.tries || '1';
    document.getElementById('field-shuffle').checked = settings.shuffle !== '0';
    document.getElementById('field-serial_speedtest').checked = settings.serial_speedtest !== '0';
    document.getElementById('field-fronting').checked = settings.fronting === '1';
    document.getElementById('field-fronting_timeout').value = settings.fronting_timeout || '1';
    document.getElementById('field-download_speed').value = settings.download_speed || '50';
    document.getElementById('field-download_size').value = settings.download_size ?? '0';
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
      threads: document.getElementById('field-threads').value.trim(),
      tries: document.getElementById('field-tries').value.trim(),
      shuffle: document.getElementById('field-shuffle').checked ? '1' : '0',
      serial_speedtest: document.getElementById('field-serial_speedtest').checked ? '1' : '0',
      fronting: document.getElementById('field-fronting').checked ? '1' : '0',
      fronting_timeout: document.getElementById('field-fronting_timeout').value.trim(),
      download_speed: document.getElementById('field-download_speed').value.trim(),
      download_size: document.getElementById('field-download_size').value.trim() || '0',
      download_time: document.getElementById('field-download_time').value.trim(),
      download_latency: document.getElementById('field-download_latency').value.trim(),
      upload: document.getElementById('field-upload').checked ? '1' : '0',
      upload_speed: document.getElementById('field-upload_speed').value.trim(),
      upload_time: document.getElementById('field-upload_time').value.trim(),
      upload_latency: document.getElementById('field-upload_latency').value.trim()
    };
  }

  function loadSettings() {
    return fetch('/api/cfscanner/settings').then(function (res) {
      if (!res.ok) throw new Error('Failed to load speed test settings (' + res.status + ')');
      return res.json();
    }).then(populateForm).catch(function (err) {
      addNotification('Unable to load settings: ' + err.message, 'error');
    });
  }

  function handleSave(event) {
    event.preventDefault();
    var saveBtn = document.getElementById('speed-save');
    saveBtn.disabled = true;

    fetch('/api/cfscanner/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(readForm())
    }).then(function (res) {
      return res.json().then(function (body) {
        if (!res.ok || !body.ok) {
          throw new Error((body && body.message) || 'Failed to save speed test settings');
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
    document.getElementById('field-fronting').addEventListener('change', updateConditionalFields);
    document.getElementById('field-upload').addEventListener('change', updateConditionalFields);
    document.getElementById('speed-form').addEventListener('submit', handleSave);
    document.getElementById('speed-reset').addEventListener('click', function () {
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
