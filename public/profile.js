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

  var xrayBusy = false;

  function setText(id, value) {
    var el = document.getElementById(id);
    if (el) el.textContent = value;
  }

  function setXrayButtonsDisabled(disabled) {
    var checkBtn = document.getElementById('xray-check-btn');
    var updateBtn = document.getElementById('xray-update-btn');
    if (checkBtn) checkBtn.disabled = disabled;
    if (updateBtn) updateBtn.disabled = disabled;
  }

  function renderXrayStatus(data, checkedLatest) {
    var installed = Boolean(data && data.installed);
    setText('xray-installed-version', installed ? data.installed_version : 'Not installed');
    if (data && data.latest_version) {
      setText('xray-latest-version', data.latest_version);
    } else if (checkedLatest) {
      setText('xray-latest-version', 'Unavailable');
    } else {
      setText('xray-latest-version', 'Not checked yet');
    }
    setText('xray-status-message', (data && data.message) || 'Unknown status');
    setText('xray-arch-asset', (data && data.arch_asset) || 'Unsupported');
    setText('xray-binary-path', (data && data.binary_path) || '-');

    var updateBtn = document.getElementById('xray-update-btn');
    if (updateBtn && !xrayBusy) {
      if (data && data.arch_asset) {
        updateBtn.disabled = false;
        updateBtn.textContent = installed ? 'Update Xray' : 'Install Xray';
      } else {
        updateBtn.disabled = true;
        updateBtn.textContent = 'Install / Update Xray';
      }
    }
  }

  function loadXrayStatus(checkLatest, showNotice) {
    if (xrayBusy) return Promise.resolve();
    xrayBusy = true;
    setXrayButtonsDisabled(true);
    if (checkLatest) {
      setText('xray-status-message', 'Checking official XTLS/Xray-core release...');
    }

    var url = checkLatest ? '/api/cfscanner/xray/status?check=1' : '/api/cfscanner/xray/status';
    return fetch(url).then(function (res) {
      if (!res.ok) throw new Error('Failed to check Xray status (' + res.status + ')');
      return res.json();
    }).then(function (data) {
      xrayBusy = false;
      renderXrayStatus(data, checkLatest);
      if (showNotice) {
        var failed = checkLatest && !data.latest_version;
        var type = failed ? 'error' : (data.update_available ? 'notice' : 'success');
        addNotification(data.message || 'Xray status refreshed', type);
      }
    }).catch(function (err) {
      xrayBusy = false;
      setText('xray-status-message', 'Unable to check Xray status: ' + err.message);
      if (showNotice) {
        addNotification('Unable to check Xray status: ' + err.message, 'error');
      }
    }).finally(function () {
      xrayBusy = false;
      var checkBtn = document.getElementById('xray-check-btn');
      if (checkBtn) checkBtn.disabled = false;
    });
  }

  function handleXrayUpdate() {
    if (xrayBusy) return;
    xrayBusy = true;
    setXrayButtonsDisabled(true);
    var updateBtn = document.getElementById('xray-update-btn');
    var originalLabel = updateBtn ? updateBtn.textContent : 'Install / Update Xray';
    if (updateBtn) updateBtn.textContent = 'Downloading...';
    setText('xray-status-message', 'Downloading and installing official Xray-core release...');

    fetch('/api/cfscanner/xray/update', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' }
    }).then(function (res) {
      return res.json().then(function (body) {
        if (!res.ok || !body.ok) {
          throw new Error((body && body.message) || 'Failed to update Xray-core');
        }
        return body;
      });
    }).then(function (body) {
      addNotification(body.message || 'Xray-core updated successfully', 'success');
      xrayBusy = false;
      renderXrayStatus({
        installed: Boolean(body.installed_version),
        installed_version: body.installed_version || '',
        latest_version: body.latest_version || '',
        update_available: false,
        arch_asset: document.getElementById('xray-arch-asset').textContent,
        binary_path: body.binary_path || '',
        message: body.message || 'Xray-core is up to date'
      }, true);
    }).catch(function (err) {
      addNotification('Unable to update Xray-core: ' + err.message, 'error');
      setText('xray-status-message', 'Update failed: ' + err.message);
      if (updateBtn) updateBtn.textContent = originalLabel;
    }).finally(function () {
      xrayBusy = false;
      var checkBtn = document.getElementById('xray-check-btn');
      if (checkBtn) checkBtn.disabled = false;
      if (updateBtn && document.getElementById('xray-arch-asset').textContent !== 'Unsupported') {
        updateBtn.disabled = false;
      }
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
    document.getElementById('xray-check-btn').addEventListener('click', function () {
      loadXrayStatus(true, true);
    });
    document.getElementById('xray-update-btn').addEventListener('click', handleXrayUpdate);
    loadSettings();
    loadXrayStatus(false, false);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
