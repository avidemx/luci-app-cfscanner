(function () {
  'use strict';

  var state = {
    activeProfileId: '',
    profiles: [],
    editingProfileId: '',
    busy: false,
    xrayBusy: false
  };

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

    window.setTimeout(function () {
      if (el.parentNode === container) {
        container.removeChild(el);
      }
    }, type === 'error' ? 6000 : 2500);
  }

  function isIpLiteral(value) {
    return /^(\d{1,3}\.){3}\d{1,3}$|:/.test(String(value || '').trim());
  }

  function decodeBase64Utf8(encoded) {
    var cleaned = String(encoded || '').trim().replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
    while (cleaned.length % 4 !== 0) cleaned += '=';
    var binary = atob(cleaned);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder('utf-8').decode(bytes);
  }

  function normalizeLinkPath(network, rawPath) {
    var trimmed = String(rawPath || '').trim();
    if (network === 'grpc') return trimmed.replace(/^\/+/, '');
    if (!trimmed) return '/';
    return trimmed.charAt(0) === '/' ? trimmed : '/' + trimmed;
  }

  function normalizeLinkNetwork(raw, fallback) {
    var val = String(raw || '').trim().toLowerCase();
    if (!val) return { ok: true, value: fallback };
    if (val === 'ws' || val === 'websocket') return { ok: true, value: 'ws' };
    if (val === 'grpc') return { ok: true, value: 'grpc' };
    if (val === 'httpupgrade') return { ok: true, value: 'httpupgrade' };
    return { ok: false, message: 'Unsupported transport "' + val + '". Supported: ws, grpc, httpupgrade.' };
  }

  function normalizeLinkSecurity(raw, fallback) {
    var val = String(raw || '').trim().toLowerCase();
    if (!val) return { ok: true, value: fallback };
    if (val === 'tls') return { ok: true, value: 'tls' };
    if (val === 'none') return { ok: true, value: 'none' };
    return { ok: false, message: 'Unsupported security "' + val + '". Supported: tls, none.' };
  }

  function parseProtocolLink(rawInput) {
    var raw = String(rawInput || '').trim();
    if (!raw) {
      return { ok: false, message: 'Paste a vmess://, vless://, or trojan:// link first.' };
    }
    var lower = raw.toLowerCase();
    if (lower.indexOf('vmess://') === 0) {
      var payload = raw.slice('vmess://'.length).trim();
      if (!payload) return { ok: false, message: 'VMess link is empty.' };
      var obj;
      try {
        obj = JSON.parse(decodeBase64Utf8(payload));
      } catch (_e) {
        return { ok: false, message: 'Invalid VMess base64 JSON payload.' };
      }
      if (!obj || typeof obj !== 'object') {
        return { ok: false, message: 'Invalid VMess link configuration.' };
      }
      var vNet = normalizeLinkNetwork(obj.net, 'ws');
      if (!vNet.ok) return vNet;
      var vSec = normalizeLinkSecurity(obj.tls, 'none');
      if (!vSec.ok) return vSec;

      var add = String(obj.add || '').trim();
      var rawHost = String(obj.host || '').trim();
      var rawSni = String(obj.sni || '').trim();
      var uuid = String(obj.id || '').trim();
      var port = String(obj.port || '').trim() || (vSec.value === 'tls' ? '443' : '80');
      var host = rawHost || rawSni || add;
      var sni = rawSni;
      if (!sni && vSec.value === 'tls' && add && !isIpLiteral(add) && add !== host) {
        sni = add;
      }
      var path = normalizeLinkPath(vNet.value, obj.path || '');
      var name = String(obj.ps || '').trim() || ('VMESS ' + (host || add) + ':' + port);
      return {
        ok: true,
        data: {
          name: name.slice(0, 64),
          protocol: 'vmess',
          network: vNet.value,
          security: vSec.value,
          uuid: uuid,
          host: host,
          sni: sni,
          port: port,
          path: path
        }
      };
    }

    if (lower.indexOf('vless://') === 0 || lower.indexOf('trojan://') === 0) {
      var protocol = lower.indexOf('trojan://') === 0 ? 'trojan' : 'vless';
      var parsedUrl;
      try {
        parsedUrl = new URL(raw);
      } catch (_e) {
        return { ok: false, message: 'Invalid ' + protocol.toUpperCase() + ' share link URL.' };
      }
      var uUuid = decodeURIComponent(parsedUrl.username || '').trim();
      var uAddr = parsedUrl.hostname.replace(/^\[|\]$/g, '').trim();
      var defSec = protocol === 'trojan' ? 'tls' : 'none';
      var uSec = normalizeLinkSecurity(parsedUrl.searchParams.get('security'), defSec);
      if (!uSec.ok) return uSec;
      var uNet = normalizeLinkNetwork(parsedUrl.searchParams.get('type') || parsedUrl.searchParams.get('net'), 'ws');
      if (!uNet.ok) return uNet;

      var uPort = parsedUrl.port.trim() || (uSec.value === 'tls' ? '443' : '80');
      var qHost = (parsedUrl.searchParams.get('host') || '').trim();
      var qSni = (parsedUrl.searchParams.get('sni') || parsedUrl.searchParams.get('peer') || '').trim();
      var uHost = qHost || qSni || uAddr;
      var uSni = qSni;
      if (!uSni && uSec.value === 'tls' && uAddr && !isIpLiteral(uAddr) && uAddr !== uHost) {
        uSni = uAddr;
      }
      var rawPathParam = uNet.value === 'grpc'
        ? (parsedUrl.searchParams.get('serviceName') || parsedUrl.searchParams.get('path') || '')
        : (parsedUrl.searchParams.get('path') || '');
      var uPath = normalizeLinkPath(uNet.value, rawPathParam);
      var remark = '';
      if (parsedUrl.hash && parsedUrl.hash.length > 1) {
        try {
          remark = decodeURIComponent(parsedUrl.hash.slice(1)).trim();
        } catch (_e) {
          remark = parsedUrl.hash.slice(1).trim();
        }
      }
      var uName = remark || (protocol.toUpperCase() + ' ' + (uHost || uAddr) + ':' + uPort);
      return {
        ok: true,
        data: {
          name: uName.slice(0, 64),
          protocol: protocol,
          network: uNet.value,
          security: uSec.value,
          uuid: uUuid,
          host: uHost,
          sni: uSni,
          port: uPort,
          path: uPath
        }
      };
    }

    return { ok: false, message: 'Unsupported link scheme. Use a vmess://, vless://, or trojan:// link.' };
  }

  function populateForm(profile) {
    var isEdit = Boolean(profile && profile.id);
    state.editingProfileId = isEdit ? profile.id : '';

    document.getElementById('field-profile-id').value = state.editingProfileId;
    document.getElementById('field-profile-name').value = profile ? (profile.name || '') : '';
    document.getElementById('field-protocol').value = (profile && profile.protocol) || 'vmess';
    document.getElementById('field-network').value = (profile && profile.network) || 'ws';
    document.getElementById('field-security').value = (profile && profile.security) || 'tls';
    document.getElementById('field-uuid').value = (profile && profile.uuid) || '';
    document.getElementById('field-host').value = (profile && profile.host) || '';
    document.getElementById('field-sni').value = (profile && profile.sni) || '';
    document.getElementById('field-port').value = (profile && profile.port) || '443';
    document.getElementById('field-path').value = (profile && typeof profile.path === 'string') ? profile.path : '/api01';

    var heading = document.getElementById('profile-form-heading');
    if (heading) {
      heading.textContent = isEdit ? ('Edit Profile: ' + (profile.name || '')) : 'Add Profile';
    }

    var cancelBtn = document.getElementById('profile-cancel');
    if (cancelBtn) {
      cancelBtn.classList.toggle('hidden', !isEdit);
    }

    var saveBtn = document.getElementById('profile-save');
    if (saveBtn) {
      saveBtn.textContent = isEdit ? 'Update Profile' : 'Save Profile';
    }
  }

  function startNewProfile() {
    var linkEl = document.getElementById('field-profile-link');
    if (linkEl) linkEl.value = '';
    populateForm({
      id: '',
      name: '',
      protocol: 'vmess',
      network: 'ws',
      security: 'tls',
      uuid: '',
      host: '',
      sni: '',
      port: '443',
      path: '/api01'
    });
    var nameInput = document.getElementById('field-profile-name');
    if (nameInput) nameInput.focus();
  }

  function readForm() {
    return {
      id: document.getElementById('field-profile-id').value.trim(),
      name: document.getElementById('field-profile-name').value.trim(),
      protocol: document.getElementById('field-protocol').value,
      network: document.getElementById('field-network').value,
      security: document.getElementById('field-security').value,
      uuid: document.getElementById('field-uuid').value.trim(),
      host: document.getElementById('field-host').value.trim(),
      sni: document.getElementById('field-sni').value.trim(),
      port: document.getElementById('field-port').value.trim(),
      path: document.getElementById('field-path').value.trim()
    };
  }

  function renderProfileSelector() {
    var select = document.getElementById('active-profile-select');
    var summary = document.getElementById('active-profile-summary');
    if (!select) return;

    select.innerHTML = '';
    if (state.profiles.length === 0) {
      var emptyOpt = document.createElement('option');
      emptyOpt.value = '';
      emptyOpt.textContent = 'No saved profiles yet';
      select.appendChild(emptyOpt);
      select.disabled = true;
      if (summary) summary.textContent = 'Add a profile below to get started.';
      return;
    }

    select.disabled = state.busy;
    var placeholder = document.createElement('option');
    placeholder.value = '';
    placeholder.textContent = '-- Select a profile --';
    select.appendChild(placeholder);

    var activeProfile = null;
    state.profiles.forEach(function (prof) {
      var opt = document.createElement('option');
      opt.value = prof.id;
      var net = String(prof.network || 'ws').toUpperCase();
      var sec = prof.security === 'none' ? '' : '+TLS';
      opt.textContent = prof.name + ' (' + prof.protocol.toUpperCase() + ' ' + net + sec + ' - ' + prof.host + ')';
      if (prof.id === state.activeProfileId) {
        opt.selected = true;
        activeProfile = prof;
      }
      select.appendChild(opt);
    });

    if (summary) {
      if (activeProfile) {
        var aNet = String(activeProfile.network || 'ws').toUpperCase();
        var aSec = activeProfile.security === 'none' ? 'Plain' : 'TLS';
        var aSni = activeProfile.sni && activeProfile.sni !== activeProfile.host ? (' (SNI: ' + activeProfile.sni + ')') : '';
        summary.textContent = 'Active endpoint: ' + activeProfile.protocol.toUpperCase() + ' / ' + aNet + ' ' + aSec + ' -> ' + activeProfile.host + ':' + activeProfile.port + (activeProfile.path || '') + aSni;
      } else {
        summary.textContent = 'Select a profile to apply it to the scanner.';
      }
    }
  }

  function renderProfilesTable() {
    var wrap = document.getElementById('saved-profiles-table-wrap');
    if (!wrap) return;

    wrap.innerHTML = '';
    if (state.profiles.length === 0) {
      var empty = document.createElement('div');
      empty.className = 'results-empty';
      empty.textContent = 'No saved profiles yet. Fill out the form below and click Save Profile.';
      wrap.appendChild(empty);
      return;
    }

    var table = document.createElement('div');
    table.className = 'table';

    var header = document.createElement('div');
    header.className = 'tr table-titles';
    ['Name', 'Protocol', 'Host / SNI', 'Port', 'Path', 'Actions'].forEach(function (label) {
      var th = document.createElement('div');
      th.className = 'th';
      th.textContent = label;
      header.appendChild(th);
    });
    table.appendChild(header);

    state.profiles.forEach(function (prof) {
      var isActive = prof.id === state.activeProfileId;
      var row = document.createElement('div');
      row.className = 'tr';

      var nameCell = document.createElement('div');
      nameCell.className = 'td';
      var nameText = document.createElement('strong');
      nameText.textContent = prof.name;
      nameCell.appendChild(nameText);
      if (isActive) {
        var badge = document.createElement('span');
        badge.className = 'profile-badge';
        badge.textContent = 'Active';
        nameCell.appendChild(badge);
      }
      row.appendChild(nameCell);

      var protoCell = document.createElement('div');
      protoCell.className = 'td';
      var pNet = String(prof.network || 'ws').toUpperCase();
      var pSec = prof.security === 'none' ? '' : '+TLS';
      protoCell.textContent = String(prof.protocol || 'vmess').toUpperCase() + ' · ' + pNet + pSec;
      row.appendChild(protoCell);

      var hostCell = document.createElement('div');
      hostCell.className = 'td mono';
      hostCell.textContent = prof.sni && prof.sni !== prof.host ? (prof.host + ' (SNI: ' + prof.sni + ')') : prof.host;
      row.appendChild(hostCell);

      var portCell = document.createElement('div');
      portCell.className = 'td';
      portCell.textContent = prof.port;
      row.appendChild(portCell);

      var pathCell = document.createElement('div');
      pathCell.className = 'td mono';
      pathCell.textContent = prof.path || '-';
      row.appendChild(pathCell);

      var actionsCell = document.createElement('div');
      actionsCell.className = 'td';
      var actionsWrap = document.createElement('div');
      actionsWrap.className = 'profile-row-actions';

      var useBtn = document.createElement('button');
      useBtn.type = 'button';
      useBtn.className = 'cbi-button' + (isActive ? ' cbi-button-apply' : '');
      useBtn.textContent = isActive ? 'Selected' : 'Use';
      useBtn.disabled = state.busy || isActive;
      useBtn.setAttribute('aria-label', 'Use ' + prof.name);
      useBtn.addEventListener('click', function () {
        selectProfile(prof.id);
      });
      actionsWrap.appendChild(useBtn);

      var editBtn = document.createElement('button');
      editBtn.type = 'button';
      editBtn.className = 'cbi-button';
      editBtn.textContent = 'Edit';
      editBtn.disabled = state.busy;
      editBtn.setAttribute('aria-label', 'Edit ' + prof.name);
      editBtn.addEventListener('click', function () {
        populateForm(prof);
        var nameEl = document.getElementById('field-profile-name');
        if (nameEl) nameEl.focus();
      });
      actionsWrap.appendChild(editBtn);

      var deleteBtn = document.createElement('button');
      deleteBtn.type = 'button';
      deleteBtn.className = 'cbi-button cbi-button-danger';
      deleteBtn.textContent = 'Delete';
      deleteBtn.disabled = state.busy;
      deleteBtn.setAttribute('aria-label', 'Delete ' + prof.name);
      deleteBtn.addEventListener('click', function () {
        deleteProfile(prof.id);
      });
      actionsWrap.appendChild(deleteBtn);

      actionsCell.appendChild(actionsWrap);
      row.appendChild(actionsCell);
      table.appendChild(row);
    });

    wrap.appendChild(table);
  }

  function applyProfileList(data) {
    state.activeProfileId = (data && data.activeProfileId) || '';
    state.profiles = Array.isArray(data && data.profiles) ? data.profiles : [];
    renderProfileSelector();
    renderProfilesTable();
  }

  function loadProfiles() {
    return fetch('/api/cfscanner/profiles').then(function (res) {
      if (!res.ok) throw new Error('Failed to load profiles (' + res.status + ')');
      return res.json();
    }).then(function (data) {
      applyProfileList(data);
      if (state.editingProfileId) {
        var editing = state.profiles.find(function (p) { return p.id === state.editingProfileId; });
        if (!editing) {
          startNewProfile();
        }
      }
    }).catch(function (err) {
      addNotification('Unable to load saved profiles: ' + err.message, 'error');
    });
  }

  function selectProfile(id) {
    if (!id || state.busy) return;
    state.busy = true;
    renderProfileSelector();
    renderProfilesTable();

    fetch('/api/cfscanner/profiles/select', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: id })
    }).then(function (res) {
      return res.json().then(function (body) {
        if (!res.ok || !body.ok) {
          throw new Error((body && body.message) || 'Failed to switch active profile');
        }
        return body;
      });
    }).then(function (body) {
      applyProfileList(body);
      addNotification(body.message || 'Active profile updated', 'success');
    }).catch(function (err) {
      addNotification('Unable to switch profile: ' + err.message, 'error');
    }).finally(function () {
      state.busy = false;
      renderProfileSelector();
      renderProfilesTable();
    });
  }

  function deleteProfile(id) {
    if (!id || state.busy) return;
    state.busy = true;
    renderProfileSelector();
    renderProfilesTable();

    fetch('/api/cfscanner/profiles/' + encodeURIComponent(id), {
      method: 'DELETE'
    }).then(function (res) {
      return res.json().then(function (body) {
        if (!res.ok || !body.ok) {
          throw new Error((body && body.message) || 'Failed to delete profile');
        }
        return body;
      });
    }).then(function (body) {
      if (state.editingProfileId === id) {
        startNewProfile();
      }
      applyProfileList(body);
      addNotification(body.message || 'Profile deleted', 'success');
    }).catch(function (err) {
      addNotification('Unable to delete profile: ' + err.message, 'error');
    }).finally(function () {
      state.busy = false;
      renderProfileSelector();
      renderProfilesTable();
    });
  }

  function handleSave(event) {
    event.preventDefault();
    if (state.busy) return;
    state.busy = true;
    var saveBtn = document.getElementById('profile-save');
    if (saveBtn) saveBtn.disabled = true;

    var payload = readForm();
    var wasEditing = Boolean(payload.id);
    payload.activate = !wasEditing;

    fetch('/api/cfscanner/profiles', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    }).then(function (res) {
      return res.json().then(function (body) {
        if (!res.ok || !body.ok) {
          throw new Error((body && body.message) || 'Failed to save profile');
        }
        return body;
      });
    }).then(function (body) {
      applyProfileList(body);
      startNewProfile();
      addNotification(body.message || (wasEditing ? 'Profile updated' : 'Profile saved'), 'success');
    }).catch(function (err) {
      addNotification('Unable to save profile: ' + err.message, 'error');
    }).finally(function () {
      state.busy = false;
      if (saveBtn) saveBtn.disabled = false;
      renderProfileSelector();
      renderProfilesTable();
    });
  }

  function handleReset() {
    if (state.editingProfileId) {
      var target = state.profiles.find(function (p) { return p.id === state.editingProfileId; });
      if (target) {
        populateForm(target);
        addNotification('Form restored to saved profile values', 'notice');
        return;
      }
    }
    startNewProfile();
    addNotification('Form cleared', 'notice');
  }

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
    if (updateBtn && !state.xrayBusy) {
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
    if (state.xrayBusy) return Promise.resolve();
    state.xrayBusy = true;
    setXrayButtonsDisabled(true);
    if (checkLatest) {
      setText('xray-status-message', 'Checking official XTLS/Xray-core release...');
    }

    var url = checkLatest ? '/api/cfscanner/xray/status?check=1' : '/api/cfscanner/xray/status';
    return fetch(url).then(function (res) {
      if (!res.ok) throw new Error('Failed to check Xray status (' + res.status + ')');
      return res.json();
    }).then(function (data) {
      state.xrayBusy = false;
      renderXrayStatus(data, checkLatest);
      if (showNotice) {
        var failed = checkLatest && !data.latest_version;
        var type = failed ? 'error' : (data.update_available ? 'notice' : 'success');
        addNotification(data.message || 'Xray status refreshed', type);
      }
    }).catch(function (err) {
      state.xrayBusy = false;
      setText('xray-status-message', 'Unable to check Xray status: ' + err.message);
      if (showNotice) {
        addNotification('Unable to check Xray status: ' + err.message, 'error');
      }
    }).finally(function () {
      state.xrayBusy = false;
      var checkBtn = document.getElementById('xray-check-btn');
      if (checkBtn) checkBtn.disabled = false;
    });
  }

  function handleXrayUpdate() {
    if (state.xrayBusy) return;
    state.xrayBusy = true;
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
      state.xrayBusy = false;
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
      state.xrayBusy = false;
      var checkBtn = document.getElementById('xray-check-btn');
      if (checkBtn) checkBtn.disabled = false;
      if (updateBtn && document.getElementById('xray-arch-asset').textContent !== 'Unsupported') {
        updateBtn.disabled = false;
      }
    });
  }

  function handleImportLink() {
    var linkEl = document.getElementById('field-profile-link');
    var raw = linkEl ? linkEl.value : '';
    var parsed = parseProtocolLink(raw);
    if (!parsed.ok) {
      addNotification(parsed.message, 'error');
      return;
    }
    var keepId = state.editingProfileId;
    populateForm({
      id: keepId,
      name: parsed.data.name,
      protocol: parsed.data.protocol,
      network: parsed.data.network,
      security: parsed.data.security,
      uuid: parsed.data.uuid,
      host: parsed.data.host,
      sni: parsed.data.sni,
      port: parsed.data.port,
      path: parsed.data.path
    });
    if (linkEl) linkEl.value = '';
    addNotification('Link imported into form. Review settings and click Save Profile.', 'success');
  }

  function init() {
    document.getElementById('profile-form').addEventListener('submit', handleSave);
    document.getElementById('profile-reset').addEventListener('click', handleReset);
    document.getElementById('profile-cancel').addEventListener('click', startNewProfile);
    document.getElementById('profile-new-btn').addEventListener('click', startNewProfile);
    document.getElementById('profile-import-btn').addEventListener('click', handleImportLink);
    document.getElementById('active-profile-select').addEventListener('change', function (e) {
      if (e.target.value) {
        selectProfile(e.target.value);
      }
    });
    document.getElementById('xray-check-btn').addEventListener('click', function () {
      loadXrayStatus(true, true);
    });
    document.getElementById('xray-update-btn').addEventListener('click', handleXrayUpdate);

    startNewProfile();
    loadProfiles();
    loadXrayStatus(false, false);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
