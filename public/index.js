(function () {
  'use strict';

  var state = {
    busy: false,
    logBusy: false,
    liveBusy: false,
    liveTimer: null,
    logsInitialized: false,
    profileBusy: false
  };

  function stripAnsi(text) {
    return String(text || '')
      .replace(/\x1b\[[0-9;]*[A-Za-z]/g, '')
      .replace(/\x1b/g, '')
      .replace(/\r/g, '');
  }

  function renderResultsTable(container, content) {
    if (!container) return;
    var lines = String(content || '')
      .split(/\r?\n/)
      .map(function (line) { return line.trim(); })
      .filter(Boolean);

    if (lines.length === 0) {
      container.innerHTML = '';
      var empty = document.createElement('div');
      empty.className = 'results-empty';
      empty.textContent = 'No completed scan result yet.';
      container.appendChild(empty);
      return;
    }

    var table = document.createElement('div');
    table.className = 'table';

    var header = document.createElement('div');
    header.className = 'tr table-titles';
    ['IP Address', 'Download (KB/s)', 'Upload (KB/s)', 'Latency (ms)'].forEach(function (label) {
      var th = document.createElement('div');
      th.className = 'th';
      th.textContent = label;
      header.appendChild(th);
    });
    table.appendChild(header);

    lines.forEach(function (line) {
      var parts = line.split(/\s+/);
      var latency = parts[0] || '-';
      var ip = parts[1] || '-';
      var dl = parts[2] || '-';
      var ul = parts[3] || '-';

      var row = document.createElement('div');
      row.className = 'tr';

      [ip, dl, ul, latency].forEach(function (val, idx) {
        var td = document.createElement('div');
        td.className = 'td' + (idx === 0 ? ' mono' : '');
        td.textContent = val;
        row.appendChild(td);
      });

      table.appendChild(row);
    });

    container.innerHTML = '';
    container.appendChild(table);
  }

  function fetchJson(url, options) {
    return fetch(url, options).then(function (res) {
      if (!res.ok) {
        return res.json().catch(function () {
          throw new Error('Request failed (' + res.status + ')');
        }).then(function (body) {
          throw new Error((body && body.message) || ('Request failed (' + res.status + ')'));
        });
      }
      return res.json();
    });
  }

  function callStatus() {
    return fetchJson('/api/cfscanner/status');
  }

  function callResults() {
    return fetchJson('/api/cfscanner/results');
  }

  function callLogs() {
    return fetchJson('/api/cfscanner/logs');
  }

  function callStart() {
    return fetchJson('/api/cfscanner/start', { method: 'POST' });
  }

  function callPause() {
    return fetchJson('/api/cfscanner/pause', { method: 'POST' });
  }

  function callResume() {
    return fetchJson('/api/cfscanner/resume', { method: 'POST' });
  }

  function callStop() {
    return fetchJson('/api/cfscanner/stop', { method: 'POST' });
  }

  function callClearLogs() {
    return fetchJson('/api/cfscanner/clear_logs', { method: 'POST' });
  }

  function callProfiles() {
    return fetchJson('/api/cfscanner/profiles');
  }

  function callSelectProfile(id) {
    return fetchJson('/api/cfscanner/profiles/select', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: id })
    });
  }

  function renderProfileSelect(profileData, scannerStatus) {
    var select = document.getElementById('cfscanner-profile-select');
    if (!select) return;

    var profiles = Array.isArray(profileData && profileData.profiles) ? profileData.profiles : [];
    var activeId = (profileData && profileData.activeProfileId) || '';
    var locked = Boolean(scannerStatus && (scannerStatus.running || scannerStatus.paused));

    select.innerHTML = '';
    if (profiles.length === 0) {
      var emptyOpt = document.createElement('option');
      emptyOpt.value = '';
      emptyOpt.textContent = 'No saved profiles yet';
      select.appendChild(emptyOpt);
      select.disabled = true;
      return;
    }

    var placeholder = document.createElement('option');
    placeholder.value = '';
    placeholder.textContent = '-- Select a profile --';
    select.appendChild(placeholder);

    profiles.forEach(function (prof) {
      var opt = document.createElement('option');
      opt.value = prof.id;
      var net = String(prof.network || 'ws').toUpperCase();
      var sec = prof.security === 'none' ? '' : '+TLS';
      opt.textContent = prof.name + ' (' + String(prof.protocol || 'vmess').toUpperCase() + ' ' + net + sec + ' - ' + prof.host + ')';
      if (prof.id === activeId) {
        opt.selected = true;
      }
      select.appendChild(opt);
    });
    select.disabled = state.profileBusy || locked;
  }

  function withTimeout(promise, timeoutMs, message) {
    var timer;
    var timeout = new Promise(function (_resolve, reject) {
      timer = window.setTimeout(function () {
        reject(new Error(message));
      }, timeoutMs);
    });

    return Promise.race([promise, timeout]).then(function (value) {
      window.clearTimeout(timer);
      return value;
    }, function (err) {
      window.clearTimeout(timer);
      throw err;
    });
  }

  function addNotification(message, type) {
    var container = document.getElementById('cfscanner-notifications');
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
    }, 6000);
  }

  function statusLabel(status) {
    if (status && status.running) return 'Running';
    if (status && status.paused) return 'Paused';
    return 'Stopped';
  }

  function toggleLabel(status) {
    if (status && status.running) return 'Pause Scan';
    if (status && status.paused) return 'Resume Scan';
    return 'Start Scan';
  }

  function updatePanels(data) {
    var status = data[0] || {};
    var results = data[1] || {};
    var logs = data[2] || {};
    var toggle = document.getElementById('cfscanner-toggle');
    var stopBtn = document.getElementById('cfscanner-stop');
    var clearLogs = document.getElementById('cfscanner-clear-logs');
    var stateEl = document.getElementById('cfscanner-state');
    var scannedEl = document.getElementById('cfscanner-scanned');
    var successEl = document.getElementById('cfscanner-success');
    var totalEl = document.getElementById('cfscanner-total');
    var resultsEl = document.getElementById('cfscanner-results');
    var logPanel = document.getElementById('cfscanner-logs');
    var followLogs = !state.logsInitialized;

    if (logPanel && state.logsInitialized) {
      followLogs = logPanel.scrollTop + logPanel.clientHeight >= logPanel.scrollHeight - 40;
    }

    if (stateEl) stateEl.textContent = statusLabel(status);
    if (scannedEl) scannedEl.textContent = String(status.scanned || 0);
    if (successEl) successEl.textContent = String(status.successful || 0);
    if (totalEl) totalEl.textContent = String(status.total || 0);
    if (resultsEl) renderResultsTable(resultsEl, results.content);
    if (logPanel) {
      logPanel.textContent = stripAnsi(logs.content) || 'No log output yet.';
      if (followLogs) {
        logPanel.scrollTop = logPanel.scrollHeight;
      }
    }
    state.logsInitialized = true;

    if (toggle) {
      toggle.textContent = state.busy ? 'Please wait...' : toggleLabel(status);
      toggle.disabled = false;
    }

    if (stopBtn) {
      stopBtn.classList.toggle('hidden', !(status.running || status.paused));
      stopBtn.disabled = Boolean(state.busy);
    }

    if (clearLogs) {
      clearLogs.disabled = false;
    }

    if (data[3]) {
      renderProfileSelect(data[3], status);
    } else {
      var profileSelect = document.getElementById('cfscanner-profile-select');
      if (profileSelect && profileSelect.options.length > 1) {
        profileSelect.disabled = state.profileBusy || Boolean(status.running || status.paused);
      }
    }
  }

  function refresh() {
    return Promise.all([callStatus(), callResults(), callLogs(), callProfiles()]).then(updatePanels);
  }

  function refreshLive() {
    if (state.liveBusy || state.busy || state.logBusy) {
      return Promise.resolve();
    }
    state.liveBusy = true;

    return Promise.all([
      callLogs().then(function (logs) {
        var panel = document.getElementById('cfscanner-logs');
        if (!panel) return;
        var follow = !state.logsInitialized ||
          panel.scrollTop + panel.clientHeight >= panel.scrollHeight - 40;
        panel.textContent = stripAnsi(logs.content) || 'No log output yet.';
        if (follow) {
          panel.scrollTop = panel.scrollHeight;
        }
        state.logsInitialized = true;
      }).catch(function (err) {
        console.warn('CFScanner live log update failed:', err);
      }),

      callStatus().then(function (status) {
        var stateEl = document.getElementById('cfscanner-state');
        var scannedEl = document.getElementById('cfscanner-scanned');
        var successEl = document.getElementById('cfscanner-success');
        var totalEl = document.getElementById('cfscanner-total');
        var toggle = document.getElementById('cfscanner-toggle');
        var stopBtn = document.getElementById('cfscanner-stop');
        if (stateEl) stateEl.textContent = statusLabel(status);
        if (scannedEl) scannedEl.textContent = String(status.scanned || 0);
        if (successEl) successEl.textContent = String(status.successful || 0);
        if (totalEl) totalEl.textContent = String(status.total || 0);
        if (toggle && !state.busy) {
          toggle.textContent = toggleLabel(status);
        }
        if (stopBtn && !state.busy) {
          stopBtn.classList.toggle('hidden', !(status.running || status.paused));
        }
        var profileSelect = document.getElementById('cfscanner-profile-select');
        if (profileSelect && profileSelect.options.length > 1 && !state.profileBusy) {
          profileSelect.disabled = Boolean(status.running || status.paused);
        }
      }).catch(function (err) {
        console.warn('CFScanner live status update failed:', err);
      }),

      callResults().then(function (results) {
        var resultsEl = document.getElementById('cfscanner-results');
        renderResultsTable(resultsEl, results.content);
      }).catch(function (err) {
        console.warn('CFScanner live results update failed:', err);
      })
    ]).finally(function () {
      state.liveBusy = false;
    });
  }

  function waitForState(expectedRunning, expectedPaused, remaining) {
    return withTimeout(
      callStatus(),
      5000,
      'Timed out while checking scanner status'
    ).then(function (status) {
      var isRunning = Boolean(status && status.running);
      var isPaused = Boolean(status && status.paused);
      if (isRunning === expectedRunning && (expectedPaused === null || isPaused === expectedPaused)) {
        return status;
      }
      if (remaining <= 0) {
        throw new Error(expectedRunning
          ? 'Scanner did not enter the running state'
          : (expectedPaused ? 'Scanner did not enter the paused state' : 'Scanner process is still running'));
      }
      return new Promise(function (resolve) {
        window.setTimeout(resolve, 250);
      }).then(function () {
        return waitForState(expectedRunning, expectedPaused, remaining - 1);
      });
    });
  }

  function handleToggle() {
    if (state.busy) return;
    state.busy = true;

    var toggle = document.getElementById('cfscanner-toggle');
    var stopBtn = document.getElementById('cfscanner-stop');
    if (toggle) toggle.textContent = 'Please wait...';
    if (stopBtn) stopBtn.disabled = true;

    withTimeout(
      callStatus(),
      8000,
      'Timed out while checking scanner status'
    ).then(function (status) {
      var isRunning = Boolean(status && status.running);
      var isPaused = Boolean(status && status.paused);
      var action, expectedRunning, expectedPaused, actionMessage, doneMessage;

      if (isRunning) {
        action = callPause;
        expectedRunning = false;
        expectedPaused = true;
        actionMessage = 'Pause request timed out; try again';
        doneMessage = 'Scanner paused';
      } else if (isPaused) {
        action = callResume;
        expectedRunning = true;
        expectedPaused = false;
        actionMessage = 'Timed out while resuming the scanner';
        doneMessage = 'Scanner resumed';
      } else {
        action = callStart;
        expectedRunning = true;
        expectedPaused = false;
        actionMessage = 'Timed out while starting the scanner';
        doneMessage = 'Scanner started';
      }

      return withTimeout(action(), 15000, actionMessage).then(function (reply) {
        if (!reply || !reply.ok) {
          throw new Error(reply && reply.message
            ? reply.message
            : 'The service request was rejected');
        }
        return waitForState(expectedRunning, expectedPaused, 40);
      }).then(function () {
        addNotification(doneMessage, 'success');
      });
    }).catch(function (err) {
      addNotification('Unable to change scanner state: ' + err.message, 'error');
    }).finally(function () {
      state.busy = false;
      refresh().catch(function (err) {
        addNotification('Unable to refresh scanner status: ' + err.message, 'error');
      });
    });
  }

  function handleStop() {
    if (state.busy) return;
    state.busy = true;

    var toggle = document.getElementById('cfscanner-toggle');
    var stopBtn = document.getElementById('cfscanner-stop');
    if (toggle) toggle.textContent = 'Please wait...';
    if (stopBtn) stopBtn.disabled = true;

    withTimeout(
      callStop(),
      15000,
      'Stop request timed out; try again'
    ).then(function (reply) {
      if (!reply || !reply.ok) {
        throw new Error(reply && reply.message
          ? reply.message
          : 'The service request was rejected');
      }
      return waitForState(false, false, 40);
    }).then(function () {
      addNotification('Scanner stopped', 'success');
    }).catch(function (err) {
      addNotification('Unable to stop scanner: ' + err.message, 'error');
    }).finally(function () {
      state.busy = false;
      refresh().catch(function (err) {
        addNotification('Unable to refresh scanner status: ' + err.message, 'error');
      });
    });
  }

  function handleClearLogs() {
    if (state.logBusy) return;
    state.logBusy = true;

    withTimeout(
      callClearLogs(),
      10000,
      'Clear Logs request timed out'
    ).then(function (reply) {
      if (!reply || !reply.ok) {
        throw new Error(reply && reply.message
          ? reply.message
          : 'Unable to clear the log file');
      }
      state.logsInitialized = false;
      addNotification(reply.message || 'Recent logs cleared', 'success');
    }).catch(function (err) {
      addNotification('Unable to clear recent logs: ' + err.message, 'error');
    }).finally(function () {
      state.logBusy = false;
      refresh();
    });
  }

  function init() {
    var toggle = document.getElementById('cfscanner-toggle');
    var stopBtn = document.getElementById('cfscanner-stop');
    var clearLogs = document.getElementById('cfscanner-clear-logs');
    var profileSelect = document.getElementById('cfscanner-profile-select');

    if (toggle) toggle.addEventListener('click', handleToggle);
    if (stopBtn) stopBtn.addEventListener('click', handleStop);
    if (clearLogs) clearLogs.addEventListener('click', handleClearLogs);
    if (profileSelect) {
      profileSelect.addEventListener('change', function (e) {
        var nextId = e.target.value;
        if (!nextId || state.profileBusy) return;
        state.profileBusy = true;
        profileSelect.disabled = true;
        callSelectProfile(nextId).then(function (reply) {
          renderProfileSelect(reply, { running: false, paused: false });
          addNotification((reply && reply.message) || 'Active profile updated', 'success');
        }).catch(function (err) {
          addNotification('Unable to switch profile: ' + err.message, 'error');
        }).finally(function () {
          state.profileBusy = false;
          refresh();
        });
      });
    }

    refresh().catch(function (err) {
      addNotification('Unable to load scanner status: ' + err.message, 'error');
    });

    state.liveTimer = window.setInterval(refreshLive, 1000);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
