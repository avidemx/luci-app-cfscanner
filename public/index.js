(function () {
  'use strict';

  var state = {
    busy: false,
    logBusy: false,
    liveBusy: false,
    liveTimer: null,
    logsInitialized: false
  };

  function stripAnsi(text) {
    return String(text || '')
      .replace(/\x1b\[[0-9;]*[A-Za-z]/g, '')
      .replace(/\x1b/g, '')
      .replace(/\r/g, '');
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

  function callStop() {
    return fetchJson('/api/cfscanner/stop', { method: 'POST' });
  }

  function callClearLogs() {
    return fetchJson('/api/cfscanner/clear_logs', { method: 'POST' });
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

  function updatePanels(data) {
    var status = data[0] || {};
    var results = data[1] || {};
    var logs = data[2] || {};
    var toggle = document.getElementById('cfscanner-toggle');
    var clearLogs = document.getElementById('cfscanner-clear-logs');
    var stateEl = document.getElementById('cfscanner-state');
    var successEl = document.getElementById('cfscanner-success');
    var totalEl = document.getElementById('cfscanner-total');
    var resultsEl = document.getElementById('cfscanner-results');
    var logPanel = document.getElementById('cfscanner-logs');
    var followLogs = !state.logsInitialized;

    if (logPanel && state.logsInitialized) {
      followLogs = logPanel.scrollTop + logPanel.clientHeight >= logPanel.scrollHeight - 40;
    }

    if (stateEl) stateEl.textContent = status.running ? 'Running' : 'Stopped';
    if (successEl) successEl.textContent = String(status.successful || 0);
    if (totalEl) totalEl.textContent = String(status.total || 0);
    if (resultsEl) resultsEl.textContent = results.content || 'No completed scan result yet.';
    if (logPanel) {
      logPanel.textContent = stripAnsi(logs.content) || 'No log output yet.';
      if (followLogs) {
        logPanel.scrollTop = logPanel.scrollHeight;
      }
    }
    state.logsInitialized = true;

    if (toggle) {
      toggle.textContent = state.busy
        ? 'Please wait...'
        : (status.running ? 'Stop Scan' : 'Start Scan');
      toggle.disabled = false;
    }

    if (clearLogs) {
      clearLogs.disabled = false;
    }
  }

  function refresh() {
    return Promise.all([callStatus(), callResults(), callLogs()]).then(updatePanels);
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
        var successEl = document.getElementById('cfscanner-success');
        var totalEl = document.getElementById('cfscanner-total');
        var toggle = document.getElementById('cfscanner-toggle');
        if (stateEl) stateEl.textContent = status.running ? 'Running' : 'Stopped';
        if (successEl) successEl.textContent = String(status.successful || 0);
        if (totalEl) totalEl.textContent = String(status.total || 0);
        if (toggle && !state.busy) {
          toggle.textContent = status.running ? 'Stop Scan' : 'Start Scan';
        }
      }).catch(function (err) {
        console.warn('CFScanner live status update failed:', err);
      }),

      callResults().then(function (results) {
        var resultsEl = document.getElementById('cfscanner-results');
        if (resultsEl) {
          resultsEl.textContent = results.content || 'No completed scan result yet.';
        }
      }).catch(function (err) {
        console.warn('CFScanner live results update failed:', err);
      })
    ]).finally(function () {
      state.liveBusy = false;
    });
  }

  function waitForState(expectedRunning, remaining) {
    return withTimeout(
      callStatus(),
      5000,
      'Timed out while checking scanner status'
    ).then(function (status) {
      if (Boolean(status && status.running) === expectedRunning) {
        return status;
      }
      if (remaining <= 0) {
        throw new Error(expectedRunning
          ? 'Scanner did not enter the running state'
          : 'Scanner process is still running');
      }
      return new Promise(function (resolve) {
        window.setTimeout(resolve, 250);
      }).then(function () {
        return waitForState(expectedRunning, remaining - 1);
      });
    });
  }

  function handleToggle() {
    if (state.busy) return;
    state.busy = true;

    var toggle = document.getElementById('cfscanner-toggle');
    if (toggle) toggle.textContent = 'Please wait...';

    withTimeout(
      callStatus(),
      8000,
      'Timed out while checking scanner status'
    ).then(function (status) {
      var shouldRun = !(status && status.running);
      var action = shouldRun ? callStart : callStop;
      var actionMessage = shouldRun
        ? 'Timed out while starting the scanner'
        : 'Stop request timed out; try again';

      return withTimeout(action(), 15000, actionMessage).then(function (reply) {
        if (!reply || !reply.ok) {
          throw new Error(reply && reply.message
            ? reply.message
            : 'The service request was rejected');
        }
        return waitForState(shouldRun, 40);
      }).then(function () {
        addNotification(shouldRun ? 'Scanner started' : 'Scanner stopped', 'success');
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
    var clearLogs = document.getElementById('cfscanner-clear-logs');

    if (toggle) toggle.addEventListener('click', handleToggle);
    if (clearLogs) clearLogs.addEventListener('click', handleClearLogs);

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
