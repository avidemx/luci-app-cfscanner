(function () {
  'use strict';

  var catalog = {
    cloudflare: [],
    cloudfront: []
  };
  var savedSettings = null;
  var currentMode = 'cloudflare';
  var selected = {
    cloudflare: new Set(),
    cloudfront: new Set()
  };

  function addNotification(message, type) {
    var container = document.getElementById('subnets-notifications');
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

  function formatNumber(num) {
    return Number(num || 0).toLocaleString('en-US');
  }

  function estimateEntryIps(entry) {
    var trimmed = String(entry || '').trim();
    if (!trimmed || trimmed.charAt(0) === '#') return 0;

    if (trimmed.indexOf('/') !== -1) {
      var parts = trimmed.split('/');
      if (parts.length !== 2 || !/^\d+$/.test(parts[1])) return -1;
      var mask = Number(parts[1]);
      if (!isValidIpv4(parts[0]) || mask < 0 || mask > 32) return -1;
      var hostBits = 32 - mask;
      return hostBits >= 32 ? 4294967296 : Math.pow(2, hostBits);
    }

    if (isValidIpv4(trimmed)) return 1;
    return -1;
  }

  function isValidIpv4(ip) {
    var octets = ip.split('.');
    if (octets.length !== 4) return false;
    for (var i = 0; i < 4; i++) {
      if (!/^\d+$/.test(octets[i])) return false;
      var n = Number(octets[i]);
      if (n < 0 || n > 255) return false;
    }
    return true;
  }

  function updateModeCards() {
    var radios = document.querySelectorAll('input[name="subnet_source_mode"]');
    radios.forEach(function (radio) {
      radio.checked = radio.value === currentMode;
      var card = radio.closest('.source-mode-option');
      if (card) {
        card.classList.toggle('active', radio.value === currentMode);
      }
    });

    var checklistPanel = document.getElementById('cidr-checklist-panel');
    var manualPanel = document.getElementById('manual-input-panel');
    if (currentMode === 'manual') {
      checklistPanel.classList.add('hidden');
      manualPanel.classList.remove('hidden');
      updateManualSummary();
    } else {
      checklistPanel.classList.remove('hidden');
      manualPanel.classList.add('hidden');
      renderChecklist();
    }
  }

  function updateChecklistSummary() {
    var summary = document.getElementById('cidr-summary');
    if (!summary || currentMode === 'manual') return;

    var list = catalog[currentMode] || [];
    var chosenSet = selected[currentMode];
    var totalSelectedIps = 0;
    var selectedCount = 0;

    for (var i = 0; i < list.length; i++) {
      if (chosenSet.has(list[i].cidr)) {
        selectedCount += 1;
        totalSelectedIps += list[i].ipCount;
      }
    }

    summary.textContent = selectedCount + ' of ' + list.length +
      ' CIDRs selected (' + formatNumber(totalSelectedIps) + ' IPs)';
  }

  function renderChecklist() {
    var grid = document.getElementById('cidr-grid');
    if (!grid || currentMode === 'manual') return;

    var filterValue = (document.getElementById('cidr-filter').value || '').trim().toLowerCase();
    var list = catalog[currentMode] || [];
    var chosenSet = selected[currentMode];

    grid.innerHTML = '';

    var visible = list.filter(function (item) {
      return !filterValue || item.cidr.toLowerCase().indexOf(filterValue) !== -1;
    });

    if (visible.length === 0) {
      var empty = document.createElement('div');
      empty.className = 'cidr-empty';
      empty.textContent = 'No CIDRs match your filter.';
      grid.appendChild(empty);
      updateChecklistSummary();
      return;
    }

    var fragment = document.createDocumentFragment();
    visible.forEach(function (item) {
      var label = document.createElement('label');
      label.className = 'cidr-item' + (chosenSet.has(item.cidr) ? ' checked' : '');

      var checkbox = document.createElement('input');
      checkbox.type = 'checkbox';
      checkbox.value = item.cidr;
      checkbox.checked = chosenSet.has(item.cidr);
      checkbox.addEventListener('change', function () {
        if (checkbox.checked) {
          chosenSet.add(item.cidr);
        } else {
          chosenSet.delete(item.cidr);
        }
        label.classList.toggle('checked', checkbox.checked);
        updateChecklistSummary();
      });

      var textWrap = document.createElement('span');
      textWrap.className = 'cidr-item-text';

      var code = document.createElement('code');
      code.textContent = item.cidr;

      var count = document.createElement('small');
      count.textContent = formatNumber(item.ipCount) + ' IP';

      textWrap.appendChild(code);
      textWrap.appendChild(count);
      label.appendChild(checkbox);
      label.appendChild(textWrap);
      fragment.appendChild(label);
    });

    grid.appendChild(fragment);
    updateChecklistSummary();
  }

  function updateManualSummary() {
    var summary = document.getElementById('manual-summary');
    var textarea = document.getElementById('field-manual_subnets');
    if (!summary || !textarea) return;

    var rawLines = textarea.value.split(/[\r\n,]+/);
    var validCount = 0;
    var invalidCount = 0;
    var totalIps = 0;

    for (var i = 0; i < rawLines.length; i++) {
      var entry = rawLines[i].trim();
      if (!entry || entry.charAt(0) === '#') continue;
      var ips = estimateEntryIps(entry);
      if (ips > 0) {
        validCount += 1;
        totalIps += ips;
      } else {
        invalidCount += 1;
      }
    }

    var text = validCount + ' valid ' + (validCount === 1 ? 'entry' : 'entries') + ' (' + formatNumber(totalIps) + ' IPs)';
    if (invalidCount > 0) {
      text += ' — ' + invalidCount + ' invalid ' + (invalidCount === 1 ? 'entry' : 'entries');
    }
    summary.textContent = text;
    summary.classList.toggle('has-error', invalidCount > 0);
  }

  function applySettings(settings) {
    savedSettings = settings;
    currentMode = settings.subnet_source_mode || 'cloudflare';
    selected.cloudflare = new Set(settings.selected_cloudflare_cidrs || []);
    selected.cloudfront = new Set(settings.selected_cloudfront_cidrs || []);

    document.getElementById('field-manual_subnets').value = settings.manual_subnets || '';

    updateModeCards();
  }

  function buildPayload() {
    return {
      subnet_source_mode: currentMode,
      selected_cloudflare_cidrs: Array.from(selected.cloudflare),
      selected_cloudfront_cidrs: Array.from(selected.cloudfront),
      manual_subnets: document.getElementById('field-manual_subnets').value.trim()
    };
  }

  function handleSave(event) {
    event.preventDefault();
    var saveBtn = document.getElementById('subnets-save');
    saveBtn.disabled = true;

    fetch('/api/cfscanner/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(buildPayload())
    }).then(function (res) {
      return res.json().then(function (body) {
        if (!res.ok || !body.ok) {
          throw new Error((body && body.message) || 'Failed to save Subnet Source');
        }
        return body;
      });
    }).then(function (body) {
      applySettings(body.settings);
      addNotification(body.message || 'Subnet Source saved', 'success');
    }).catch(function (err) {
      addNotification('Unable to save: ' + err.message, 'error');
    }).finally(function () {
      saveBtn.disabled = false;
    });
  }

  function loadData() {
    Promise.all([
      fetch('/api/cfscanner/subnets/catalog').then(function (r) { return r.json(); }),
      fetch('/api/cfscanner/settings').then(function (r) { return r.json(); })
    ]).then(function (data) {
      catalog.cloudflare = (data[0] && data[0].cloudflare) || [];
      catalog.cloudfront = (data[0] && data[0].cloudfront) || [];

      document.getElementById('count-cloudflare').textContent = catalog.cloudflare.length + ' CIDRs';
      document.getElementById('count-cloudfront').textContent = catalog.cloudfront.length + ' CIDRs';

      applySettings(data[1] || {});
    }).catch(function (err) {
      addNotification('Unable to load subnet list: ' + err.message, 'error');
    });
  }

  function bindEvents() {
    document.querySelectorAll('input[name="subnet_source_mode"]').forEach(function (radio) {
      radio.addEventListener('change', function () {
        if (radio.checked) {
          currentMode = radio.value;
          updateModeCards();
        }
      });
    });

    document.getElementById('cidr-filter').addEventListener('input', renderChecklist);

    document.getElementById('cidr-select-all').addEventListener('click', function () {
      if (currentMode === 'manual') return;
      var filterValue = (document.getElementById('cidr-filter').value || '').trim().toLowerCase();
      var list = catalog[currentMode] || [];
      var chosenSet = selected[currentMode];
      list.forEach(function (item) {
        if (!filterValue || item.cidr.toLowerCase().indexOf(filterValue) !== -1) {
          chosenSet.add(item.cidr);
        }
      });
      renderChecklist();
    });

    document.getElementById('cidr-clear-all').addEventListener('click', function () {
      if (currentMode === 'manual') return;
      var filterValue = (document.getElementById('cidr-filter').value || '').trim().toLowerCase();
      var list = catalog[currentMode] || [];
      var chosenSet = selected[currentMode];
      if (!filterValue) {
        chosenSet.clear();
      } else {
        list.forEach(function (item) {
          if (item.cidr.toLowerCase().indexOf(filterValue) !== -1) {
            chosenSet.delete(item.cidr);
          }
        });
      }
      renderChecklist();
    });

    document.getElementById('field-manual_subnets').addEventListener('input', updateManualSummary);
    document.getElementById('subnets-form').addEventListener('submit', handleSave);
    document.getElementById('subnets-reset').addEventListener('click', function () {
      if (savedSettings) {
        applySettings(savedSettings);
        addNotification('Form reset to saved configuration', 'notice');
      }
    });
  }

  function init() {
    bindEvents();
    loadData();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
