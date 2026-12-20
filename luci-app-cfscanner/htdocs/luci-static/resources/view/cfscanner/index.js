'use strict';
'require view';
'require rpc';
'require uci';
'require ui';
'require dom';
'require poll';

var callUciCommit = rpc.declare({
	object: 'uci',
	method: 'commit',
	params: [ 'config' ]
});

var callStatus = rpc.declare({
	object: 'cfscanner',
	method: 'status',
	expect: { '': {} }
});

var callResults = rpc.declare({
	object: 'cfscanner',
	method: 'results',
	expect: { '': {} }
});

var callLogs = rpc.declare({
	object: 'cfscanner',
	method: 'logs',
	expect: { '': {} }
});

var callStart = rpc.declare({
	object: 'cfscanner',
	method: 'start',
	expect: { '': {} }
});

var callPause = rpc.declare({
	object: 'cfscanner',
	method: 'pause',
	expect: { '': {} }
});

var callResume = rpc.declare({
	object: 'cfscanner',
	method: 'resume',
	expect: { '': {} }
});

var callStop = rpc.declare({
	object: 'cfscanner',
	method: 'stop',
	expect: { '': {} }
});

var callClearLogs = rpc.declare({
	object: 'cfscanner',
	method: 'clear_logs',
	expect: { '': {} }
});

function stripAnsi(text) {
	return String(text || '')
		.replace(/\x1b\[[0-9;]*[A-Za-z]/g, '')
		.replace(/\x1b/g, '')
		.replace(/\r/g, '');
}

function renderResultsTable(content) {
	var lines = String(content || '')
		.split(/\r?\n/)
		.map(function(line) { return line.trim(); })
		.filter(Boolean);

	if (lines.length === 0)
		return E('div', { 'style': 'padding:8px 0;color:#5f6770;' }, _('No completed scan result yet.'));

	var rows = [
		E('div', { 'class': 'tr table-titles' }, [
			E('div', { 'class': 'th' }, _('IP Address')),
			E('div', { 'class': 'th' }, _('Download (KB/s)')),
			E('div', { 'class': 'th' }, _('Upload (KB/s)')),
			E('div', { 'class': 'th' }, _('Latency (ms)'))
		])
	];

	lines.forEach(function(line) {
		var parts = line.split(/\s+/);
		var latency = parts[0] || '-';
		var ip = parts[1] || '-';
		var dl = parts[2] || '-';
		var ul = parts[3] || '-';

		rows.push(E('div', { 'class': 'tr' }, [
			E('div', { 'class': 'td', 'style': 'font-family:monospace;' }, ip),
			E('div', { 'class': 'td' }, dl),
			E('div', { 'class': 'td' }, ul),
			E('div', { 'class': 'td' }, latency)
		]));
	});

	return E('div', { 'class': 'table' }, rows);
}

return view.extend({
	busy: false,
	logBusy: false,
	liveBusy: false,
	profileBusy: false,
	livePoll: null,
	logsInitialized: false,

	load: function() {
		return Promise.all([ callStatus(), callResults(), callLogs(), uci.load('cfscanner') ]);
	},

	getSavedProfiles: function() {
		return uci.sections('cfscanner', 'profile').map(function(sec) {
			return {
				id: sec['.name'],
				name: sec.name || sec['.name'],
				protocol: sec.protocol || 'vmess',
				network: sec.network || 'ws',
				security: sec.security || 'tls',
				uuid: sec.uuid || '',
				host: sec.host || '',
				sni: sec.sni || '',
				port: sec.port || '443',
				path: typeof sec.path === 'string' ? sec.path : '/api01'
			};
		});
	},

	renderProfileSelectOptions: function(selectEl, locked) {
		if (!selectEl)
			return;
		var profiles = this.getSavedProfiles();
		var activeId = uci.get('cfscanner', 'main', 'active_profile') || '';

		dom.content(selectEl, []);
		if (profiles.length === 0) {
			var currentHost = uci.get('cfscanner', 'main', 'host') || '';
			var currentProto = String(uci.get('cfscanner', 'main', 'protocol') || 'vmess').toUpperCase();
			var emptyLabel = currentHost
				? (_('Current: ') + currentProto + ' - ' + currentHost + _(' (Unsaved)'))
				: _('No saved profiles yet');
			selectEl.appendChild(E('option', { 'value': '' }, emptyLabel));
			selectEl.value = '';
			selectEl.disabled = true;
			return;
		}

		selectEl.appendChild(E('option', { 'value': '' }, _('-- Select a profile --')));
		profiles.forEach(function(prof) {
			var attrs = { 'value': prof.id };
			if (prof.id === activeId)
				attrs.selected = 'selected';
			var net = String(prof.network || 'ws').toUpperCase();
			var sec = prof.security === 'none' ? '' : '+TLS';
			selectEl.appendChild(E('option', attrs,
				prof.name + ' (' + prof.protocol.toUpperCase() + ' ' + net + sec + ' - ' + prof.host + ')'));
		});
		selectEl.value = activeId || '';
		var shouldDisable = Boolean(this.profileBusy || locked);
		selectEl.disabled = shouldDisable;
		if (!shouldDisable)
			selectEl.removeAttribute('disabled');
	},

	handleProfileChange: function(ev) {
		var selectEl = ev && ev.target;
		var nextId = selectEl ? selectEl.value : '';
		if (!nextId || this.profileBusy)
			return;

		var target = this.getSavedProfiles().filter(function(p) { return p.id === nextId; })[0];
		if (!target)
			return;

		this.profileBusy = true;
		if (selectEl)
			selectEl.disabled = true;

		uci.set('cfscanner', 'main', 'active_profile', target.id);
		uci.set('cfscanner', 'main', 'protocol', target.protocol);
		uci.set('cfscanner', 'main', 'network', target.network || 'ws');
		uci.set('cfscanner', 'main', 'security', target.security || 'tls');
		uci.set('cfscanner', 'main', 'uuid', target.uuid);
		uci.set('cfscanner', 'main', 'host', target.host);
		uci.set('cfscanner', 'main', 'sni', target.sni || '');
		uci.set('cfscanner', 'main', 'port', target.port);
		uci.set('cfscanner', 'main', 'path', target.path || '');

		Promise.resolve(uci.save()).then(function() {
			return callUciCommit('cfscanner');
		}).then(function() {
			uci.unload('cfscanner');
			return uci.load('cfscanner');
		}).then(function() {
			if (ui && ui.changes && typeof ui.changes.update === 'function')
				ui.changes.update();
			ui.addNotification(null, E('p', {}, _('Active profile switched to: ') + target.name));
		}).catch(function(err) {
			ui.addNotification(null, E('p', {}, _('Unable to switch profile: ') + (err && err.message ? err.message : String(err))), 'error');
		}).finally(function() {
			this.profileBusy = false;
			if (selectEl)
				this.renderProfileSelectOptions(selectEl, false);
		}.bind(this));
	},

	withTimeout: function(promise, timeoutMs, message) {
		var timer;
		var timeout = new Promise(function(resolve, reject) {
			timer = window.setTimeout(function() {
				reject(new Error(message));
			}, timeoutMs);
		});

		return Promise.race([ promise, timeout ]).then(function(value) {
			window.clearTimeout(timer);
			return value;
		}, function(err) {
			window.clearTimeout(timer);
			throw err;
		});
	},

	updatePanels: function(data) {
		var status = data[0] || {};
		var results = data[1] || {};
		var logs = data[2] || {};
		var toggle = document.getElementById('cfscanner-toggle');
		var stopBtn = document.getElementById('cfscanner-stop');
		var clearLogs = document.getElementById('cfscanner-clear-logs');
		var logPanel = document.getElementById('cfscanner-logs');
		var followLogs = !this.logsInitialized;

		if (logPanel && this.logsInitialized) {
			followLogs = logPanel.scrollTop + logPanel.clientHeight >=
				logPanel.scrollHeight - 40;
		}

		dom.content(document.getElementById('cfscanner-state'),
			status.running ? _('Running') : (status.paused ? _('Paused') : _('Stopped')));
		dom.content(document.getElementById('cfscanner-scanned'),
			String(status.scanned || 0));
		dom.content(document.getElementById('cfscanner-success'),
			String(status.successful || 0));
		dom.content(document.getElementById('cfscanner-total'),
			String(status.total || 0));
		dom.content(document.getElementById('cfscanner-results'),
			renderResultsTable(results.content));
		dom.content(logPanel, stripAnsi(logs.content) || _('No log output yet.'));

		if (logPanel && followLogs)
			logPanel.scrollTop = logPanel.scrollHeight;
		this.logsInitialized = true;

		if (toggle) {
			dom.content(toggle, this.busy ? _('Please wait...') :
				(status.running ? _('Pause Scan') : (status.paused ? _('Resume Scan') : _('Start Scan'))));
			toggle.className = 'cbi-button';
			toggle.style.cssFloat = 'none';
			toggle.style.position = 'static';
			toggle.style.margin = '0';
			toggle.disabled = false;
			toggle.removeAttribute('disabled');
		}

		if (stopBtn) {
			stopBtn.style.display = (status.running || status.paused) ? 'inline-block' : 'none';
			stopBtn.disabled = !!this.busy;
		}

		if (clearLogs) {
			clearLogs.disabled = false;
			clearLogs.removeAttribute('disabled');
		}

		var profileSelect = document.getElementById('cfscanner-profile-select');
		if (profileSelect)
			this.renderProfileSelectOptions(profileSelect, Boolean(status.running || status.paused));
	},

	refresh: function() {
		return Promise.all([ callStatus(), callResults(), callLogs() ])
			.then(this.updatePanels.bind(this));
	},

	refreshLive: function() {
		var self = this;
		var tasks = [];

		tasks.push(callLogs().then(function(logs) {
			var panel = document.getElementById('cfscanner-logs');
			if (!panel)
				return;

			var follow = !self.logsInitialized ||
				panel.scrollTop + panel.clientHeight >= panel.scrollHeight - 40;
			dom.content(panel, stripAnsi(logs.content) || _('No log output yet.'));
			if (follow)
				panel.scrollTop = panel.scrollHeight;
			self.logsInitialized = true;
		}).catch(function(err) {
			if (window.console && console.warn)
				console.warn('CFScanner live log update failed:', err);
		}));

		tasks.push(callStatus().then(function(status) {
			dom.content(document.getElementById('cfscanner-state'),
				status.running ? _('Running') : (status.paused ? _('Paused') : _('Stopped')));
			dom.content(document.getElementById('cfscanner-scanned'),
				String(status.scanned || 0));
			dom.content(document.getElementById('cfscanner-success'),
				String(status.successful || 0));
			dom.content(document.getElementById('cfscanner-total'),
				String(status.total || 0));
			var toggle = document.getElementById('cfscanner-toggle');
			var stopBtn = document.getElementById('cfscanner-stop');
			if (toggle && !self.busy)
				dom.content(toggle, status.running ? _('Pause Scan') : (status.paused ? _('Resume Scan') : _('Start Scan')));
			if (stopBtn && !self.busy)
				stopBtn.style.display = (status.running || status.paused) ? 'inline-block' : 'none';
			var profileSelect = document.getElementById('cfscanner-profile-select');
			if (profileSelect && !self.profileBusy && self.getSavedProfiles().length > 0)
				profileSelect.disabled = Boolean(status.running || status.paused);
		}).catch(function(err) {
			if (window.console && console.warn)
				console.warn('CFScanner live status update failed:', err);
		}));

		tasks.push(callResults().then(function(results) {
			dom.content(document.getElementById('cfscanner-results'),
				renderResultsTable(results.content));
		}).catch(function(err) {
			if (window.console && console.warn)
				console.warn('CFScanner live results update failed:', err);
		}));

		return Promise.all(tasks);
	},

	startLiveUpdates: function() {
		var self = this;

		if (self.livePoll)
			poll.remove(self.livePoll);

		self.livePoll = function() {
			if (!document.getElementById('cfscanner-logs')) {
				poll.remove(self.livePoll);
				self.livePoll = null;
				return Promise.resolve();
			}

			if (self.liveBusy || self.busy || self.logBusy)
				return Promise.resolve();

			self.liveBusy = true;
			return self.refreshLive().then(function() {
				self.liveBusy = false;
			}, function(err) {
				self.liveBusy = false;
				if (window.console && console.warn)
					console.warn('CFScanner live polling failed:', err);
			});
		};

		poll.add(self.livePoll, 1);
	},

	waitForState: function(expectedRunning, expectedPaused, remaining) {
		return this.withTimeout(
			callStatus(),
			5000,
			_('Timed out while checking scanner status')
		).then(function(status) {
			var isRunning = !!(status && status.running);
			var isPaused = !!(status && status.paused);
			if (isRunning === expectedRunning && (expectedPaused === null || isPaused === expectedPaused))
				return status;

			if (remaining <= 0)
				throw new Error(expectedRunning ?
					_('Scanner did not enter the running state') :
					(expectedPaused ? _('Scanner did not enter the paused state') : _('Scanner process is still running')));

			return new Promise(function(resolve) {
				window.setTimeout(resolve, 250);
			}).then(function() {
				return this.waitForState(expectedRunning, expectedPaused, remaining - 1);
			}.bind(this));
		}.bind(this));
	},

	handleToggle: function() {
		if (this.busy)
			return Promise.resolve();

		this.busy = true;
		var toggle = document.getElementById('cfscanner-toggle');
		var stopBtn = document.getElementById('cfscanner-stop');
		if (toggle)
			dom.content(toggle, _('Please wait...'));
		if (stopBtn)
			stopBtn.disabled = true;

		return this.withTimeout(
			callStatus(),
			8000,
			_('Timed out while checking scanner status')
		).then(function(status) {
			var isRunning = !!(status && status.running);
			var isPaused = !!(status && status.paused);
			var action, expectedRunning, expectedPaused, actionMessage, doneMessage;

			if (isRunning) {
				action = callPause;
				expectedRunning = false;
				expectedPaused = true;
				actionMessage = _('Pause request timed out; try again');
				doneMessage = _('Scanner paused');
			} else if (isPaused) {
				action = callResume;
				expectedRunning = true;
				expectedPaused = false;
				actionMessage = _('Timed out while resuming the scanner');
				doneMessage = _('Scanner resumed');
			} else {
				action = callStart;
				expectedRunning = true;
				expectedPaused = false;
				actionMessage = _('Timed out while starting the scanner');
				doneMessage = _('Scanner started');
			}

			return this.withTimeout(action(), 15000, actionMessage)
				.then(function(reply) {
					if (!reply || !reply.ok)
						throw new Error(reply && reply.message ?
							reply.message : _('The service request was rejected'));

					return this.waitForState(expectedRunning, expectedPaused, 40);
				}.bind(this)).then(function() {
					ui.addNotification(null, E('p', {}, doneMessage));
				});
		}.bind(this)).catch(function(err) {
			ui.addNotification(null, E('p', {},
				_('Unable to change scanner state: ') + err));
		}).then(function() {
			this.busy = false;
			return this.refresh().catch(function(err) {
				ui.addNotification(null, E('p', {},
					_('Unable to refresh scanner status: ') + err));
			});
		}.bind(this));
	},

	handleStop: function() {
		if (this.busy)
			return Promise.resolve();

		this.busy = true;
		var toggle = document.getElementById('cfscanner-toggle');
		var stopBtn = document.getElementById('cfscanner-stop');
		if (toggle)
			dom.content(toggle, _('Please wait...'));
		if (stopBtn)
			stopBtn.disabled = true;

		return this.withTimeout(
			callStop(),
			15000,
			_('Stop request timed out; try again')
		).then(function(reply) {
			if (!reply || !reply.ok)
				throw new Error(reply && reply.message ?
					reply.message : _('The service request was rejected'));

			return this.waitForState(false, false, 40);
		}.bind(this)).then(function() {
			ui.addNotification(null, E('p', {}, _('Scanner stopped')));
		}).catch(function(err) {
			ui.addNotification(null, E('p', {},
				_('Unable to stop scanner: ') + err));
		}).then(function() {
			this.busy = false;
			return this.refresh().catch(function(err) {
				ui.addNotification(null, E('p', {},
					_('Unable to refresh scanner status: ') + err));
			});
		}.bind(this));
	},

	handleClearLogs: function() {
		if (this.logBusy)
			return Promise.resolve();

		this.logBusy = true;
		var button = document.getElementById('cfscanner-clear-logs');
		if (button)
			button.disabled = false;

		return this.withTimeout(
			callClearLogs(),
			10000,
			_('Clear Logs request timed out')
		).then(function(reply) {
			if (!reply || !reply.ok)
				throw new Error(reply && reply.message ?
					reply.message : _('Unable to clear the log file'));

			this.logsInitialized = false;
			ui.addNotification(null, E('p', {},
				reply.message || _('Recent logs cleared')));
		}.bind(this)).catch(function(err) {
			ui.addNotification(null, E('p', {},
				_('Unable to clear recent logs: ') + err));
		}).then(function() {
			this.logBusy = false;
			return this.refresh();
		}.bind(this));
	},

	render: function(data) {
		var status = data[0] || {};
		var results = data[1] || {};
		var logs = data[2] || {};
		var profileSelect = E('select', {
			'id': 'cfscanner-profile-select',
			'style': 'min-width:210px;max-width:340px;',
			'change': ui.createHandlerFn(this, 'handleProfileChange')
		});
		this.renderProfileSelectOptions(profileSelect, Boolean(status.running || status.paused));

		var profileUrl = (typeof L !== 'undefined' && L && typeof L.url === 'function')
			? L.url('admin', 'services', 'cfscanner', 'profile')
			: 'profile';

		var root = E('div', { 'class': 'cbi-map' }, [
			E('div', { 'class': 'cbi-section' }, [
				E('h2', {}, _('Cloudflare Scanner')),
				E('p', { 'class': 'alert-message notice' },
					_('Scan Cloudflare edge IPs through a VMess, Trojan or VLESS WebSocket/TLS endpoint. Configure the connection before starting.')),
				E('div', { 'class': 'table' }, [
					E('div', { 'class': 'tr' }, [
						E('div', { 'class': 'td left' }, _('Active Profile')),
						E('div', { 'class': 'td' }, [
							E('div', { 'style': 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;' }, [
								profileSelect,
								E('a', { 'href': profileUrl }, _('Manage Profiles'))
							])
						])
					]),
					E('div', { 'class': 'tr' }, [
						E('div', { 'class': 'td left' }, _('Status')),
						E('div', { 'class': 'td' },
							E('strong', { 'id': 'cfscanner-state' },
								status.running ? _('Running') : (status.paused ? _('Paused') : _('Stopped'))))
					]),
					E('div', { 'class': 'tr' }, [
						E('div', { 'class': 'td left' }, _('Scanned IPs')),
						E('div', { 'class': 'td', 'id': 'cfscanner-scanned' },
							String(status.scanned || 0))
					]),
					E('div', { 'class': 'tr' }, [
						E('div', { 'class': 'td left' }, _('Successful IPs')),
						E('div', { 'class': 'td', 'id': 'cfscanner-success' },
							String(status.successful || 0))
					]),
					E('div', { 'class': 'tr' }, [
						E('div', { 'class': 'td left' }, _('Subnet IP count')),
						E('div', { 'class': 'td', 'id': 'cfscanner-total' },
							String(status.total || 0))
					])
				]),
				E('div', {
					'class': 'cfscanner-actions',
					'style': 'display:flex;align-items:center;justify-content:flex-start;gap:8px;width:100%;'
				}, [
					E('button', {
						'id': 'cfscanner-toggle',
						'class': 'cbi-button',
						'style': 'float:none;position:static;margin:0;',
						'click': ui.createHandlerFn(this, 'handleToggle')
					}, status.running ? _('Pause Scan') : (status.paused ? _('Resume Scan') : _('Start Scan'))),
					E('button', {
						'id': 'cfscanner-stop',
						'class': 'cbi-button',
						'style': 'float:none;position:static;margin:0;display:' + ((status.running || status.paused) ? 'inline-block;' : 'none;'),
						'click': ui.createHandlerFn(this, 'handleStop')
					}, _('Stop Scan'))
				])
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Sorted Results (up to 100 IPs)')),
				E('div', {
					'id': 'cfscanner-results',
					'style': 'max-height: 24rem; overflow: auto;'
				}, renderResultsTable(results.content))
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('div', {
					'style': 'display:flex; align-items:center; justify-content:space-between; gap:1rem;'
				}, [
					E('h3', {}, _('Recent Logs')),
					E('button', {
						'id': 'cfscanner-clear-logs',
						'class': 'cbi-button',
						'click': ui.createHandlerFn(this, 'handleClearLogs')
					}, _('Clear Logs'))
				]),
				E('pre', {
					'id': 'cfscanner-logs',
					'style': 'max-height: 24rem; overflow: auto; white-space: pre-wrap;'
				}, stripAnsi(logs.content) || _('No log output yet.'))
			])
		]);

		// LuCI's poll loop executes its first callback synchronously from poll.add().
		// Defer registration until the view root has been attached to the document.
		window.setTimeout(function() {
			if (document.getElementById('cfscanner-logs'))
				this.startLiveUpdates();
		}.bind(this), 100);
		return root;
	}
});
