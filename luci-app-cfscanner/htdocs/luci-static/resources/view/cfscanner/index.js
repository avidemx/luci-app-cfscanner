'use strict';
'require view';
'require rpc';
'require ui';
'require dom';
'require poll';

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

return view.extend({
	busy: false,
	logBusy: false,
	liveBusy: false,
	livePoll: null,
	logsInitialized: false,

	load: function() {
		return Promise.all([ callStatus(), callResults(), callLogs() ]);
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
		var clearLogs = document.getElementById('cfscanner-clear-logs');
		var logPanel = document.getElementById('cfscanner-logs');
		var followLogs = !this.logsInitialized;

		if (logPanel && this.logsInitialized) {
			followLogs = logPanel.scrollTop + logPanel.clientHeight >=
				logPanel.scrollHeight - 40;
		}

		dom.content(document.getElementById('cfscanner-state'),
			status.running ? _('Running') : _('Stopped'));
		dom.content(document.getElementById('cfscanner-success'),
			String(status.successful || 0));
		dom.content(document.getElementById('cfscanner-total'),
			String(status.total || 0));
		dom.content(document.getElementById('cfscanner-results'),
			results.content || _('No completed scan result yet.'));
		dom.content(logPanel, stripAnsi(logs.content) || _('No log output yet.'));

		if (logPanel && followLogs)
			logPanel.scrollTop = logPanel.scrollHeight;
		this.logsInitialized = true;

		if (toggle) {
			dom.content(toggle, this.busy ? _('Please wait...') :
				(status.running ? _('Stop Scan') : _('Start Scan')));
			toggle.className = 'cbi-button';
			toggle.style.cssFloat = 'none';
			toggle.style.position = 'static';
			toggle.style.margin = '0';
			toggle.disabled = false;
			toggle.removeAttribute('disabled');
		}

		if (clearLogs) {
			clearLogs.disabled = false;
			clearLogs.removeAttribute('disabled');
		}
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
				status.running ? _('Running') : _('Stopped'));
			dom.content(document.getElementById('cfscanner-success'),
				String(status.successful || 0));
			dom.content(document.getElementById('cfscanner-total'),
				String(status.total || 0));
			var toggle = document.getElementById('cfscanner-toggle');
			if (toggle && !self.busy)
				dom.content(toggle, status.running ? _('Stop Scan') : _('Start Scan'));
		}).catch(function(err) {
			if (window.console && console.warn)
				console.warn('CFScanner live status update failed:', err);
		}));

		tasks.push(callResults().then(function(results) {
			dom.content(document.getElementById('cfscanner-results'),
				results.content || _('No completed scan result yet.'));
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

	waitForState: function(expectedRunning, remaining) {
		return this.withTimeout(
			callStatus(),
			5000,
			_('Timed out while checking scanner status')
		).then(function(status) {
			if (!!(status && status.running) === expectedRunning)
				return status;

			if (remaining <= 0)
				throw new Error(expectedRunning ?
					_('Scanner did not enter the running state') :
					_('Scanner process is still running'));

			return new Promise(function(resolve) {
				window.setTimeout(resolve, 250);
			}).then(function() {
				return this.waitForState(expectedRunning, remaining - 1);
			}.bind(this));
		}.bind(this));
	},

	handleToggle: function() {
		if (this.busy)
			return Promise.resolve();

		this.busy = true;
		var toggle = document.getElementById('cfscanner-toggle');
		if (toggle)
			dom.content(toggle, _('Please wait...'));

		return this.withTimeout(
			callStatus(),
			8000,
			_('Timed out while checking scanner status')
		).then(function(status) {
			var shouldRun = !(status && status.running);
			var action = shouldRun ? callStart : callStop;
			var actionMessage = shouldRun ?
				_('Timed out while starting the scanner') :
				_('Stop request timed out; try again');

			return this.withTimeout(action(), 15000, actionMessage)
				.then(function(reply) {
					if (!reply || !reply.ok)
						throw new Error(reply && reply.message ?
							reply.message : _('The service request was rejected'));

					return this.waitForState(shouldRun, 40);
				}.bind(this)).then(function() {
					ui.addNotification(null, E('p', {},
						shouldRun ? _('Scanner started') : _('Scanner stopped')));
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
		var root = E('div', { 'class': 'cbi-map' }, [
			E('div', { 'class': 'cbi-section' }, [
				E('h2', {}, _('Cloudflare Scanner')),
				E('p', { 'class': 'alert-message notice' },
					_('Scan Cloudflare edge IPs through a VMess, Trojan or VLESS WebSocket/TLS endpoint. Configure the connection before starting.')),
				E('div', { 'class': 'table' }, [
					E('div', { 'class': 'tr' }, [
						E('div', { 'class': 'td left' }, _('Status')),
						E('div', { 'class': 'td' },
							E('strong', { 'id': 'cfscanner-state' },
								status.running ? _('Running') : _('Stopped')))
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
					'style': 'display:flex;align-items:center;justify-content:flex-start;width:100%;'
				}, [
					E('button', {
						'id': 'cfscanner-toggle',
						'class': 'cbi-button',
						'style': 'float:none;position:static;margin:0;',
						'click': ui.createHandlerFn(this, 'handleToggle')
					}, status.running ? _('Stop Scan') : _('Start Scan'))
				])
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Sorted Results (up to 100 IPs)')),
				E('pre', {
					'id': 'cfscanner-results',
					'style': 'max-height: 24rem; overflow: auto; white-space: pre-wrap;'
				}, results.content || _('No completed scan result yet.'))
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
