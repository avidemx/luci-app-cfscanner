'use strict';
'require view';
'require rpc';
'require ui';
'require dom';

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

return view.extend({
	load: function() {
		return Promise.all([ callStatus(), callResults(), callLogs() ]);
	},

	updatePanels: function(data) {
		var status = data[0] || {};
		var results = data[1] || {};
		var logs = data[2] || {};

		dom.content(document.getElementById('cfscanner-state'),
			status.running ? _('Running') : _('Stopped'));
		dom.content(document.getElementById('cfscanner-success'),
			String(status.successful || 0));
		dom.content(document.getElementById('cfscanner-total'),
			String(status.total || 0));
		dom.content(document.getElementById('cfscanner-results'),
			results.content || _('No completed scan result yet.'));
		dom.content(document.getElementById('cfscanner-logs'),
			logs.content || _('No log output yet.'));
	},

	refresh: function() {
		return Promise.all([ callStatus(), callResults(), callLogs() ])
			.then(this.updatePanels.bind(this));
	},

	handleStart: function() {
		return callStart().then(function(reply) {
			ui.addNotification(null, E('p', {}, reply.message || _('Start request sent')));
			return this.refresh();
		}.bind(this)).catch(function(err) {
			ui.addNotification(null, E('p', {}, _('Unable to start CFScanner: ') + err));
		});
	},

	handleStop: function() {
		return callStop().then(function(reply) {
			ui.addNotification(null, E('p', {}, reply.message || _('Stop request sent')));
			return this.refresh();
		}.bind(this)).catch(function(err) {
			ui.addNotification(null, E('p', {}, _('Unable to stop CFScanner: ') + err));
		});
	},

	render: function(data) {
		var status = data[0] || {};
		var results = data[1] || {};
		var logs = data[2] || {};

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Cloudflare Scanner')),
			E('p', { 'class': 'alert-message notice' },
				_('Scan Cloudflare edge IPs through your configured VMess/WebSocket/TLS endpoint. Configure the endpoint before starting.')),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Scan Control')),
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
				E('div', { 'class': 'cbi-page-actions' }, [
					E('button', {
						'class': 'cbi-button cbi-button-positive',
						'click': ui.createHandlerFn(this, 'handleStart')
					}, _('Start Scan')),
					' ',
					E('button', {
						'class': 'cbi-button cbi-button-negative',
						'click': ui.createHandlerFn(this, 'handleStop')
					}, _('Stop Scan')),
					' ',
					E('button', {
						'class': 'cbi-button',
						'click': ui.createHandlerFn(this, 'refresh')
					}, _('Refresh'))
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
				E('h3', {}, _('Recent Logs')),
				E('pre', {
					'id': 'cfscanner-logs',
					'style': 'max-height: 24rem; overflow: auto; white-space: pre-wrap;'
				}, logs.content || _('No log output yet.'))
			]),
			E('p', {}, E('a', { 'href': L.url('admin/network/cfscanner/settings') },
				_('Open CFScanner Settings')))
		]);
	}
});
