'use strict';
'require view';
'require form';
'require rpc';
'require uci';
'require ui';

var callXrayStatus = rpc.declare({
	object: 'cfscanner',
	method: 'xray_status',
	expect: { '': {} }
});

var callXrayUpdate = rpc.declare({
	object: 'cfscanner',
	method: 'xray_update',
	expect: { '': {} }
});

var callUciCommit = rpc.declare({
	object: 'uci',
	method: 'commit',
	params: [ 'config' ]
});

return view.extend({
	handleSaveApply: null,

	handleSave: function() {
		var map = this.map;
		if (!map)
			return Promise.resolve();

		return map.save().then(function() {
			return callUciCommit('cfscanner');
		}).then(function() {
			uci.unload('cfscanner');
			return uci.load('cfscanner');
		}).then(function() {
			if (ui && ui.changes && typeof ui.changes.update === 'function')
				ui.changes.update();
			ui.addNotification(null, E('p', {}, _('Profile saved. Start a scan from the Dashboard tab.')), 'info');
		}).catch(function(err) {
			ui.addNotification(null, E('p', {}, _('Unable to save Profile: ') + (err && err.message ? err.message : String(err))), 'error');
		});
	},

	render: function() {
		var m, s, o;

		m = new form.Map('cfscanner', _('Profile'),
			_('Configure your Xray WebSocket/TLS account endpoint and credential. External /usr/bin/xray is used when installed, with fallback to the embedded engine.'));
		this.map = m;

		s = m.section(form.NamedSection, 'main', 'cfscanner', _('Xray Account Configuration'));
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.Flag, 'enabled', _('Enable scanner service'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.ListValue, 'protocol', _('Protocol'));
		o.value('vmess', 'VMess');
		o.value('trojan', 'Trojan');
		o.value('vless', 'VLESS');
		o.default = 'vmess';
		o.rmempty = false;

		o = s.option(form.Value, 'uuid', _('UUID / Password'));
		o.password = true;
		o.rmempty = false;
		o.datatype = 'string';
		o.description = _('VMess and VLESS require a UUID. Trojan requires the account password.');

		o = s.option(form.Value, 'host', _('WebSocket Host Header'));
		o.rmempty = false;
		o.placeholder = 'example.com';
		o.description = _('The HTTP Host header sent to the WebSocket server.');

		o = s.option(form.Value, 'port', _('Server Port'));
		o.datatype = 'port';
		o.default = '443';
		o.rmempty = false;

		o = s.option(form.Value, 'path', _('WebSocket Path'));
		o.default = '/api01';
		o.rmempty = false;

		var installedEl = E('div', { 'class': 'td' }, _('Checking...'));
		var latestEl = E('div', { 'class': 'td' }, _('Checking...'));
		var statusEl = E('div', { 'class': 'td' }, _('Checking installed Xray binary and official release...'));
		var assetEl = E('div', { 'class': 'td' }, '-');
		var pathEl = E('div', { 'class': 'td' }, '-');
		var busy = false;
		var currentAsset = '';

		var checkBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button'
		}, _('Check for Updates'));

		var updateBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-apply',
			'disabled': 'disabled'
		}, _('Install / Update Xray'));

		function setBusy(state) {
			busy = state;
			checkBtn.disabled = state;
			updateBtn.disabled = state || !currentAsset;
		}

		function applyStatus(res, notify) {
			res = res || {};
			var installed = Boolean(res.installed);
			currentAsset = res.arch_asset || '';

			installedEl.textContent = installed ? (res.installed_version || _('Unknown')) : _('Not installed');
			latestEl.textContent = res.latest_version || _('Unavailable');
			statusEl.textContent = res.message || _('Unknown status');
			assetEl.textContent = currentAsset || _('Unsupported');
			pathEl.textContent = res.binary_path || '-';

			if (currentAsset) {
				updateBtn.disabled = false;
				updateBtn.textContent = installed ? _('Update Xray') : _('Install Xray');
			} else {
				updateBtn.disabled = true;
				updateBtn.textContent = _('Install / Update Xray');
			}

			if (notify) {
				var type = !res.latest_version ? 'error' : (res.update_available ? 'info' : 'notice');
				ui.addNotification(null, E('p', res.message || _('Xray status refreshed')), type);
			}
		}

		function checkStatus(notify) {
			if (busy)
				return;

			setBusy(true);
			statusEl.textContent = _('Checking official XTLS/Xray-core release...');

			return callXrayStatus().then(function(res) {
				applyStatus(res, notify);
			}).catch(function(err) {
				var msg = _('Unable to check Xray status: ') + (err && err.message ? err.message : String(err));
				statusEl.textContent = msg;
				if (notify)
					ui.addNotification(null, E('p', msg), 'error');
			}).finally(function() {
				setBusy(false);
			});
		}

		checkBtn.addEventListener('click', function() {
			checkStatus(true);
		});

		updateBtn.addEventListener('click', function() {
			if (busy)
				return;

			setBusy(true);
			var prevLabel = updateBtn.textContent;
			updateBtn.textContent = _('Downloading...');
			statusEl.textContent = _('Downloading and installing official Xray-core release...');

			callXrayUpdate().then(function(res) {
				res = res || {};
				if (res.ok) {
					ui.addNotification(null, E('p', res.message || _('Xray-core updated successfully')), 'info');
					applyStatus({
						installed: Boolean(res.installed_version),
						installed_version: res.installed_version || '',
						latest_version: res.latest_version || '',
						update_available: false,
						arch_asset: currentAsset,
						binary_path: res.binary_path || '/usr/bin/xray',
						message: res.message || _('Xray-core is up to date')
					}, false);
				} else {
					var errMsg = res.message || _('Failed to update Xray-core');
					statusEl.textContent = errMsg;
					updateBtn.textContent = prevLabel;
					ui.addNotification(null, E('p', errMsg), 'error');
				}
			}).catch(function(err) {
				var msg = _('Unable to update Xray-core: ') + (err && err.message ? err.message : String(err));
				statusEl.textContent = msg;
				updateBtn.textContent = prevLabel;
				ui.addNotification(null, E('p', msg), 'error');
			}).finally(function() {
				setBusy(false);
			});
		});

		var xraySection = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, _('Xray-core Version')),
			E('div', { 'class': 'cbi-section-descr' },
				_('Manage the external Xray binary downloaded from the official XTLS/Xray-core GitHub releases. Requires the unzip package.')),
			E('div', { 'class': 'table' }, [
				E('div', { 'class': 'tr' }, [
					E('div', { 'class': 'td left' }, _('Installed Version')),
					installedEl
				]),
				E('div', { 'class': 'tr' }, [
					E('div', { 'class': 'td left' }, _('Latest Official Version')),
					latestEl
				]),
				E('div', { 'class': 'tr' }, [
					E('div', { 'class': 'td left' }, _('Status')),
					statusEl
				]),
				E('div', { 'class': 'tr' }, [
					E('div', { 'class': 'td left' }, _('Package Asset')),
					assetEl
				]),
				E('div', { 'class': 'tr' }, [
					E('div', { 'class': 'td left' }, _('Binary Path')),
					pathEl
				])
			]),
			E('div', { 'class': 'cfscanner-actions' }, [
				checkBtn,
				E('span', {}, ' '),
				updateBtn
			])
		]);

		return Promise.resolve(m.render()).then(function(mapNode) {
			checkStatus(false);
			return E('div', {}, [mapNode, xraySection]);
		});
	}
});
