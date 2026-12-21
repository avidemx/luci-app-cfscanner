'use strict';
'require view';
'require rpc';
'require uci';
'require ui';
'require dom';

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

var UUID_REGEX = /^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/;
var DNS_HOST_REGEX = /^[A-Za-z0-9.-]+$/;

function showTransientNotice(message, type) {
	var node = ui.addNotification(null, E('p', {}, message), type || 'info');
	if (node && type !== 'error') {
		window.setTimeout(function() {
			if (node.parentNode)
				node.parentNode.removeChild(node);
		}, 2500);
	}
	return node;
}

function normalizePath(value, network) {
	var trimmed = String(value || '').trim();
	if (network === 'grpc')
		return trimmed.replace(/^\/+/, '');
	if (!trimmed)
		return '';
	return trimmed.charAt(0) === '/' ? trimmed : '/' + trimmed;
}

function isIpLiteral(value) {
	return /^(\d{1,3}\.){3}\d{1,3}$|:/.test(String(value || '').trim());
}

function decodeBase64Utf8(encoded) {
	var cleaned = String(encoded || '').trim().replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
	while (cleaned.length % 4 !== 0)
		cleaned += '=';
	var binary = atob(cleaned);
	if (typeof TextDecoder !== 'undefined') {
		var bytes = new Uint8Array(binary.length);
		for (var i = 0; i < binary.length; i++)
			bytes[i] = binary.charCodeAt(i);
		return new TextDecoder('utf-8').decode(bytes);
	}
	return decodeURIComponent(escape(binary));
}

function normalizeLinkNetwork(raw, fallback) {
	var val = String(raw || '').trim().toLowerCase();
	if (!val)
		return { ok: true, value: fallback };
	if (val === 'ws' || val === 'websocket')
		return { ok: true, value: 'ws' };
	if (val === 'grpc')
		return { ok: true, value: 'grpc' };
	if (val === 'httpupgrade')
		return { ok: true, value: 'httpupgrade' };
	return { ok: false, message: _('Unsupported transport (supported: ws, grpc, httpupgrade): ') + val };
}

function normalizeLinkSecurity(raw, fallback) {
	var val = String(raw || '').trim().toLowerCase();
	if (!val)
		return { ok: true, value: fallback };
	if (val === 'tls')
		return { ok: true, value: 'tls' };
	if (val === 'none')
		return { ok: true, value: 'none' };
	return { ok: false, message: _('Unsupported security mode: ') + val };
}

function parseProtocolLink(rawInput) {
	var raw = String(rawInput || '').trim();
	if (!raw)
		return { ok: false, message: _('Paste a vmess://, vless://, or trojan:// link first.') };

	var lower = raw.toLowerCase();
	if (lower.indexOf('vmess://') === 0) {
		var payload = raw.slice('vmess://'.length).trim();
		if (!payload)
			return { ok: false, message: _('VMess link is empty.') };
		var obj;
		try {
			obj = JSON.parse(decodeBase64Utf8(payload));
		} catch (_e) {
			return { ok: false, message: _('Invalid VMess base64 JSON payload.') };
		}
		if (!obj || typeof obj !== 'object')
			return { ok: false, message: _('Invalid VMess link configuration.') };

		var vNet = normalizeLinkNetwork(obj.net, 'ws');
		if (!vNet.ok)
			return vNet;
		var vSec = normalizeLinkSecurity(obj.tls, 'none');
		if (!vSec.ok)
			return vSec;

		var add = String(obj.add || '').trim();
		var rawHost = String(obj.host || '').trim();
		var rawSni = String(obj.sni || '').trim();
		var uuid = String(obj.id || '').trim();
		var port = String(obj.port || '').trim() || (vSec.value === 'tls' ? '443' : '80');
		var host = rawHost || rawSni || add;
		var sni = rawSni;
		if (!sni && vSec.value === 'tls' && add && !isIpLiteral(add) && add !== host)
			sni = add;
		var path = normalizePath(obj.path || '', vNet.value) || (vNet.value === 'ws' || vNet.value === 'httpupgrade' ? '/' : '');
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
			return { ok: false, message: _('Invalid share link URL.') };
		}
		var uUuid = decodeURIComponent(parsedUrl.username || '').trim();
		var uAddr = parsedUrl.hostname.replace(/^\[|\]$/g, '').trim();
		var defSec = protocol === 'trojan' ? 'tls' : 'none';
		var uSec = normalizeLinkSecurity(parsedUrl.searchParams.get('security'), defSec);
		if (!uSec.ok)
			return uSec;
		var uNet = normalizeLinkNetwork(parsedUrl.searchParams.get('type') || parsedUrl.searchParams.get('net'), 'ws');
		if (!uNet.ok)
			return uNet;

		var uPort = parsedUrl.port.trim() || (uSec.value === 'tls' ? '443' : '80');
		var qHost = (parsedUrl.searchParams.get('host') || '').trim();
		var qSni = (parsedUrl.searchParams.get('sni') || parsedUrl.searchParams.get('peer') || '').trim();
		var uHost = qHost || qSni || uAddr;
		var uSni = qSni;
		if (!uSni && uSec.value === 'tls' && uAddr && !isIpLiteral(uAddr) && uAddr !== uHost)
			uSni = uAddr;
		var rawPathParam = uNet.value === 'grpc'
			? (parsedUrl.searchParams.get('serviceName') || parsedUrl.searchParams.get('path') || '')
			: (parsedUrl.searchParams.get('path') || '');
		var uPath = normalizePath(rawPathParam, uNet.value) || (uNet.value === 'ws' || uNet.value === 'httpupgrade' ? '/' : '');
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

	return { ok: false, message: _('Unsupported link scheme. Use vmess://, vless://, or trojan://.') };
}

function makeProfileId() {
	return 'prof_' + Date.now().toString(36) + '_' + Math.floor(Math.random() * 10000);
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	busy: false,
	editingProfileId: '',

	load: function() {
		return uci.load('cfscanner');
	},

	getProfiles: function() {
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

	getActiveProfileId: function() {
		return uci.get('cfscanner', 'main', 'active_profile') || '';
	},

	commitUciChanges: function() {
		return Promise.resolve(uci.save()).then(function() {
			return callUciCommit('cfscanner');
		}).then(function() {
			uci.unload('cfscanner');
			return uci.load('cfscanner');
		}).then(function() {
			if (ui && ui.changes && typeof ui.changes.update === 'function')
				ui.changes.update();
		});
	},

	syncMainWithProfile: function(profile) {
		if (!profile) {
			uci.set('cfscanner', 'main', 'active_profile', '');
			return;
		}
		uci.set('cfscanner', 'main', 'active_profile', profile.id);
		uci.set('cfscanner', 'main', 'protocol', profile.protocol);
		uci.set('cfscanner', 'main', 'network', profile.network || 'ws');
		uci.set('cfscanner', 'main', 'security', profile.security || 'tls');
		uci.set('cfscanner', 'main', 'uuid', profile.uuid);
		uci.set('cfscanner', 'main', 'host', profile.host);
		uci.set('cfscanner', 'main', 'sni', profile.sni || '');
		uci.set('cfscanner', 'main', 'port', profile.port);
		uci.set('cfscanner', 'main', 'path', profile.path || '');
	},

	validateFormValues: function(values) {
		if (!values.name)
			return _('Profile name is required');
		if (values.name.length > 64)
			return _('Profile name must be 64 characters or fewer');

		if (values.protocol === 'vmess' || values.protocol === 'vless') {
			if (!UUID_REGEX.test(values.uuid))
				return _('VMess/VLESS requires a valid UUID');
		} else if (values.protocol === 'trojan') {
			if (!values.uuid)
				return _('Trojan password is required');
		} else {
			return _('Unsupported protocol');
		}

		if (values.sni && (!DNS_HOST_REGEX.test(values.sni) || values.sni.indexOf('.') === -1))
			return _('TLS SNI must be a valid DNS name');

		var effectiveHost = values.host || values.sni;
		if (!effectiveHost || !DNS_HOST_REGEX.test(effectiveHost) || effectiveHost.indexOf('.') === -1)
			return _('Host / Address must be a valid DNS name');

		var portNum = Number(values.port);
		if (!/^\d+$/.test(values.port) || portNum < 1 || portNum > 65535)
			return _('Server Port must be between 1 and 65535');

		if ((values.network === 'ws' || values.network === 'httpupgrade') && !values.path)
			return _('Path is required for WebSocket / HTTPUpgrade');

		return null;
	},

	render: function() {
		var self = this;

		var activeSelect = E('select', {
			'id': 'cfscanner-active-profile',
			'style': 'min-width:220px;max-width:380px;'
		});
		var activeSummary = E('span', {
			'style': 'font-size:12px;color:#5f6770;'
		}, '');
		var profilesTableWrap = E('div', {
			'id': 'cfscanner-profiles-table',
			'style': 'max-height:20rem;overflow:auto;margin-top:10px;'
		});

		var newBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button'
		}, _('Add Profile'));

		var formHeading = E('h3', { 'id': 'cfscanner-profile-form-heading' }, _('Add Profile'));
		var linkInput = E('input', {
			'id': 'cfscanner-profile-link',
			'type': 'text',
			'class': 'cbi-input-text',
			'autocomplete': 'off',
			'placeholder': 'vmess://... or vless://... or trojan://...'
		});
		var importBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button'
		}, _('Import Link'));
		var nameInput = E('input', {
			'id': 'cfscanner-profile-name',
			'type': 'text',
			'class': 'cbi-input-text',
			'maxlength': '64',
			'placeholder': 'e.g. Singapore VMess'
		});
		var protocolSelect = E('select', {
			'id': 'cfscanner-profile-protocol',
			'class': 'cbi-input-select'
		}, [
			E('option', { 'value': 'vmess' }, 'VMess'),
			E('option', { 'value': 'trojan' }, 'Trojan'),
			E('option', { 'value': 'vless' }, 'VLESS')
		]);
		var networkSelect = E('select', {
			'id': 'cfscanner-profile-network',
			'class': 'cbi-input-select'
		}, [
			E('option', { 'value': 'ws' }, 'WebSocket (ws)'),
			E('option', { 'value': 'grpc' }, 'gRPC (grpc)'),
			E('option', { 'value': 'httpupgrade' }, 'HTTPUpgrade (httpupgrade)')
		]);
		var securitySelect = E('select', {
			'id': 'cfscanner-profile-security',
			'class': 'cbi-input-select'
		}, [
			E('option', { 'value': 'tls' }, 'TLS (tls)'),
			E('option', { 'value': 'none' }, 'None (none)')
		]);
		var uuidInput = E('input', {
			'id': 'cfscanner-profile-uuid',
			'type': 'text',
			'class': 'cbi-input-text',
			'autocomplete': 'off'
		});
		var hostInput = E('input', {
			'id': 'cfscanner-profile-host',
			'type': 'text',
			'class': 'cbi-input-text',
			'placeholder': 'example.com'
		});
		var sniInput = E('input', {
			'id': 'cfscanner-profile-sni',
			'type': 'text',
			'class': 'cbi-input-text',
			'placeholder': _('Leave blank to use Host')
		});
		var portInput = E('input', {
			'id': 'cfscanner-profile-port',
			'type': 'text',
			'class': 'cbi-input-text',
			'value': '443'
		});
		var pathInput = E('input', {
			'id': 'cfscanner-profile-path',
			'type': 'text',
			'class': 'cbi-input-text',
			'value': '/api01',
			'placeholder': '/api01'
		});

		var cancelBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button',
			'style': 'display:none;'
		}, _('Cancel Edit'));
		var resetBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button'
		}, _('Reset'));
		var saveBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-apply'
		}, _('Save Profile'));

		function populateForm(profile) {
			var isEdit = Boolean(profile && profile.id);
			self.editingProfileId = isEdit ? profile.id : '';

			var netVal = (profile && profile.network) || 'ws';

			nameInput.value = profile ? (profile.name || '') : '';
			protocolSelect.value = (profile && profile.protocol) || 'vmess';
			networkSelect.value = netVal === 'tcp' ? 'ws' : netVal;
			securitySelect.value = (profile && profile.security) || 'tls';
			uuidInput.value = (profile && profile.uuid) || '';
			hostInput.value = (profile && profile.host) || '';
			sniInput.value = (profile && profile.sni) || '';
			portInput.value = (profile && profile.port) || '443';
			pathInput.value = (profile && typeof profile.path === 'string') ? profile.path : '/api01';

			formHeading.textContent = isEdit ? (_('Edit Profile: ') + (profile.name || '')) : _('Add Profile');
			cancelBtn.style.display = isEdit ? 'inline-block' : 'none';
			saveBtn.textContent = isEdit ? _('Update Profile') : _('Save Profile');
		}

		function startNewProfile() {
			linkInput.value = '';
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
			nameInput.focus();
		}

		function readForm() {
			var netVal = String(networkSelect.value || 'ws').toLowerCase();
			var sniVal = String(sniInput.value || '').trim();
			var hostVal = String(hostInput.value || '').trim() || sniVal;
			return {
				id: self.editingProfileId,
				name: String(nameInput.value || '').trim(),
				protocol: String(protocolSelect.value || 'vmess').toLowerCase(),
				network: netVal,
				security: String(securitySelect.value || 'tls').toLowerCase(),
				uuid: String(uuidInput.value || '').trim(),
				host: hostVal,
				sni: sniVal,
				port: String(portInput.value || '').trim(),
				path: normalizePath(pathInput.value, netVal)
			};
		}

		function setFormDisabled(disabled) {
			self.busy = disabled;
			activeSelect.disabled = disabled || self.getProfiles().length === 0;
			newBtn.disabled = disabled;
			importBtn.disabled = disabled;
			saveBtn.disabled = disabled;
			resetBtn.disabled = disabled;
			cancelBtn.disabled = disabled;
		}

		function renderProfilesUI() {
			var profiles = self.getProfiles();
			var activeId = self.getActiveProfileId();
			var activeProf = null;

			dom.content(activeSelect, []);
			if (profiles.length === 0) {
				activeSelect.appendChild(E('option', { 'value': '' }, _('No saved profiles yet')));
				activeSelect.disabled = true;
				activeSummary.textContent = _('Add a profile below to get started.');
			} else {
				activeSelect.appendChild(E('option', { 'value': '' }, _('-- Select a profile --')));
				profiles.forEach(function(prof) {
					var optAttrs = { 'value': prof.id };
					if (prof.id === activeId) {
						optAttrs.selected = 'selected';
						activeProf = prof;
					}
					var pNet = String(prof.network || 'ws').toUpperCase();
					var pSec = prof.security === 'none' ? '' : '+TLS';
					activeSelect.appendChild(E('option', optAttrs,
						prof.name + ' (' + prof.protocol.toUpperCase() + ' ' + pNet + pSec + ' - ' + prof.host + ')'));
				});
				activeSelect.value = activeId || '';
				activeSelect.disabled = self.busy;
				if (!self.busy)
					activeSelect.removeAttribute('disabled');
				if (activeProf) {
					var aNet = String(activeProf.network || 'ws').toUpperCase();
					var aSec = activeProf.security === 'none' ? 'Plain' : 'TLS';
					var aSni = activeProf.sni && activeProf.sni !== activeProf.host ? (' (SNI: ' + activeProf.sni + ')') : '';
					activeSummary.textContent = _('Active endpoint: ') + activeProf.protocol.toUpperCase() + ' / ' + aNet + ' ' + aSec + ' -> ' + activeProf.host + ':' + activeProf.port + (activeProf.path || '') + aSni;
				} else {
					activeSummary.textContent = _('Select a profile to apply it to the scanner.');
				}
			}

			if (profiles.length === 0) {
				dom.content(profilesTableWrap,
					E('div', { 'style': 'padding:8px 0;color:#5f6770;' },
						_('No saved profiles yet. Fill out the form below and click Save Profile.')));
				return;
			}

			var rows = [
				E('div', { 'class': 'tr table-titles' }, [
					E('div', { 'class': 'th' }, _('Name')),
					E('div', { 'class': 'th' }, _('Protocol')),
					E('div', { 'class': 'th' }, _('Host / SNI')),
					E('div', { 'class': 'th' }, _('Port')),
					E('div', { 'class': 'th' }, _('Path')),
					E('div', { 'class': 'th' }, _('Actions'))
				])
			];

			profiles.forEach(function(prof) {
				var isActive = prof.id === activeId;
				var useAttrs = {
					'type': 'button',
					'class': 'cbi-button' + (isActive ? ' cbi-button-apply' : ''),
					'aria-label': _('Use ') + prof.name,
					'click': function() {
						selectProfile(prof.id);
					}
				};
				if (self.busy || isActive)
					useAttrs.disabled = 'disabled';
				var useBtn = E('button', useAttrs, isActive ? _('Selected') : _('Use'));

				var editAttrs = {
					'type': 'button',
					'class': 'cbi-button',
					'aria-label': _('Edit ') + prof.name,
					'click': function() {
						populateForm(prof);
						nameInput.focus();
					}
				};
				if (self.busy)
					editAttrs.disabled = 'disabled';
				var editBtn = E('button', editAttrs, _('Edit'));

				var delAttrs = {
					'type': 'button',
					'class': 'cbi-button cbi-button-remove',
					'aria-label': _('Delete ') + prof.name,
					'click': function() {
						deleteProfile(prof.id);
					}
				};
				if (self.busy)
					delAttrs.disabled = 'disabled';
				var delBtn = E('button', delAttrs, _('Delete'));

				var nameContent = [ E('strong', {}, prof.name) ];
				if (isActive) {
					nameContent.push(E('span', {
						'style': 'display:inline-block;margin-left:6px;padding:1px 6px;font-size:11px;font-weight:600;border-radius:3px;background:#edf7ef;color:#1f5e2c;border:1px solid #b6d9bc;'
					}, _('Active')));
				}

				var rNet = String(prof.network || 'ws').toUpperCase();
				var rSec = prof.security === 'none' ? '' : '+TLS';
				var hostLabel = prof.sni && prof.sni !== prof.host ? (prof.host + ' (SNI: ' + prof.sni + ')') : prof.host;

				rows.push(E('div', { 'class': 'tr' }, [
					E('div', { 'class': 'td' }, nameContent),
					E('div', { 'class': 'td' }, prof.protocol.toUpperCase() + ' · ' + rNet + rSec),
					E('div', { 'class': 'td', 'style': 'font-family:monospace;' }, hostLabel),
					E('div', { 'class': 'td' }, prof.port),
					E('div', { 'class': 'td', 'style': 'font-family:monospace;' }, prof.path || '-'),
					E('div', { 'class': 'td' }, [
						E('div', { 'style': 'display:flex;gap:6px;flex-wrap:wrap;' }, [
							useBtn, editBtn, delBtn
						])
					])
				]));
			});

			dom.content(profilesTableWrap, E('div', { 'class': 'table' }, rows));
		}

		function selectProfile(id) {
			if (!id || self.busy)
				return;
			var target = self.getProfiles().filter(function(p) { return p.id === id; })[0];
			if (!target)
				return;

			setFormDisabled(true);
			renderProfilesUI();
			self.syncMainWithProfile(target);

			self.commitUciChanges().then(function() {
				showTransientNotice(_('Active profile switched to: ') + target.name, 'info');
			}).catch(function(err) {
				ui.addNotification(null, E('p', {}, _('Unable to switch profile: ') + (err && err.message ? err.message : String(err))), 'error');
			}).finally(function() {
				setFormDisabled(false);
				renderProfilesUI();
			});
		}

		function deleteProfile(id) {
			if (!id || self.busy)
				return;

			var profiles = self.getProfiles();
			var target = profiles.filter(function(p) { return p.id === id; })[0];
			var wasActive = self.getActiveProfileId() === id;

			setFormDisabled(true);
			renderProfilesUI();
			uci.remove('cfscanner', id);

			if (wasActive) {
				var remaining = profiles.filter(function(p) { return p.id !== id; });
				self.syncMainWithProfile(remaining[0] || null);
			}

			self.commitUciChanges().then(function() {
				if (self.editingProfileId === id)
					startNewProfile();
				showTransientNotice(target ? (_('Deleted profile: ') + target.name) : _('Profile deleted'), 'info');
			}).catch(function(err) {
				ui.addNotification(null, E('p', {}, _('Unable to delete profile: ') + (err && err.message ? err.message : String(err))), 'error');
			}).finally(function() {
				setFormDisabled(false);
				renderProfilesUI();
			});
		}

		function saveProfile() {
			if (self.busy)
				return;

			var values = readForm();
			var errMsg = self.validateFormValues(values);
			if (errMsg) {
				ui.addNotification(null, E('p', {}, errMsg), 'error');
				return;
			}

			var profiles = self.getProfiles();
			var nameKey = values.name.toLowerCase();
			var duplicate = profiles.filter(function(p) {
				return p.name.toLowerCase() === nameKey && p.id !== values.id;
			})[0];
			if (duplicate) {
				ui.addNotification(null, E('p', {}, _('Profile name already exists: ') + values.name), 'error');
				return;
			}

			setFormDisabled(true);
			renderProfilesUI();

			var isEdit = Boolean(values.id);
			var secId = isEdit ? values.id : uci.add('cfscanner', 'profile', makeProfileId());
			uci.set('cfscanner', secId, 'name', values.name);
			uci.set('cfscanner', secId, 'protocol', values.protocol);
			uci.set('cfscanner', secId, 'network', values.network);
			uci.set('cfscanner', secId, 'security', values.security);
			uci.set('cfscanner', secId, 'uuid', values.uuid);
			uci.set('cfscanner', secId, 'host', values.host);
			uci.set('cfscanner', secId, 'sni', values.sni);
			uci.set('cfscanner', secId, 'port', values.port);
			uci.set('cfscanner', secId, 'path', values.path);

			var activeId = self.getActiveProfileId();
			if (!isEdit || !activeId || activeId === secId) {
				self.syncMainWithProfile({
					id: secId,
					name: values.name,
					protocol: values.protocol,
					network: values.network,
					security: values.security,
					uuid: values.uuid,
					host: values.host,
					sni: values.sni,
					port: values.port,
					path: values.path
				});
			}

			self.commitUciChanges().then(function() {
				startNewProfile();
				showTransientNotice(isEdit ? _('Profile updated.') : _('Profile saved.'), 'info');
			}).catch(function(err) {
				ui.addNotification(null, E('p', {}, _('Unable to save profile: ') + (err && err.message ? err.message : String(err))), 'error');
			}).finally(function() {
				setFormDisabled(false);
				renderProfilesUI();
			});
		}

		importBtn.addEventListener('click', function() {
			var parsed = parseProtocolLink(linkInput.value);
			if (!parsed.ok) {
				ui.addNotification(null, E('p', {}, parsed.message), 'error');
				return;
			}
			populateForm({
				id: self.editingProfileId,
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
			linkInput.value = '';
			showTransientNotice(_('Link imported into form. Review settings and click Save Profile.'), 'info');
		});
		newBtn.addEventListener('click', startNewProfile);
		cancelBtn.addEventListener('click', startNewProfile);
		resetBtn.addEventListener('click', function() {
			if (self.editingProfileId) {
				var target = self.getProfiles().filter(function(p) { return p.id === self.editingProfileId; })[0];
				if (target) {
					populateForm(target);
					return;
				}
			}
			startNewProfile();
		});
		saveBtn.addEventListener('click', saveProfile);
		activeSelect.addEventListener('change', function(ev) {
			if (ev.target.value)
				selectProfile(ev.target.value);
		});

		var existingProfiles = self.getProfiles();
		if (existingProfiles.length === 0) {
			var legacyHost = uci.get('cfscanner', 'main', 'host') || '';
			var legacyUuid = uci.get('cfscanner', 'main', 'uuid') || '';
			if (legacyHost || legacyUuid) {
				populateForm({
					id: '',
					name: 'Default Profile',
					protocol: uci.get('cfscanner', 'main', 'protocol') || 'vmess',
					network: uci.get('cfscanner', 'main', 'network') || 'ws',
					security: uci.get('cfscanner', 'main', 'security') || 'tls',
					uuid: legacyUuid,
					host: legacyHost,
					sni: uci.get('cfscanner', 'main', 'sni') || '',
					port: uci.get('cfscanner', 'main', 'port') || '443',
					path: uci.get('cfscanner', 'main', 'path') || '/api01'
				});
			} else {
				populateForm(null);
			}
		} else {
			populateForm(null);
		}
		renderProfilesUI();

		var savedSection = E('div', { 'class': 'cbi-section' }, [
			E('div', { 'style': 'display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:10px;flex-wrap:wrap;' }, [
				E('h3', { 'style': 'margin:0;' }, _('Saved Profiles')),
				newBtn
			]),
			E('div', { 'style': 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:8px;' }, [
				E('label', { 'for': 'cfscanner-active-profile', 'style': 'font-weight:500;' }, _('Active Profile')),
				activeSelect,
				activeSummary
			]),
			profilesTableWrap
		]);

		var formSection = E('div', { 'class': 'cbi-section' }, [
			formHeading,
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title', 'for': 'cfscanner-profile-link' }, _('Import from Link')),
				E('div', { 'class': 'cbi-value-field' }, [
					E('div', { 'style': 'display:flex;flex-wrap:wrap;align-items:center;gap:8px;' }, [
						linkInput,
						importBtn
					]),
					E('div', { 'class': 'cbi-value-description' }, _('Paste a vmess://, vless://, or trojan:// share link to fill the form automatically.'))
				])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title', 'for': 'cfscanner-profile-name' }, _('Profile Name')),
				E('div', { 'class': 'cbi-value-field' }, [
					nameInput,
					E('div', { 'class': 'cbi-value-description' }, _('A friendly name to identify this account when switching profiles.'))
				])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title', 'for': 'cfscanner-profile-protocol' }, _('Protocol')),
				E('div', { 'class': 'cbi-value-field' }, [ protocolSelect ])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title', 'for': 'cfscanner-profile-network' }, _('Transport')),
				E('div', { 'class': 'cbi-value-field' }, [
					networkSelect,
					E('div', { 'class': 'cbi-value-description' }, _('Cloudflare CDN proxy transports: WebSocket, gRPC, or HTTPUpgrade.'))
				])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title', 'for': 'cfscanner-profile-security' }, _('TLS Security')),
				E('div', { 'class': 'cbi-value-field' }, [ securitySelect ])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title', 'for': 'cfscanner-profile-uuid' }, _('UUID / Password')),
				E('div', { 'class': 'cbi-value-field' }, [
					uuidInput,
					E('div', { 'class': 'cbi-value-description' }, _('VMess and VLESS require a UUID. Trojan requires the account password.'))
				])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title', 'for': 'cfscanner-profile-host' }, _('Host / Address')),
				E('div', { 'class': 'cbi-value-field' }, [
					hostInput,
					E('div', { 'class': 'cbi-value-description' }, _('HTTP Host header for WebSocket/HTTPUpgrade, or server domain for gRPC.'))
				])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title', 'for': 'cfscanner-profile-sni' }, _('TLS SNI (Optional)')),
				E('div', { 'class': 'cbi-value-field' }, [
					sniInput,
					E('div', { 'class': 'cbi-value-description' }, _('Optional TLS Server Name Indication (SNI). Defaults to Host when blank.'))
				])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title', 'for': 'cfscanner-profile-port' }, _('Server Port')),
				E('div', { 'class': 'cbi-value-field' }, [ portInput ])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title', 'for': 'cfscanner-profile-path' }, _('Path / Service Name')),
				E('div', { 'class': 'cbi-value-field' }, [
					pathInput,
					E('div', { 'class': 'cbi-value-description' }, _('WebSocket/HTTPUpgrade path (e.g. /api01), or gRPC serviceName.'))
				])
			]),
			E('div', { 'class': 'cbi-page-actions', 'style': 'display:flex;justify-content:flex-end;gap:8px;margin-top:12px;' }, [
				cancelBtn,
				resetBtn,
				saveBtn
			])
		]);

		var installedEl = E('div', { 'class': 'td' }, _('Checking...'));
		var latestEl = E('div', { 'class': 'td' }, _('Checking...'));
		var statusEl = E('div', { 'class': 'td' }, _('Checking installed Xray binary and official release...'));
		var assetEl = E('div', { 'class': 'td' }, '-');
		var pathEl = E('div', { 'class': 'td' }, '-');
		var xrayBusy = false;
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

		function setXrayBusy(state) {
			xrayBusy = state;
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
				if (type === 'error')
					ui.addNotification(null, E('p', res.message || _('Xray status refreshed')), 'error');
				else
					showTransientNotice(res.message || _('Xray status refreshed'), type);
			}
		}

		function checkStatus(notify) {
			if (xrayBusy)
				return;

			setXrayBusy(true);
			statusEl.textContent = _('Checking official XTLS/Xray-core release...');

			return callXrayStatus().then(function(res) {
				applyStatus(res, notify);
			}).catch(function(err) {
				var msg = _('Unable to check Xray status: ') + (err && err.message ? err.message : String(err));
				statusEl.textContent = msg;
				if (notify)
					ui.addNotification(null, E('p', msg), 'error');
			}).finally(function() {
				setXrayBusy(false);
			});
		}

		checkBtn.addEventListener('click', function() {
			checkStatus(true);
		});

		updateBtn.addEventListener('click', function() {
			if (xrayBusy)
				return;

			setXrayBusy(true);
			var prevLabel = updateBtn.textContent;
			updateBtn.textContent = _('Downloading...');
			statusEl.textContent = _('Downloading and installing official Xray-core release...');

			callXrayUpdate().then(function(res) {
				res = res || {};
				if (res.ok) {
					showTransientNotice(res.message || _('Xray-core updated successfully'), 'info');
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
				setXrayBusy(false);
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

		checkStatus(false);

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Profile')),
			E('div', { 'class': 'cbi-map-descr' },
				_('Save multiple Xray WebSocket/TLS account profiles, choose which profile is active, and edit or delete saved entries. External /usr/bin/xray is used when installed.')),
			savedSection,
			formSection,
			xraySection
		]);
	}
});
