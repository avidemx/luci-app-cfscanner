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

function normalizePath(value) {
	var trimmed = String(value || '').trim();
	if (!trimmed)
		return '';
	return trimmed.charAt(0) === '/' ? trimmed : '/' + trimmed;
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
				uuid: sec.uuid || '',
				host: sec.host || '',
				port: sec.port || '443',
				path: sec.path || '/api01'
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
		uci.set('cfscanner', 'main', 'uuid', profile.uuid);
		uci.set('cfscanner', 'main', 'host', profile.host);
		uci.set('cfscanner', 'main', 'port', profile.port);
		uci.set('cfscanner', 'main', 'path', profile.path);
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

		if (!values.host || !DNS_HOST_REGEX.test(values.host) || values.host.indexOf('.') === -1)
			return _('WebSocket Host must be a valid DNS name');

		var portNum = Number(values.port);
		if (!/^\d+$/.test(values.port) || portNum < 1 || portNum > 65535)
			return _('Server Port must be between 1 and 65535');

		if (!values.path)
			return _('WebSocket Path is required');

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
		var uuidInput = E('input', {
			'id': 'cfscanner-profile-uuid',
			'type': 'password',
			'class': 'cbi-input-text',
			'autocomplete': 'off'
		});
		var hostInput = E('input', {
			'id': 'cfscanner-profile-host',
			'type': 'text',
			'class': 'cbi-input-text',
			'placeholder': 'example.com'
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

			nameInput.value = profile ? (profile.name || '') : '';
			protocolSelect.value = (profile && profile.protocol) || 'vmess';
			uuidInput.value = (profile && profile.uuid) || '';
			hostInput.value = (profile && profile.host) || '';
			portInput.value = (profile && profile.port) || '443';
			pathInput.value = (profile && profile.path) || '/api01';

			formHeading.textContent = isEdit ? (_('Edit Profile: ') + (profile.name || '')) : _('Add Profile');
			cancelBtn.style.display = isEdit ? 'inline-block' : 'none';
			saveBtn.textContent = isEdit ? _('Update Profile') : _('Save Profile');
		}

		function startNewProfile() {
			populateForm({
				id: '',
				name: '',
				protocol: 'vmess',
				uuid: '',
				host: '',
				port: '443',
				path: '/api01'
			});
			nameInput.focus();
		}

		function readForm() {
			return {
				id: self.editingProfileId,
				name: String(nameInput.value || '').trim(),
				protocol: String(protocolSelect.value || 'vmess').toLowerCase(),
				uuid: String(uuidInput.value || '').trim(),
				host: String(hostInput.value || '').trim(),
				port: String(portInput.value || '').trim(),
				path: normalizePath(pathInput.value)
			};
		}

		function setFormDisabled(disabled) {
			self.busy = disabled;
			activeSelect.disabled = disabled || self.getProfiles().length === 0;
			newBtn.disabled = disabled;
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
					activeSelect.appendChild(E('option', optAttrs,
						prof.name + ' (' + prof.protocol.toUpperCase() + ' - ' + prof.host + ')'));
				});
				activeSelect.value = activeId || '';
				activeSelect.disabled = self.busy;
				if (!self.busy)
					activeSelect.removeAttribute('disabled');
				activeSummary.textContent = activeProf
					? (_('Active endpoint: ') + activeProf.protocol.toUpperCase() + '://' + activeProf.host + ':' + activeProf.port + activeProf.path)
					: _('Select a profile to apply it to the scanner.');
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
					E('div', { 'class': 'th' }, _('Host')),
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

				rows.push(E('div', { 'class': 'tr' }, [
					E('div', { 'class': 'td' }, nameContent),
					E('div', { 'class': 'td' }, prof.protocol.toUpperCase()),
					E('div', { 'class': 'td', 'style': 'font-family:monospace;' }, prof.host),
					E('div', { 'class': 'td' }, prof.port),
					E('div', { 'class': 'td', 'style': 'font-family:monospace;' }, prof.path),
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
				ui.addNotification(null, E('p', {}, _('Active profile switched to: ') + target.name), 'info');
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
				ui.addNotification(null, E('p', {}, target ? (_('Deleted profile: ') + target.name) : _('Profile deleted')), 'info');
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
			uci.set('cfscanner', secId, 'uuid', values.uuid);
			uci.set('cfscanner', secId, 'host', values.host);
			uci.set('cfscanner', secId, 'port', values.port);
			uci.set('cfscanner', secId, 'path', values.path);

			var activeId = self.getActiveProfileId();
			if (!isEdit || !activeId || activeId === secId) {
				self.syncMainWithProfile({
					id: secId,
					name: values.name,
					protocol: values.protocol,
					uuid: values.uuid,
					host: values.host,
					port: values.port,
					path: values.path
				});
			}

			self.commitUciChanges().then(function() {
				startNewProfile();
				ui.addNotification(null, E('p', {}, isEdit ? _('Profile updated.') : _('Profile saved.')), 'info');
			}).catch(function(err) {
				ui.addNotification(null, E('p', {}, _('Unable to save profile: ') + (err && err.message ? err.message : String(err))), 'error');
			}).finally(function() {
				setFormDisabled(false);
				renderProfilesUI();
			});
		}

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
					uuid: legacyUuid,
					host: legacyHost,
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
				E('label', { 'class': 'cbi-value-title', 'for': 'cfscanner-profile-uuid' }, _('UUID / Password')),
				E('div', { 'class': 'cbi-value-field' }, [
					uuidInput,
					E('div', { 'class': 'cbi-value-description' }, _('VMess and VLESS require a UUID. Trojan requires the account password.'))
				])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title', 'for': 'cfscanner-profile-host' }, _('WebSocket Host Header')),
				E('div', { 'class': 'cbi-value-field' }, [
					hostInput,
					E('div', { 'class': 'cbi-value-description' }, _('The HTTP Host header sent to the WebSocket server.'))
				])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title', 'for': 'cfscanner-profile-port' }, _('Server Port')),
				E('div', { 'class': 'cbi-value-field' }, [ portInput ])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title', 'for': 'cfscanner-profile-path' }, _('WebSocket Path')),
				E('div', { 'class': 'cbi-value-field' }, [ pathInput ])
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
				ui.addNotification(null, E('p', res.message || _('Xray status refreshed')), type);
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
