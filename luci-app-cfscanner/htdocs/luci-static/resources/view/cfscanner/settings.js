'use strict';
'require view';
'require form';

return view.extend({
	render: function() {
		var m, s, o;

		m = new form.Map('cfscanner', _('CFScanner Settings'),
			_('Configure the tunnel endpoint and the scan limits. The selected protocol is used by the embedded Xray engine.'));

		s = m.section(form.NamedSection, 'main', 'cfscanner', _('Scanner Configuration'));
		s.anonymous = true;
		s.addremove = false;

		s.tab('connection', _('Connection'),
			_('Enter the WebSocket/TLS endpoint and the credential for your selected protocol.'));
		s.tab('scan', _('Scan Settings'),
			_('Choose which addresses to scan and how much parallelism to use.'));
		s.tab('speed', _('Speed Tests'),
			_('Timeouts include both the allowed response latency and the configured transfer duration.'));

		o = s.taboption('connection', form.Flag, 'enabled', _('Enable scanner service'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('connection', form.ListValue, 'protocol', _('Protocol'));
		o.value('vmess', 'VMess');
		o.value('trojan', 'Trojan');
		o.value('vless', 'VLESS');
		o.default = 'vmess';
		o.rmempty = false;

		o = s.taboption('connection', form.Value, 'uuid', _('UUID / Password'));
		o.password = true;
		o.rmempty = false;
		o.datatype = 'string';
		o.description = _('VMess and VLESS require a UUID. Trojan requires the account password.');

		o = s.taboption('connection', form.Value, 'host', _('WebSocket Host Header'));
		o.rmempty = false;
		o.placeholder = 'example.com';
		o.description = _('The HTTP Host header sent to the WebSocket server.');

		o = s.taboption('connection', form.Value, 'port', _('Server Port'));
		o.datatype = 'port';
		o.default = '443';
		o.rmempty = false;

		o = s.taboption('connection', form.Value, 'path', _('WebSocket Path'));
		o.default = '/api01';
		o.rmempty = false;

		o = s.taboption('scan', form.Value, 'subnets', _('Subnet source'));
		o.default = '/usr/share/cfscanner/cf.local.iplist';
		o.description = _('A file path, single IP address, or CIDR range.');

		o = s.taboption('scan', form.Value, 'threads', _('Parallel threads'));
		o.datatype = 'range(1,64)';
		o.default = '4';

		o = s.taboption('scan', form.Value, 'tries', _('Attempts per IP'));
		o.datatype = 'range(1,10)';
		o.default = '1';

		o = s.taboption('scan', form.Flag, 'fronting', _('Enable fronting test'));
		o.default = '0';

		o = s.taboption('scan', form.Value, 'fronting_timeout', _('Fronting timeout (seconds)'));
		o.datatype = 'ufloat';
		o.default = '1';
		o.depends('fronting', '1');

		o = s.taboption('speed', form.Value, 'download_speed', _('Minimum download speed (KB/s)'));
		o.datatype = 'ufloat';
		o.default = '50';

		o = s.taboption('speed', form.Value, 'download_time', _('Download test duration (seconds)'));
		o.datatype = 'ufloat';
		o.default = '2';

		o = s.taboption('speed', form.Value, 'download_latency', _('Maximum download latency (seconds)'));
		o.datatype = 'ufloat';
		o.default = '3';

		o = s.taboption('speed', form.Flag, 'upload', _('Enable upload test'));
		o.default = '0';

		o = s.taboption('speed', form.Value, 'upload_speed', _('Minimum upload speed (KB/s)'));
		o.datatype = 'ufloat';
		o.default = '50';
		o.depends('upload', '1');

		o = s.taboption('speed', form.Value, 'upload_time', _('Upload test duration (seconds)'));
		o.datatype = 'ufloat';
		o.default = '2';
		o.depends('upload', '1');

		o = s.taboption('speed', form.Value, 'upload_latency', _('Maximum upload latency (seconds)'));
		o.datatype = 'ufloat';
		o.default = '3';
		o.depends('upload', '1');

		return m.render().then(function(node) {
			return E('div', { 'class': 'cfscanner-settings' }, [
				E('div', { 'class': 'cbi-page-actions' }, [
					E('a', {
						'class': 'cbi-button',
						'href': L.url('admin/services/cfscanner/main')
					}, _('Back to Dashboard'))
				]),
				node
			]);
		});
	}
});
