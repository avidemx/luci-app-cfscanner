'use strict';
'require view';
'require form';

return view.extend({
	render: function() {
		var m, s, o;

		m = new form.Map('cfscanner', _('CFScanner Settings'),
			_('Set the VMess/WebSocket/TLS endpoint and scan parameters. A valid endpoint is required before a scan can start.'));

		s = m.section(form.NamedSection, 'main', 'cfscanner', _('Connection'));
		s.anonymous = true;

		o = s.option(form.Flag, 'enabled', _('Enable scanner service'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Value, 'uuid', _('VMess UUID'));
		o.password = true;
		o.rmempty = false;
		o.datatype = 'string';

		o = s.option(form.Value, 'host', _('WebSocket Host'));
		o.rmempty = false;
		o.placeholder = 'example.com';

		o = s.option(form.Value, 'port', _('Server Port'));
		o.datatype = 'port';
		o.default = '443';
		o.rmempty = false;

		o = s.option(form.Value, 'path', _('WebSocket Path'));
		o.default = '/api01';
		o.rmempty = false;

		s = m.section(form.NamedSection, 'main', 'cfscanner', _('Scan Parameters'));
		s.anonymous = true;

		o = s.option(form.Value, 'subnets', _('Subnet source'));
		o.default = '/usr/share/cfscanner/cf.local.iplist';
		o.description = _('A file path, single IP address, or CIDR range.');

		o = s.option(form.Value, 'threads', _('Parallel threads'));
		o.datatype = 'range(1,64)';
		o.default = '4';

		o = s.option(form.Value, 'tries', _('Attempts per IP'));
		o.datatype = 'range(1,10)';
		o.default = '1';

		o = s.option(form.Value, 'download_speed', _('Minimum download speed (KB/s)'));
		o.datatype = 'ufloat';
		o.default = '50';

		o = s.option(form.Value, 'download_time', _('Download test duration (seconds)'));
		o.datatype = 'ufloat';
		o.default = '2';

		o = s.option(form.Value, 'download_latency', _('Maximum download latency (seconds)'));
		o.datatype = 'ufloat';
		o.default = '3';

		o = s.option(form.Flag, 'upload', _('Enable upload test'));
		o.default = '0';

		o = s.option(form.Value, 'upload_speed', _('Minimum upload speed (KB/s)'));
		o.datatype = 'ufloat';
		o.default = '50';

		o = s.option(form.Value, 'upload_time', _('Upload test duration (seconds)'));
		o.datatype = 'ufloat';
		o.default = '2';

		o = s.option(form.Value, 'upload_latency', _('Maximum upload latency (seconds)'));
		o.datatype = 'ufloat';
		o.default = '3';

		o = s.option(form.Flag, 'fronting', _('Enable fronting test'));
		o.default = '0';

		o = s.option(form.Value, 'fronting_timeout', _('Fronting timeout (seconds)'));
		o.datatype = 'ufloat';
		o.default = '1';

		return m.render();
	}
});
