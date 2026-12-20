'use strict';
'require view';
'require form';

return view.extend({
	render: function() {
		var m, s, o;

		m = new form.Map('cfscanner', _('Profile'),
			_('Configure your Xray WebSocket/TLS account endpoint and credential. The selected protocol is used by the embedded Xray engine.'));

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

		return m.render();
	}
});
