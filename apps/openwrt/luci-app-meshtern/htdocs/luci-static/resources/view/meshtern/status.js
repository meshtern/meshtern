'use strict';
'require view';
'require rpc';
'require dom';
'require poll';
'require ui';

const status = rpc.declare({ object: 'meshtern', method: 'status' });
const diagnose = rpc.declare({ object: 'meshtern', method: 'diagnose' });
const connect = rpc.declare({ object: 'meshtern', method: 'connect' });
const disconnect = rpc.declare({ object: 'meshtern', method: 'disconnect' });

function cell(tag, value) {
	return E(tag, {}, document.createTextNode(String(value)));
}

function rows(values) {
	return E('table', { 'class': 'table' }, values.map(function(pair) {
		return E('tr', { 'class': 'tr' }, [cell('th', pair[0]), cell('td', pair[1])]);
	}));
}

function pathLabel(resource) {
	if (!resource.reachable) return _('Unavailable');
	const path = resource.path === 'direct' ? _('Direct') : _('Relay');
	return resource.transport ? path + ' · ' + resource.transport.toUpperCase() : path;
}

function showDiagnostics() {
	return diagnose().then(function(reply) {
		if (!reply.agent) throw new Error(_('Agent unavailable'));
		const data = reply.agent;
		ui.showModal(_('Diagnostics'), [
			rows([
				[_('Active links'), data.links],
				[_('Sessions'), data.session_count],
				[_('Delivered packets'), data.delivered],
				[_('Denied packets'), data.denied],
				[_('Queue drops'), data.queue_drops],
				[_('Split DNS'), data.dns_available ? _('Available') : _('Unavailable')],
				[_('Last error'), data.error || '—']
			]),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Close'))
			])
		]);
	}).catch(function(error) { ui.addNotification(null, cell('p', error.message), 'error'); });
}

return view.extend({
	load: function() { return status(); },

	render: function(initial) {
		const summary = E('div');
		const resources = E('div');
		const toggle = E('button', { 'class': 'btn cbi-button-action', 'type': 'button' });
		const diagnostics = E('button', {
			'class': 'btn', 'type': 'button', 'click': ui.createHandlerFn(this, showDiagnostics)
		}, _('Diagnostics'));
		const renderStatus = function(reply) {
			const agent = reply.agent || {};
			const service = reply.error ? _('Check the saved settings') :
				!reply.enrolled ? _('Enrollment required') :
				reply.running ? _('Running') : _('Stopped');
			const addresses = (agent.networks || []).map(function(network) { return network.address; });
			dom.content(summary, rows([
				[_('Service'), service],
				[_('Tunnel'), agent.connected ? _('Connected') : _('Disconnected')],
				[_('Virtual IP'), addresses.join(', ') || '—'],
				[_('Control plane'), agent.control_online ? _('Online') : _('Offline')]
			]));
			toggle.disabled = !reply.running || !L.hasViewPermission();
			toggle.textContent = agent.connected ? _('Disconnect') : _('Connect');
			toggle.onclick = ui.createHandlerFn(this, function() {
				const action = agent.connected ? disconnect : connect;
				return action().then(function(result) {
					if (!result.agent) throw new Error(_('Agent unavailable'));
					renderStatus(result);
				}).catch(function(error) {
					ui.addNotification(null, cell('p', error.message), 'error');
				});
			});
			diagnostics.disabled = !reply.running;
			const targets = agent.services || [];
			if (!targets.length) {
				dom.content(resources, E('p', {}, _('No authorized resources')));
				return;
			}
			const table = E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' },
					[_('Resource'), _('Address'), _('Path'), _('Latency')].map(function(title) {
						return cell('th', title);
					}))
			]);
			targets.forEach(function(resource) {
				table.appendChild(E('tr', { 'class': 'tr' }, [
					cell('td', resource.name), cell('td', resource.address),
					cell('td', pathLabel(resource)),
					cell('td', resource.latency_ms == null ? '—' : resource.latency_ms + ' ms')
				]));
			});
			dom.content(resources, table);
		}.bind(this);

		renderStatus(initial);
		poll.add(function() { return status().then(renderStatus); }, 5);
		return E('div', {}, [
			E('h2', {}, _('MeshTern')), summary,
			E('div', { 'class': 'cbi-page-actions' }, [diagnostics, ' ', toggle]),
			E('h3', {}, _('Authorized resources')), resources
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
