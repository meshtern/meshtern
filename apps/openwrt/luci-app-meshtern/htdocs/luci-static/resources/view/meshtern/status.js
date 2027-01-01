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

function pathLabel(target) {
	if (!target.reachable) return _('Unavailable');
	const transport = target.transport ? ' · ' + target.transport.toUpperCase() : '';
	if (target.path === 'relay') {
		const relay = target.relay_name ? _('Via edge node %s').format(target.relay_name) : _('Relay');
		return relay + transport;
	}
	if (target.path !== 'direct') return _('Unavailable');
	if (target.direct_kind === 'lan') return _('LAN direct') + transport;
	if (target.direct_kind === 'public') return _('Public direct') + transport;
	return _('Direct') + transport;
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
		const destinations = E('div');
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
				dom.content(destinations, E('p', {}, _('No authorized destinations')));
				return;
			}
			const table = E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' },
					[_('Destination'), _('Address'), _('Path'), _('Latency')].map(function(title) {
						return cell('th', title);
					}))
			]);
			targets.forEach(function(target) {
				table.appendChild(E('tr', { 'class': 'tr' }, [
					cell('td', target.name), cell('td', target.address),
					cell('td', pathLabel(target)),
					cell('td', target.latency_ms == null ? '—' : target.latency_ms + ' ms')
				]));
			});
			dom.content(destinations, table);
		}.bind(this);

		renderStatus(initial);
		poll.add(function() { return status().then(renderStatus); }, 5);
		return E('div', {}, [
			E('h2', {}, [
				E('img', { src: L.resource('view/meshtern/tern.svg'), width: 32, height: 32, alt: '' }),
				' ', _('MeshTern')
			]), summary,
			E('div', { 'class': 'cbi-page-actions' }, [diagnostics, ' ', toggle]),
			E('h3', {}, _('Authorized destinations')), destinations
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
