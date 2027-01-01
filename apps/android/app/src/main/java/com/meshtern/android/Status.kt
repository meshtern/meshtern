package com.meshtern.android

import org.json.JSONArray
import org.json.JSONObject

class BridgeFailure(val code: String) : Exception(code)

fun decodeReply(json: String): JSONObject {
    val reply = JSONObject(json)
    if (reply.has("error_code")) throw BridgeFailure(reply.getString("error_code"))
    return reply
}

data class Route(val address: String, val prefix: Int)
data class VpnConfig(
    val addresses: List<String>,
    val routes: List<Route>,
    val dns: List<String>,
    val mtu: Int
)

data class NetworkChoice(val id: String, val name: String)
enum class TargetGroup(val title: Int) {
    MY_DEVICES(R.string.my_devices),
    OTHER_DEVICES(R.string.other_devices),
    SUBNET_ROUTES(R.string.subnet_routes)
}

data class ServicePort(val protocol: String, val port: Int, val last: Int?) {
    val range = if (last != null && last != port) "$port–$last" else port.toString()
    val label = "$protocol $range"
}

data class Service(
    val id: String,
    val name: String,
    val address: String,
    val names: List<String>,
    val kind: String,
    val sameOwner: Boolean,
    val path: String,
    val relayName: String?,
    val directKind: String?,
    val transport: String?,
    val latency: Long?,
    val active: Boolean,
    val mandatory: Boolean,
    val ports: List<ServicePort>
) {
    val identity get() = Triple(id, address, name.takeIf { kind == "subnet" })
}

private const val uuid = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
private val canonicalName = Regex("""^$uuid\.$uuid\.mesh$""", RegexOption.IGNORE_CASE)

private fun isInternalCanonicalName(name: String) = canonicalName.matches(name)

class Destination(val grants: List<Service>) {
    val primary = grants.firstOrNull { it.path != "unavailable" } ?: grants.first()
    val id get() = primary.id
    val names = grants.flatMap { it.names }.filterNot(::isInternalCanonicalName).distinct()
    val ports = grants.flatMap { it.ports }
    val summary = ports.take(3).groupBy { it.protocol }.entries.joinToString(" · ") { (protocol, entries) ->
        protocol + " " + entries.joinToString(", ") { it.range }
    } + if (ports.size > 3) " +${ports.size - 3}" else ""

    fun matches(query: String): Boolean {
        if (id.contains(query, ignoreCase = true) || primary.name.contains(query, ignoreCase = true) ||
            primary.address.contains(query, ignoreCase = true) ||
            names.any { it.contains(query, ignoreCase = true) }) return true
        val number = query.toIntOrNull()
        return ports.any { it.label.contains(query, ignoreCase = true) ||
            (number != null && number in it.port..(it.last ?: it.port)) }
    }
}

private fun JSONArray.strings() = List(length()) { getString(it) }
private fun JSONObject.objects(key: String): List<JSONObject> {
    val items = optJSONArray(key) ?: return emptyList()
    return List(items.length()) { items.getJSONObject(it) }
}

private fun JSONObject.networkChoices(key: String): List<NetworkChoice> {
    val entries = optJSONArray(key) ?: return emptyList()
    return List(entries.length()) { index ->
        val entry = entries.optJSONObject(index) ?: return emptyList()
        val id = entry.opt("id") as? String ?: return emptyList()
        val name = entry.opt("name") as? String ?: return emptyList()
        if (id.isBlank() || name.isBlank()) return emptyList()
        NetworkChoice(id, name)
    }.distinctBy { it.id }
}

data class Status(
    val state: String,
    val server: String,
    val organization: String,
    val captchaRequired: Boolean,
    val oidcEnabled: Boolean,
    val networks: List<NetworkChoice>,
    val pending: String?,
    val network: String,
    val networkId: String,
    val availableNetworks: List<NetworkChoice>,
    val login: String,
    val address: String,
    val running: Boolean,
    val connected: Boolean,
    val online: Boolean,
    val lastError: String?,
    val locked: Boolean,
    val services: List<Service>,
    val exitControl: String,
    val exitStatus: String,
    val managedUnavailable: Boolean,
    val selectedExit: String?,
    val vpn: VpnConfig?
) {
    fun canStartSso(error: String?) = state == "password" && (oidcEnabled || error == "SSO_REQUIRED")
    val targetGroups = services.filter { it.kind == "device" || it.kind == "subnet" }
        .groupBy {
            when {
                it.kind == "subnet" -> TargetGroup.SUBNET_ROUTES
                it.sameOwner -> TargetGroup.MY_DEVICES
                else -> TargetGroup.OTHER_DEVICES
            }
        }.mapValues { (_, group) ->
            group.groupBy { it.identity }.values.map(::Destination)
        }.toSortedMap()

    fun matchingTargets(search: String): Map<TargetGroup, List<Destination>> {
        val query = search.trim()
        if (query.isEmpty()) return targetGroups
        return targetGroups.mapValues { (_, targets) -> targets.filter { it.matches(query) } }
            .filterValues { it.isNotEmpty() }
    }

    val exits get() = services.filter { it.kind == "exit" && !it.mandatory }.distinctBy { it.id }
    val canOpenNetworks = state == "active" && !locked && (!running || online)
    private val hasNetworkList = networkId.isNotBlank() && availableNetworks.isNotEmpty()
    val canSwitchNetwork = canOpenNetworks && hasNetworkList && availableNetworks.any { it.id != networkId }

    val networkMenuHint: Int? get() {
        if (!canOpenNetworks || canSwitchNetwork) return null
        if (hasNetworkList) return R.string.no_other_networks
        if (!running) return R.string.connect_to_list_networks
        return R.string.network_list_unavailable
    }

    fun canSwitchTo(id: String, shown: Status): Boolean {
        if (!canSwitchNetwork || !shown.canSwitchNetwork) return false
        if (login != shown.login || organization != shown.organization || running != shown.running) return false
        if (networkId != shown.networkId || id == networkId || availableNetworks != shown.availableNetworks) return false
        return availableNetworks.any { it.id == id }
    }

    val canSelectExit get() = exitControl == "choose" && (exits.isNotEmpty() || selectedExit != null)
    val exitBlocked get() = managedUnavailable || exitStatus == "blocked" || exitStatus == "managed_unavailable"

    val connectionLabel: Int get() {
        if (!running) return R.string.disconnected
        if (lastError == "control_unavailable") return R.string.reconnecting
        if (lastError != null) return R.string.connection_failed
        if (!connected) return R.string.connecting
        if (!online) return R.string.reconnecting
        return R.string.connected
    }

    val connectionHint: Int? get() {
        if (!running || lastError == null) return null
        if (lastError == "device_revoked" && locked) return R.string.protected_revoked
        if (lastError == "device_revoked") return R.string.revoked
        if (lastError == "device_disabled") return R.string.disabled_device
        if (lastError == "network_installation_failed") return R.string.vpn_config
        if (lastError == "control_unavailable") return R.string.control_unreachable
        return R.string.connection_hint
    }

    companion object {
        fun from(reply: JSONObject): Status = with(reply) {
            val state = getString("state")
            Status(
                state = state,
                server = optString("server"),
                organization = optString("organization"),
                captchaRequired = optBoolean("captcha_required"),
                oidcEnabled = optBoolean("oidc_enabled"),
                networks = when (state) {
                    "choose" -> networkChoices("networks")
                    else -> emptyList()
                },
                pending = optString("pending").takeUnless { isNull("pending") },
                network = (opt("network_name") as? String).orEmpty(),
                networkId = (opt("network_id") as? String).orEmpty(),
                availableNetworks = networkChoices("available_networks"),
                login = optString("login"),
                address = optString("address"),
                running = optBoolean("running"),
                connected = optBoolean("connected"),
                online = optBoolean("control_online"),
                lastError = optString("error").takeUnless { isNull("error") },
                locked = optBoolean("sign_out_locked"),
                services = objects("services").map { service ->
                    Service(
                        service.getString("id"), service.getString("name"), service.getString("address"),
                        service.optJSONArray("names")?.strings().orEmpty(),
                        service.getString("kind"), service.opt("same_owner") == true, service.getString("path"),
                        service.optString("relay_name").takeUnless { service.isNull("relay_name") || it.isBlank() },
                        service.optString("direct_kind").takeUnless { service.isNull("direct_kind") },
                        service.optString("transport").takeUnless { service.isNull("transport") },
                        service.optLong("latency_ms").takeUnless { service.isNull("latency_ms") },
                        service.getBoolean("active"), service.getBoolean("mandatory"),
                        service.objects("services").map { port ->
                            ServicePort(port.getString("protocol").uppercase(), port.getInt("port"),
                                port.optInt("last").takeUnless { port.isNull("last") })
                        }
                    )
                },
                exitControl = optString("exit_control", "hidden"),
                exitStatus = optString("exit_status", "local"),
                managedUnavailable = optBoolean("managed_unavailable"),
                selectedExit = optString("selected_exit").takeUnless { isNull("selected_exit") },
                vpn = optJSONObject("vpn")?.run {
                    VpnConfig(
                        getJSONArray("addresses").strings(),
                        getJSONArray("routes").strings().map {
                            Route(it.substringBefore('/'), it.substringAfter('/').toInt())
                        },
                        getJSONArray("dns").strings(),
                        getInt("mtu")
                    )
                }
            )
        }
    }
}
