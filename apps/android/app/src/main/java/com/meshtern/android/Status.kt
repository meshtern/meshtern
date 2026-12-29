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
    val mandatory: Boolean
)

private fun JSONArray.strings() = List(length()) { getString(it) }
private fun JSONObject.objects(key: String): List<JSONObject> {
    val items = optJSONArray(key) ?: return emptyList()
    return List(items.length()) { items.getJSONObject(it) }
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
    val denied: Long,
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
        }.toSortedMap()
    val exits get() = services.filter { it.kind == "exit" && !it.mandatory }.distinctBy { it.id }
    val canSwitchNetwork get() = availableNetworks.size > 1 && !locked
    val canSelectExit get() = exitControl == "choose" && (exits.isNotEmpty() || selectedExit != null)
    val exitBlocked get() = managedUnavailable || exitStatus == "blocked" || exitStatus == "managed_unavailable"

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
                    "choose" -> objects("networks").map { NetworkChoice(it.getString("id"), it.getString("name")) }
                    else -> emptyList()
                },
                pending = optString("pending").takeUnless { isNull("pending") },
                network = optString("network_name"),
                networkId = optString("network_id"),
                availableNetworks = objects("available_networks").map {
                    NetworkChoice(it.getString("id"), it.getString("name"))
                },
                login = optString("login"),
                address = optString("address"),
                running = optBoolean("running"),
                connected = optBoolean("connected"),
                online = optBoolean("control_online"),
                lastError = optString("error").takeUnless { isNull("error") },
                denied = optLong("denied"),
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
                        service.getBoolean("active"), service.getBoolean("mandatory")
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
