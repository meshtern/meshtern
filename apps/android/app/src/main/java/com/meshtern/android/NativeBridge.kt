package com.meshtern.android

import android.content.Context
import android.os.Build
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONObject

object NativeBridge {
    init {
        System.loadLibrary("meshtern_android")
    }

    val status = MutableStateFlow<Status?>(null)
    val error = MutableStateFlow<String?>(null)

    private external fun request(input: String): String
    private external fun startTunnel(tunFd: Int): String

    @Synchronized
    private fun call(action: String, input: JSONObject = JSONObject()): JSONObject {
        val reply = decodeReply(request(input.put("action", action).toString()))
        if (reply.has("state")) status.value = Status.from(reply)
        return reply
    }

    fun initialize(context: Context) =
        call("initialize", JSONObject().put("root", context.noBackupFilesDir.resolve("meshtern").absolutePath))

    fun bootstrapStatus(server: String, grpc: String, ca: String) =
        call("bootstrap_status", JSONObject().put("server", server).put("grpc", grpc).put("ca", ca))

    fun fetchCaptcha() = call("fetch_captcha").getString("svg")

    fun login(login: String, password: String, answer: String) =
        call("login", JSONObject().put("login", login).put("password", password).put("answer", answer.ifBlank { null }))

    fun loginMfa(code: String) = call("login_mfa", JSONObject().put("code", code))
    fun startSso() = call("start_sso").getString("url")
    fun finishSso(code: String, mfa: String) =
        call("finish_sso", JSONObject().put("code", code).put("mfa", mfa.ifBlank { null }))
    fun cancelSso() = call("cancel_sso")
    fun enroll(network: String) = call("enroll", JSONObject().put("name", Build.MODEL).put("network", network))

    @Synchronized
    fun switchNetwork(networkId: String, shown: Status) {
        refresh()
        if (status.value?.canSwitchTo(networkId, shown) != true) throw BridgeFailure("NETWORK_LIST_CHANGED")
        call("switch_network", JSONObject().put("network", networkId))
    }

    fun prepareTunnel(network: JSONObject) = call("prepare_tunnel", network)
    fun reconnectNetwork(network: JSONObject) = call("reconnect_network", network)
    fun attach(tun: ParcelFileDescriptor) = decodeReply(startTunnel(tun.detachFd()))
    fun stopTunnel() = call("stop_tunnel")
    fun refresh() = call("status_json")
    fun selectExit(resource: String?) = call("select_exit", JSONObject().put("resource", resource))
    fun diagnose() = call("diagnose_json")
    fun signOut() = call("sign_out")
}
