package com.meshtern.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.VpnService
import android.os.SystemClock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException

class MeshTernVpnService : VpnService() {
    companion object {
        const val ACTION_DISCONNECT = "com.meshtern.android.ACTION_DISCONNECT"
    }

    private val changes = Channel<Unit>(Channel.CONFLATED)
    private var session: Job? = null
    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) { changes.trySend(Unit) }
        override fun onLost(network: Network) { changes.trySend(Unit) }
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
            changes.trySend(Unit)
        }
    }

    private data class Uplink(val network: Network?, val subnets: List<String>, val dns: List<String>) {
        fun toJson() = JSONObject().put("subnets", JSONArray(subnets)).put("dns", JSONArray(dns))
    }

    private fun ConnectivityManager.uplink(): Uplink {
        val network = activeNetwork
        val properties = getLinkProperties(network)
        val subnets = properties?.linkAddresses.orEmpty().map { link ->
            val address = link.address.hostAddress!!.substringBefore('%')
            "$address/${link.prefixLength}"
        }.sorted()
        val dns = properties?.dnsServers.orEmpty().map { it.hostAddress!!.substringBefore('%') }
        return Uplink(network, subnets, dns)
    }

    private fun establish(config: VpnConfig) {
        val builder = Builder().setSession(getString(R.string.app_name)).setMtu(config.mtu)
            .addDisallowedApplication(packageName)
        config.addresses.forEach { builder.addAddress(it, if (':' in it) 128 else 32) }
        config.routes.forEach { builder.addRoute(it.address, it.prefix) }
        config.dns.forEach { builder.addDnsServer(it) }
        val tun = builder.establish() ?: throw BridgeFailure("VPN_PERMISSION")
        tun.use { NativeBridge.attach(it) }
    }

    private fun notification(message: Int): Notification {
        val intent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, "vpn")
            .setSmallIcon(R.drawable.ic_stat_tern)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(getString(message))
            .setContentIntent(intent)
            .setOnlyAlertOnce(true)
            .setOngoing(true)
            .build()
    }

    @Synchronized
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT) {
            disconnect()
            return START_NOT_STICKY
        }
        if (session != null) return START_NOT_STICKY
        val notifications = getSystemService(NotificationManager::class.java)
        notifications.createNotificationChannel(
            NotificationChannel("vpn", getString(R.string.vpn_channel), NotificationManager.IMPORTANCE_LOW)
        )
        var message = R.string.connecting
        startForeground(1, notification(message))
        val connectivity = getSystemService(ConnectivityManager::class.java)
        connectivity.registerDefaultNetworkCallback(callback)
        val job = CoroutineScope(Dispatchers.IO).launch {
            try {
                var uplink = connectivity.uplink()
                NativeBridge.prepareTunnel(uplink.toJson())
                val fastUntil = SystemClock.elapsedRealtime() + 5_000
                var applied: VpnConfig? = null
                while (isActive) {
                    NativeBridge.refresh()
                    val status = NativeBridge.status.value ?: break
                    if (!status.running) break
                    val desired = status.vpn
                    if (desired != null && desired != applied) {
                        establish(desired)
                        applied = desired
                        NativeBridge.refresh()
                    }
                    val nextLabel = NativeBridge.status.value?.connectionLabel ?: break
                    if (message != nextLabel) {
                        message = nextLabel
                        notifications.notify(1, notification(message))
                    }
                    val pollMs = 100L.takeIf { applied == null && SystemClock.elapsedRealtime() < fastUntil } ?: 1_000L
                    if (withTimeoutOrNull(pollMs) { changes.receive() } != null) {
                        val next = connectivity.uplink()
                        if (next != uplink) {
                            uplink = next
                            NativeBridge.reconnectNetwork(next.toJson())
                        }
                    }
                }
            } catch (error: CancellationException) {
                throw error
            } catch (error: BridgeFailure) {
                NativeBridge.error.value = error.code
            } catch (error: SecurityException) {
                NativeBridge.error.value = "VPN_PERMISSION"
            } catch (error: IOException) {
                NativeBridge.error.value = "VPN_CONFIG"
            } catch (error: IllegalStateException) {
                NativeBridge.error.value = "VPN_CONFIG"
            } catch (error: IllegalArgumentException) {
                NativeBridge.error.value = "VPN_CONFIG"
            }
        }
        session = job
        // Run once, even when cancellation precedes the first coroutine dispatch.
        job.invokeOnCompletion {
            connectivity.unregisterNetworkCallback(callback)
            try {
                NativeBridge.stopTunnel()
                NativeBridge.refresh()
            } catch (error: BridgeFailure) {
                NativeBridge.error.value = error.code
            } finally {
                synchronized(this) {
                    session = null
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
        }
        return START_NOT_STICKY
    }

    @Synchronized
    private fun disconnect() {
        session?.cancel() ?: stopSelf()
    }

    override fun onRevoke() {
        disconnect()
    }

    override fun onDestroy() {
        disconnect()
        super.onDestroy()
    }
}
