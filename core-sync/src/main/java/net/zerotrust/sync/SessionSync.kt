package net.zerotrust.sync

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.launch

/** One private preference file per Android app. Persist only policy, dirty bit and coarse reason. */
fun sessionAutoSync(
    context: Context,
    scope: CoroutineScope,
    ready: Flow<Boolean>,
    unlocked: () -> Boolean,
    attempt: suspend () -> AutoSyncResult
): AutoSyncCoordinator {
    val prefs = context.applicationContext.getSharedPreferences("zt_auto_sync_v1", Context.MODE_PRIVATE)
    val policy = AutoSyncPolicy.entries.find { it.name == prefs.getString("policy", null) } ?: AutoSyncPolicy.OFF
    val pending = prefs.getBoolean("pending", false)
    val error = when (prefs.getString("error", null)) {
        "failed" -> AutoSyncStatus.FAILED
        "review" -> AutoSyncStatus.REVIEW
        else -> null
    }
    val coordinator = AutoSyncCoordinator(
        scope, AutoSyncStatus(policy, pending, error.takeIf { pending }),
        persist = {
            val code = when (it.lastAutoSyncError) {
                AutoSyncStatus.FAILED -> "failed"
                AutoSyncStatus.REVIEW -> "review"
                else -> null
            }
            prefs.edit().putString("policy", it.policy.name)
                .putBoolean("pending", it.hasPendingLocalChanges).putString("error", code).apply()
        },
        monitor = AndroidSyncNetwork(context.applicationContext),
        unlocked = unlocked,
        attempt = attempt
    )
    scope.launch { ready.distinctUntilChanged().collect(coordinator::sessionReady) }
    return coordinator
}

private class AndroidSyncNetwork(context: Context) : SyncNetworkMonitor {
    private val manager = context.getSystemService(ConnectivityManager::class.java)

    override fun current(): SyncNetwork {
        val offline = SyncNetwork(false)
        val cm = manager ?: return offline
        return try {
            val caps = cm.getNetworkCapabilities(cm.activeNetwork) ?: return offline
            SyncNetwork(
                online = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                wifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
                unmetered = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            )
        } catch (_: SecurityException) {
            offline
        }
    }

    override fun subscribe(changed: () -> Unit): () -> Unit {
        val cm = manager ?: return {}
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = changed()
            override fun onLost(network: Network) = changed()
            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) = changed()
        }
        return try {
            cm.registerDefaultNetworkCallback(callback)
            val release: () -> Unit = { runCatching { cm.unregisterNetworkCallback(callback) } }
            release
        } catch (_: RuntimeException) {
            {}
        }
    }
}
